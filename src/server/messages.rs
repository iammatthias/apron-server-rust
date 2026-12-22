use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rust_stdlib::encoding::json::jsontext::Value;

use super::client::{Client, Frame};
use super::dispatch::unauthenticated;
use super::editors::{has_append, set_edited_by, shares_text};
use super::embeds::MAX_EMBEDS_PER_MESSAGE;
use super::emoji::{is_emoji_key, normalize_entries, same_entries};
use super::limits::Category;
use super::protocol::*;
use super::server::{LogRecord, RecordKind, Server, State, DEFAULT_ROOM_ID};
use super::users::json_equal;
use crate::obj;

#[derive(Clone, Debug, Default)]
pub struct ReactionSet {
    pub from: Object,
    pub emojis: Vec<String>,
    /// The record that logged the set; retention discards the set with it.
    pub log_id: i64,
}

/// The current state of one message. Only non-empty reaction sets are kept;
/// clearing removes the user's entry.
#[derive(Debug, Default)]
pub struct MessageState {
    pub id: String,
    /// The author identity of every snapshot.
    pub from: Object,
    pub log_id: i64,
    pub owner: String,
    pub room_id: String,
    pub reactions: BTreeMap<String, ReactionSet>,
    /// Every logged snapshot's log_id, for redaction; the last is current.
    pub records: Vec<i64>,
    /// What push counting reads of the current snapshot, decoded once;
    /// `None` until read, and after a new snapshot.
    pub cached: Option<MessageInfo>,
}

/// What unread counts (§4.9) read of a message's current snapshot.
#[derive(Clone, Debug, Default)]
pub struct MessageInfo {
    pub deleted: bool,
    pub mentions: Vec<String>,
    pub reply_to: String,
}

impl MessageState {
    /// Every non-empty reaction set, ordered by user ID.
    pub fn reaction_elements(&self) -> Vec<Json> {
        self.reactions
            .values()
            .map(|set| obj! {"from" => set.from.clone(), "emojis" => set.emojis.clone()}.into())
            .collect()
    }
}

/// Bounds each user_id body.mentions names, in bytes.
pub const MAX_MENTION_BYTES: usize = 256;
/// Bounds a message's ext, merged (§4.12), which every snapshot of the
/// message carries.
pub const MAX_MESSAGE_EXT_BYTES: usize = 64 << 10;
pub const MAX_EMOJI_BYTES: usize = 64;
/// Most emoji in one user's reaction set (apron-server-cloudflare's
/// reactionEmojisPerUser).
pub const MAX_DISTINCT_EMOJI: usize = 8;
/// Most users with a reaction set on one message (Cloudflare's
/// reactionUsersPerMessage).
pub const MAX_REACTING_USERS: usize = 32;

pub fn valid_message_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && (b'1'..=b'9').contains(&bytes[0])
        && bytes.iter().all(|b| b.is_ascii_digit())
}

/// Reads a message reference (reply_to) as Cloudflare's messageReference
/// does: an object with a non-empty string message_id, any other keys,
/// such as an echoed snapshot, ignored.
pub(crate) fn parse_message_ref(params: &Params, name: &str) -> Result<Option<String>, RpcError> {
    let Some(raw) = params.get(name) else {
        return Ok(None);
    };
    match decode_non_null::<Json>(&raw.0) {
        Some(Json::Object(reference)) => match reference.get("message_id") {
            Some(Json::String(id)) if !id.is_empty() => Ok(Some(id.clone())),
            _ => Err(invalid_params(format!(
                "{name}.message_id must be a non-empty string"
            ))),
        },
        _ => Err(invalid_params(format!(
            "{name}.message_id must be a non-empty string"
        ))),
    }
}

/// A message body's body.mentions (§3.5).
pub fn mentions(body: Option<&Object>) -> Vec<String> {
    body.and_then(|b| b.get("mentions"))
        .map(|m| {
            m.as_list()
                .iter()
                .filter_map(Json::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Collapses repeated user_ids in body.mentions, keeping the first of each.
fn dedupe_mentions(body: &mut Object) {
    if let Some(Json::Array(mentions)) = body.get_mut("mentions") {
        let mut seen = BTreeSet::new();
        mentions.retain(|m| seen.insert(m.as_str().map(str::to_owned)));
    }
}

/// Fills in what a body omits as Cloudflare's normalizedBody does: an
/// empty `text`, `format` "plain" (the protocol's default) and no `embeds`.
fn normalize_body(body: &mut Object) {
    for (name, default) in [
        ("text", Json::from("")),
        ("format", Json::from("plain")),
        ("embeds", Json::Array(Vec::new())),
    ] {
        body.entry(name.to_owned()).or_insert(default);
    }
}

pub(crate) fn validate_body(body: &Object, max_text_bytes: usize) -> Result<(), RpcError> {
    if let Some(raw) = body.get("text") {
        let Some(text) = raw.as_str() else {
            return Err(invalid_params("body.text must be a string"));
        };
        if text.len() > max_text_bytes {
            return Err(RpcError::new(CODE_TOO_LARGE, "body.text is too large"));
        }
    }
    if let Some(raw) = body.get("format") {
        match raw.as_str() {
            Some("plain") | Some("markdown") => {}
            _ => return Err(invalid_params("body.format must be plain or markdown")),
        }
    }
    if let Some(raw) = body.get("embeds") {
        let Json::Array(embeds) = raw else {
            return Err(invalid_params("body.embeds must be an array"));
        };
        // A count limit this server sets: denied (§1.1).
        if embeds.len() > MAX_EMBEDS_PER_MESSAGE {
            return Err(RpcError::new(
                CODE_DENIED,
                format!("Messages have at most {MAX_EMBEDS_PER_MESSAGE} embeds"),
            ));
        }
        let with_kind = |embed: &Json| {
            embed
                .as_object()
                .and_then(|e| e.get("kind"))
                .and_then(Json::as_str)
                .is_some_and(|kind| !kind.is_empty())
        };
        if !embeds.iter().all(with_kind) {
            return Err(invalid_params("body.embeds must be objects with a kind"));
        }
    }
    if let Some(raw) = body.get("mentions") {
        let Json::Array(mentions) = raw else {
            return Err(invalid_params(
                "body.mentions must be an array of user_id strings",
            ));
        };
        // As on Cloudflare, only the frame size bounds how many: a role
        // mention (`@&role`) lists every holder in the room one by one.
        for value in mentions {
            let Some(mention) = value.as_str().filter(|m| valid_id(m)) else {
                return Err(invalid_params(
                    "body.mentions must be an array of user_id strings",
                ));
            };
            if mention.len() > MAX_MENTION_BYTES {
                return Err(RpcError::new(
                    CODE_TOO_LARGE,
                    "Mentioned user_id is too long",
                ));
            }
        }
    }
    Ok(())
}

/// A reaction set's entries, checked as Cloudflare's normalizeEmojis checks
/// them, entry by entry: a non-empty string, at most MAX_EMOJI_BYTES, and
/// no control character, which no single emoji sequence holds.
fn parse_emojis(params: &Params) -> Result<Vec<String>, RpcError> {
    let mut values: Vec<Value> = Vec::new();
    let array = params.get("emojis").is_some_and(|raw| {
        raw.0.trim_ascii() != b"null"
            && rust_stdlib::encoding::json::v2::unmarshal(&raw.0, &mut values, &[]).is_ok()
    });
    if !array {
        return Err(invalid_params("emojis must be an array"));
    }
    let mut emojis: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let mut emoji = String::new();
        if rust_stdlib::encoding::json::v2::unmarshal(&value.0, &mut emoji, &[]).is_err()
            || emoji.is_empty()
        {
            return Err(invalid_params("Each emoji must be a non-empty string"));
        }
        if emoji.len() > MAX_EMOJI_BYTES {
            return Err(RpcError::new(CODE_TOO_LARGE, "Emoji is too long"));
        }
        if emoji.chars().any(|ch| ch <= '\u{1f}' || ch == '\u{7f}') {
            return Err(invalid_params("Emoji must not contain control characters"));
        }
        emojis.push(emoji);
    }
    // Stored fully qualified, and entries that differ only in U+FE0F are one
    // (§4.7).
    let emojis = normalize_entries(emojis);
    if emojis.len() > MAX_DISTINCT_EMOJI {
        // A count limit the server sets is denied (§1.1).
        return Err(RpcError::new(
            CODE_DENIED,
            format!("Reaction sets hold at most {MAX_DISTINCT_EMOJI} emoji"),
        ));
    }
    Ok(emojis)
}

/// The message_id a snapshot's reply_to names.
fn reply_to_of(snapshot: &Object) -> Option<&str> {
    snapshot
        .get("reply_to")
        .and_then(Json::as_object)
        .and_then(|r| r.get("message_id"))
        .and_then(Json::as_str)
}

pub fn tombstone(snapshot: &mut Object) {
    snapshot.remove("body");
    snapshot.remove("ext");
    snapshot.insert("deleted".into(), true.into());
}

impl State {
    /// The error for a save or reaction naming a message `user_id` cannot
    /// change (apron-server-cloudflare #150). A message_id is the log ID it
    /// was created at (§2), so one below the history floor is past the
    /// history kept. The choice reads only the ID, never the message, so a
    /// message in a private room the caller is not in reads as any other ID
    /// would (§5.3).
    fn unknown_message(&self, message_id: &str) -> RpcError {
        // Cloudflare's parseLogId: 1 to 16 digits, leading zeros allowed,
        // above zero.
        let digits =
            (1..=16).contains(&message_id.len()) && message_id.bytes().all(|b| b.is_ascii_digit());
        match message_id.parse::<i64>() {
            Ok(created) if digits && created > 0 && created < self.history_floor => {
                invalid_params("This message is outside of the server's saved history")
            }
            _ => invalid_params("message_id refers to a message that is unknown or no longer kept"),
        }
    }
}

impl State {
    /// What unread counts read of the current snapshot.
    pub fn message_info(&mut self, message_id: &str) -> MessageInfo {
        if let Some(cached) = self.messages.get(message_id).and_then(|m| m.cached.clone()) {
            return cached;
        }
        let snapshot = self.snapshot(message_id);
        let body = snapshot.get("body").and_then(Json::as_object);
        let info = MessageInfo {
            deleted: snapshot.get("deleted").is_some_and(Json::is_true),
            mentions: mentions(body),
            reply_to: reply_to_of(&snapshot).unwrap_or("").to_owned(),
        };
        if let Some(m) = self.messages.get_mut(message_id) {
            m.cached = Some(info.clone());
        }
        info
    }

    /// Decodes the message's current snapshot, a copy the caller owns.
    pub fn snapshot(&self, message_id: &str) -> Object {
        self.messages
            .get(message_id)
            .and_then(|m| m.records.last())
            .and_then(|id| self.records.get(id))
            .map(LogRecord::value)
            .unwrap_or_default()
    }

    /// Checks a reply's target as Cloudflare's messageReference does, in its
    /// order and words: the id's size, not the message itself (`self_id`),
    /// then, unless it is the reply the message already had (`unchanged`),
    /// a message `user_id` sees, which a private room keeps to itself.
    pub(super) fn check_reference_locked(
        &self,
        user_id: &str,
        room_id: &str,
        id: &str,
        self_id: Option<&str>,
        unchanged: Option<&str>,
    ) -> Result<(), RpcError> {
        if id.len() > 256 {
            return Err(RpcError::new(
                CODE_TOO_LARGE,
                "reply_to.message_id is too large",
            ));
        }
        if self_id == Some(id) {
            return Err(invalid_params(
                "reply_to cannot refer to the message itself",
            ));
        }
        // The reply a message already had is kept unchecked once retention
        // discarded its target, so old replies stay editable; so is one whose
        // target the sender no longer sees, which answers as an expired one
        // does rather than tell whether it is kept, and goes out bare. A
        // target the sender sees in a private room is checked again: a reply
        // stored under an earlier rule may name another private room's.
        if unchanged == Some(id)
            && self
                .visible_message_locked(user_id, id)
                .is_none_or(|target| !self.is_private(&target.room_id))
        {
            return Ok(());
        }
        let Some(target) = self.visible_message_locked(user_id, id) else {
            return Err(invalid_params(
                "reply_to refers to a message that is unknown or no longer kept",
            ));
        };
        if self.is_private(&target.room_id) && target.room_id != room_id {
            return Err(RpcError::new(
                CODE_DENIED,
                "reply_to refers to a message in a private room. Replies must be kept in the same private room",
            ));
        }
        Ok(())
    }

    /// The checks Cloudflare's handleMessage and emptyNewMessage make before
    /// a request is deduplicated (§1.2), so a refused one takes no request id:
    /// the params' types and the body's presence, then a new message's body,
    /// one with no text and no embeds refused once its room is found. That
    /// is not a policy violation: it used to be accepted, and people send
    /// one by mistake.
    pub(super) fn refuse_new_message_locked(
        &self,
        user_id: &str,
        params: &Params,
    ) -> Result<(), RpcError> {
        let room_id = match parse_string(params, "room_id", false)? {
            _ if !params.contains_key("room_id") => DEFAULT_ROOM_ID.to_owned(),
            room_id => room_id,
        };
        parse_string(params, "message_id", false)?;
        let replacing = params.contains_key("message_id");
        if !replacing && !params.contains_key("body") {
            return Err(invalid_params("New message needs a body"));
        }
        let body = parse_object(params, "body", false)?;
        let not_kept = params
            .get("deleted")
            .is_some_and(|v| v.0.trim_ascii() != b"false");
        let (false, false, Some(body)) = (replacing, not_kept, body) else {
            return Ok(());
        };
        validate_body(&body, self.config.frame.max_text_bytes)?;
        let no_text = body.get("text").is_none_or(|t| t.as_str() == Some(""));
        let no_embeds = body.get("embeds").is_none_or(|e| e.as_list().is_empty());
        if no_text && no_embeds {
            if self.visible_room_locked(user_id, &room_id).is_none() {
                return Err(invalid_params("Unknown room"));
            }
            return Err(invalid_params("New message needs text or embeds").forgiven());
        }
        Ok(())
    }

    /// Creates a message (no message_id) or saves an existing one (§4.4):
    /// every client field is replaced by the submitted state. Without
    /// room_id the message goes to the default room (§3.5). A save naming a
    /// different room_id moves the message. The broadcasts precede the
    /// result (§1). A message with no text and no embeds is invalid_params
    /// (§3.5.1).
    pub fn save_message_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        // In Cloudflare's order: handleMessage's checks of the params'
        // types and the body's presence, then commitMessage's of the message
        // saved, who may save it, its room, a move, deletion, the reply, the
        // body's content and ext.
        let mut room_id = parse_string(&req.params, "room_id", false)?;
        if !req.params.contains_key("room_id") {
            room_id = DEFAULT_ROOM_ID.into();
        }
        let mut message_id = parse_string(&req.params, "message_id", false)?;
        let replacing = req.params.contains_key("message_id");
        if !replacing && !req.params.contains_key("body") {
            return Err(invalid_params("New message needs a body"));
        }
        let mut body = parse_object(&req.params, "body", false)?;

        let Some(user_id) = self.client_user(c) else {
            return Err(unauthenticated("message"));
        };
        // `deleted` as sent, before it is checked to be a boolean.
        let deleted_raw = req.params.get("deleted").map(|v| v.0.trim_ascii());
        let deleting = deleted_raw == Some(b"true".as_slice());
        let not_kept = deleted_raw.is_some_and(|v| v != b"false");
        let new_message = !replacing && !not_kept;
        self.refuse_new_message_locked(&user_id, &req.params)?;
        if room_id.is_empty() {
            return Err(invalid_params("room_id must be a non-empty string"));
        }
        let mut from = self.users[&user_id].from();
        let mut current: Option<String> = None;
        let mut moving = false;
        let mut editor = false;
        // An editor's save keeps the reply, whatever it sends.
        let mut kept_reply: Option<Option<String>> = None;
        if replacing {
            if message_id.len() > 256 {
                return Err(RpcError::new(CODE_TOO_LARGE, "message_id is too large"));
            }
            let Some(m) = self.visible_message_locked(&user_id, &message_id) else {
                return Err(self.unknown_message(&message_id));
            };
            // A save of someone else's message in its own room may change
            // only the text its sender shares with the users it mentions
            // (ext:editors).
            if m.owner != user_id && m.room_id == room_id {
                let previous = self.snapshot(&m.id);
                editor = shares_text(&previous, &user_id);
                if editor && not_kept {
                    return Err(RpcError::new(
                        CODE_DENIED,
                        "Only the original author may delete this message",
                    ));
                }
                if editor && has_append(&previous) {
                    return Err(RpcError::new(
                        CODE_DENIED,
                        "Message text is still being written",
                    ));
                }
                if editor {
                    kept_reply = Some(reply_to_of(&previous).map(str::to_owned));
                }
            }
            let m = self.messages.get(&message_id).expect("visible message");
            // An admin or mod may delete anyone's message they can see, in
            // its room: a tombstone, still from its author (apron-server-
            // cloudflare #129).
            let moderator_delete = m.owner != user_id
                && !editor
                && deleting
                && m.room_id == room_id
                && self.users[&user_id].may_delete_any();
            // Someone else's message may otherwise only be moved, and only by
            // a moderator (MODERATOR_ROLES), who keeps its content as it was.
            if m.owner != user_id
                && !editor
                && !moderator_delete
                && (m.room_id == room_id || !self.users[&user_id].may_move_any())
            {
                return Err(RpcError::new(
                    CODE_DENIED,
                    "Only the original author may edit this message",
                ));
            }
            moving = m.owner != user_id && !editor && !moderator_delete;
            from = m.from.clone();
            current = Some(m.id.clone());
        }
        if self.visible_room_locked(&user_id, &room_id).is_none() {
            return Err(invalid_params("Unknown room"));
        }
        if let Some(current) = &current {
            // A private room's messages stay in it, and no other room's come
            // in (apron-server-cloudflare). A thread of a private room, or a
            // private thread, is private too.
            let from_room = &self.messages[current].room_id;
            if *from_room != room_id && (self.is_private(from_room) || self.is_private(&room_id)) {
                return Err(RpcError::new(
                    CODE_DENIED,
                    "Messages cannot be moved into or out of a private room",
                ));
            }
        }
        let deleted = parse_bool(&req.params, "deleted", false)?;
        if deleted && !replacing {
            return Err(invalid_params("New message cannot be deleted"));
        }
        let reply_id = match kept_reply {
            Some(kept) => kept,
            None => {
                let reply_id = parse_message_ref(&req.params, "reply_to")?;
                if let Some(id) = &reply_id {
                    let unchanged = current
                        .as_ref()
                        .map(|current| self.snapshot(current))
                        .and_then(|previous| reply_to_of(&previous).map(str::to_owned));
                    self.check_reference_locked(
                        &user_id,
                        &room_id,
                        id,
                        replacing.then_some(message_id.as_str()),
                        unchanged.as_deref(),
                    )?;
                }
                reply_id
            }
        };
        let previous: Option<Object> = current.as_ref().map(|id| self.snapshot(id));
        if deleted {
            body = None;
        } else {
            let Some(parsed) = body.as_mut() else {
                return Err(invalid_params("Message edit needs a body"));
            };
            if editor {
                // An editor's save reads only the text, and keeps every other
                // field of the body, with the stored embeds as they are, as
                // Cloudflare's sharedTextBody does.
                let text = match parsed.get("text") {
                    None => Json::from(""),
                    Some(Json::String(t)) if t.len() > self.config.frame.max_text_bytes => {
                        return Err(RpcError::new(CODE_TOO_LARGE, "body.text is too large"));
                    }
                    Some(t @ Json::String(_)) => t.clone(),
                    Some(_) => return Err(invalid_params("body.text must be a string")),
                };
                if text.as_str() == Some("") {
                    // A message left with no text loses itself when its last
                    // embed fails or ends with nothing (republish_locked).
                    return Err(invalid_params(
                        "Only the sender may empty this message's text",
                    ));
                }
                let mut kept = previous
                    .as_ref()
                    .and_then(|p| p.get("body"))
                    .and_then(Json::as_object)
                    .cloned()
                    .unwrap_or_default();
                kept.insert("text".into(), text);
                *parsed = kept;
            } else {
                if !new_message {
                    validate_body(parsed, self.config.frame.max_text_bytes)?;
                }
                dedupe_mentions(parsed);
                normalize_body(parsed);
            }
            // A message needs text or embeds (§3.5.1); a deletion clears.
            if parsed["text"].as_str() == Some("") && parsed["embeds"].as_list().is_empty() {
                return Err(invalid_params("Message needs text or embeds"));
            }
        }
        // An editor's save sends no ext the server reads.
        let ext_write = if editor {
            ExtObject::new()
        } else {
            parse_ext(&req.params, "ext")?.0
        };
        // ext merges into the current snapshot's, and the limit applies to
        // the result (§4.12). A creation, and a save onto a tombstone,
        // merges into an empty ext, and a save with deleted: true drops it.
        let mut ext = ExtObject::new();
        if !deleted {
            let mut kept = ExtObject::new();
            if let Some(previous) = &previous {
                if !previous.get("deleted").is_some_and(Json::is_true) {
                    kept = ext_of(previous.get("ext"));
                }
            }
            // An editor's save keeps ext too, and edited_by names who saved
            // a snapshot when not its sender; requests do not set it. A
            // moderator's move changes no content, so it keeps the edited_by
            // of the text it moves.
            if editor {
                ext = kept;
                set_edited_by(&mut ext, Some(&user_id));
            } else {
                ext = merge_ext(&kept, &ext_write);
                if !moving {
                    set_edited_by(&mut ext, None);
                }
            }
        }
        if moving && !same_content(previous.as_ref(), deleted, body.as_ref(), &reply_id, &ext) {
            return Err(RpcError::new(
                CODE_DENIED,
                "Admins, mods and threaders may move someone else's message but not change it",
            ));
        }
        if !deleted && encoded_size(&Json::Ext(ext.clone())) > MAX_MESSAGE_EXT_BYTES {
            return Err(RpcError::new(
                CODE_TOO_LARGE,
                format!("The message's ext would be over {MAX_MESSAGE_EXT_BYTES} bytes"),
            ));
        }
        self.charge_post_locked(c, &user_id, Some(Category::Write))?;

        let log_id = self.next_id_locked();
        if !replacing {
            message_id = format_id(log_id);
        }
        // Embeds are resolved last: a new upload or live text embed reserves a
        // write.
        // An editor's save starts no upload or live text, and releases none.
        let mut written: Vec<Json> = Vec::new();
        if !editor {
            if let Some(body) = body.as_mut() {
                let (embeds, writes) =
                    self.resolve_embeds_locked(c, &message_id, previous.as_ref(), body)?;
                written = writes;
                body.insert("embeds".into(), embeds.into());
            }
            self.release_embeds_locked(previous.as_ref(), body.as_ref());
        }

        let mut snapshot = obj! {
            "message_id" => message_id.as_str(),
            "log_id" => format_id(log_id),
            "room_id" => room_id.as_str(),
            "from" => from.clone(),
        };
        if deleted {
            snapshot.insert("deleted".into(), true.into());
        } else {
            snapshot.insert("body".into(), body.unwrap_or_default().into());
        }
        if let Some(reply_id) = &reply_id {
            snapshot.insert(
                "reply_to".into(),
                obj! {"message_id" => reply_id.as_str()}.into(),
            );
        }
        if !ext.is_empty() {
            snapshot.insert("ext".into(), Json::Ext(ext));
        }

        if current.is_none() {
            self.messages.insert(
                message_id.clone(),
                MessageState {
                    id: message_id.clone(),
                    from,
                    owner: user_id.clone(),
                    ..MessageState::default()
                },
            );
        }
        let source = self.messages[&message_id].room_id.clone();
        let moved = self.commit_snapshot_locked(&message_id, snapshot.clone(), log_id);
        if deleted {
            self.redact_locked(&message_id);
        }
        if moved && !self.messages[&message_id].reactions.is_empty() {
            let elements = self.messages[&message_id].reaction_elements();
            let log_id = self.commit_reactions_locked(&message_id, elements);
            let m = self.messages.get_mut(&message_id).expect("message exists");
            for set in m.reactions.values_mut() {
                set.log_id = log_id;
            }
        }
        let moved_from = if moved { Some(source) } else { None };
        self.message_unread_locked(&message_id, previous.as_ref(), moved_from.as_deref());
        if !replacing {
            // The author's own message moves their read position (§4.9).
            self.unread_changed_locked(&user_id, &room_id);
        }
        self.wake_locked(&message_id, &snapshot, previous.as_ref());
        if previous.is_none() {
            self.webhook_for_message_locked(&message_id);
        }
        // A preview would change the embeds, which an editor's save keeps.
        if !editor {
            self.unfurl_locked(
                &user_id,
                &c.base_url,
                &message_id,
                previous.as_ref(),
                &snapshot,
            );
        }
        let mut result = obj! {"message_id" => message_id.as_str()};
        if !written.is_empty() {
            result.insert("embeds".into(), written.into());
        }
        c.send_result(req, result.clone().into());
        Ok((result.into(), true))
    }

    /// Logs and delivers a message snapshot, adding prev_log_id, in the
    /// message's room and, for a move, the previous one too; a move snapshot
    /// names the previous room in prev_room_id (§4.3.1). Reports whether the
    /// snapshot moved the message.
    pub fn commit_snapshot_locked(
        &mut self,
        message_id: &str,
        mut snapshot: Object,
        log_id: i64,
    ) -> bool {
        snapshot.remove("prev_room_id");
        let m = &self.messages[message_id];
        if m.log_id != 0 {
            snapshot.insert("prev_log_id".into(), format_id(m.log_id).into());
        }
        let destination = snapshot
            .get("room_id")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let mut rooms = vec![destination.clone()];
        let moved = !m.room_id.is_empty() && m.room_id != destination;
        if moved {
            let source = m.room_id.clone();
            rooms = vec![source.clone(), destination.clone()];
            // A move out of a room that some who see the destination cannot
            // see, such as a private one, does not name it to them.
            if !self.reveals_to(&destination, &source) {
                snapshot.insert("prev_room_id".into(), source.into());
            }
        }
        let (owner, first) = (m.owner.clone(), m.records.is_empty());
        let m = self.messages.get_mut(message_id).expect("message exists");
        m.log_id = log_id;
        m.room_id = destination.clone();
        m.cached = None;
        if !moved && first {
            if let Some(r) = self.rooms.get_mut(&destination) {
                if r.members.contains(&owner) {
                    r.active.insert(owner, log_id);
                }
            }
        }
        let mut record = LogRecord::new(log_id, RecordKind::Message, &snapshot);
        record.message = message_id.to_owned();
        let frame = Frame::from(raw_notification("message", &record.raw));
        self.messages
            .get_mut(message_id)
            .expect("message exists")
            .records
            .push(log_id);
        self.touch_message(message_id);
        self.append_locked(record, &rooms);
        self.deliver_locked(&frame, &rooms);
        moved
    }

    /// Publishes a server-made snapshot of a message, such as a finished
    /// upload or stream (§4.8.3): `edit` rewrites a copy of the current body,
    /// and nothing is published when it reports no change.
    pub fn republish_locked(&mut self, message_id: &str, edit: impl FnOnce(&mut Object) -> bool) {
        let mut snapshot = self.snapshot(message_id);
        if snapshot.get("deleted").is_some_and(Json::is_true) {
            return;
        }
        let Some(Json::Object(body)) = snapshot.get_mut("body") else {
            return;
        };
        if !edit(body) {
            return;
        }
        // A message left with neither text nor embeds, as by a failed write
        // or a live text that kept nothing, is a tombstone (Cloudflare's
        // rewriteEmbed).
        let text = body.get("text").and_then(Json::as_str).unwrap_or("");
        if text.is_empty()
            && body
                .get("embeds")
                .map(Json::as_list)
                .unwrap_or(&[])
                .is_empty()
        {
            tombstone(&mut snapshot);
        }
        let log_id = self.next_id_locked();
        snapshot.insert("log_id".into(), format_id(log_id).into());
        self.commit_snapshot_locked(message_id, snapshot, log_id);
    }

    /// Rewrites a deleted message's earlier snapshots into tombstones at
    /// their original log_ids (§4.4).
    pub fn redact_locked(&mut self, message_id: &str) {
        let ids = self
            .messages
            .get(message_id)
            .map(|m| m.records.clone())
            .unwrap_or_default();
        for id in ids {
            if let Some(record) = self.records.get_mut(&id) {
                record.rewrite(tombstone);
            }
            self.touch_record(id);
        }
    }

    /// Replaces the caller's complete reaction set on one message (§4.7).
    /// Duplicates collapse; an unchanged set logs nothing. The broadcast
    /// precedes the result (§1).
    pub fn react_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        // Cloudflare's commitReactions: the id, the emojis, then the id's size.
        let message_id = parse_string(&req.params, "message_id", false)
            .ok()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| invalid_params("message_id must be a non-empty string"))?;
        let emojis = parse_emojis(&req.params)?;
        if message_id.len() > 256 {
            return Err(RpcError::new(CODE_TOO_LARGE, "message_id is too large"));
        }
        let Some(user_id) = self.client_user(c) else {
            return Err(unauthenticated("reactions"));
        };
        self.note_bot_active_locked(&user_id);
        let Some(m) = self.visible_message_locked(&user_id, &message_id) else {
            return Err(self.unknown_message(&message_id));
        };
        let current: Vec<String> = m
            .reactions
            .get(&user_id)
            .map(|s| s.emojis.clone())
            .unwrap_or_default();
        // Clients hide a tombstone's reactions, so it takes no new ones.
        if !emojis.is_empty()
            && self
                .snapshot(&message_id)
                .get("deleted")
                .is_some_and(Json::is_true)
        {
            return Err(RpcError::new(
                CODE_DENIED,
                "You cannot react to a deleted message",
            ));
        }
        // A custom emoji key must be one the server has, or already in the
        // user's set on the message: a request carries the whole set, so a
        // removed emoji must not stop the user changing their other
        // reactions (ext:emoji).
        if let Some(key) = emojis.iter().find(|entry| {
            is_emoji_key(entry) && !current.contains(entry) && !self.has_custom_emoji(entry)
        }) {
            return Err(invalid_params(format!("{key} is not a custom emoji here")));
        }
        if !same_entries(&current, &emojis) {
            // As in Cloudflare's commitReactions: the cap after the custom
            // keys, and only for a change.
            if current.is_empty()
                && !emojis.is_empty()
                && self.messages[&message_id].reactions.len() >= MAX_REACTING_USERS
            {
                return Err(RpcError::new(
                    CODE_DENIED,
                    "This message has as many reactions as it can hold",
                ));
            }
            self.charge_post_locked(c, &user_id, Some(Category::Write))?;
            self.touch_message(&message_id);
            let from = self.users[&user_id].from();
            let log_id = self.commit_reactions_locked(
                &message_id,
                vec![obj! {"from" => from.clone(), "emojis" => emojis.clone()}.into()],
            );
            let author = self.messages[&message_id].owner.clone();
            self.webhook_for_reactions_locked(log_id, &current, &author);
            let m = self.messages.get_mut(&message_id).expect("message exists");
            if emojis.is_empty() {
                m.reactions.remove(&user_id);
            } else {
                m.reactions.insert(
                    user_id.clone(),
                    ReactionSet {
                        from,
                        emojis,
                        log_id,
                    },
                );
            }
        }
        let result = Object::new();
        c.send_result(req, result.clone().into());
        Ok((result.into(), true))
    }

    /// Logs and delivers one reactions record in the message's current room,
    /// and returns its log_id. Reaction sets carry no prev_log_id (§4.3.1).
    pub fn commit_reactions_locked(&mut self, message_id: &str, elements: Vec<Json>) -> i64 {
        let log_id = self.next_id_locked();
        let room_id = self.messages[message_id].room_id.clone();
        let record = LogRecord::new(
            log_id,
            RecordKind::Reactions,
            &obj! {
                "log_id" => format_id(log_id),
                "message_id" => message_id,
                "room_id" => room_id.as_str(),
                "reactions" => elements,
            },
        );
        let frame = Frame::from(raw_notification("reactions", &record.raw));
        self.append_locked(record, std::slice::from_ref(&room_id));
        self.deliver_locked(&frame, &[room_id]);
        log_id
    }
}

impl Server {
    pub(crate) fn save_message(
        self: &Arc<Self>,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        self.lock().save_message_locked(c, req)
    }
    pub(crate) fn react(
        self: &Arc<Self>,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        self.lock().react_locked(c, req)
    }
}

/// Reports whether a save keeps the content of previous, the snapshot it
/// replaces: its deletion, body, reply_to and merged ext.
fn same_content(
    previous: Option<&Object>,
    deleted: bool,
    body: Option<&Object>,
    reply_id: &Option<String>,
    ext: &ExtObject,
) -> bool {
    let Some(previous) = previous else {
        return false;
    };
    let was_deleted = previous.get("deleted").is_some_and(Json::is_true);
    // A snapshot stored before bodies were normalized compares as one.
    let previous_body = previous.get("body").and_then(Json::as_object).map(|b| {
        let mut b = b.clone();
        normalize_body(&mut b);
        b
    });
    deleted == was_deleted
        && match (body, previous_body.as_ref()) {
            (Some(body), Some(previous_body)) => json_equal(body, previous_body),
            (None, None) => true,
            _ => false,
        }
        && reply_id.as_deref() == reply_to_of(previous)
        && *ext == ext_of(previous.get("ext"))
}
