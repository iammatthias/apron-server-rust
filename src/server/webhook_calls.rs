//! Webhook calls (§4.9.4), as apron-server-cloudflare makes them: what each
//! endpoint's next call carries, kept in memory; one call at a time an
//! endpoint, on a thread, with what came meanwhile in the next; retries on
//! the schedule; and the connections a call's token signs in.

use std::collections::BTreeSet;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::thread;

use rust_stdlib::time::{self, Duration, Timer};

use super::client::Frame;
use super::limits::IpKey;
use super::protocol::*;
use super::push::Trigger;
use super::server::{Server, State};
use super::webhook::{self, limits, MAX_TOKEN_ROOMS};
use super::webhook_filters::reaction_change_selected;
use super::webhooks::{
    post_webhook, webhook_account, webhook_trigger_names, webhook_you, HookState, Mode, Post,
    Webhook,
};
use crate::obj;
use crate::ws;

/// The states a call's outcome may change: one paused or being verified
/// meanwhile keeps its state.
const CALLED_STATES: [HookState; 2] = [HookState::On, HookState::Failing];

/// A reaction set another user logged (§4.7), for trigger `reactions`.
#[derive(Clone)]
pub struct Reaction {
    /// The logged `reactions` record.
    pub record: Object,
    pub log_id: i64,
    pub room_id: String,
    pub message_id: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// The reacted message's author.
    pub author: String,
}

/// One thing a call carries: a new message with every trigger it may match
/// (`joined` before membership is checked as the call is made), a
/// reaction set, or a change to the account's rooms (§4.2.3).
#[derive(Clone, Default)]
pub struct Item {
    pub message: Option<(Object, i64)>,
    pub reasons: Trigger,
    pub reaction: Option<Reaction>,
    /// The logged membership a room change made: the record that called.
    pub membership: Option<(Object, i64)>,
    pub joined: Vec<Json>,
    pub left: Vec<Json>,
    pub users: Vec<Json>,
}

impl Item {
    fn room_id(&self) -> Option<String> {
        let room = |o: &Object| o.get("room_id").and_then(Json::as_str).map(str::to_owned);
        if let Some((m, _)) = &self.message {
            return room(m);
        }
        if let Some(r) = &self.reaction {
            return Some(r.room_id.clone());
        }
        self.membership.as_ref().and_then(|(m, _)| room(m))
    }
}

/// One endpoint's calls in memory.
#[derive(Default)]
pub struct Queue {
    pub items: Vec<Item>,
    /// While a call is being made, by the thread that drains the queue.
    pub running: bool,
    /// Records that matched were not sent: the next call has no `since`.
    pub gap: bool,
    /// Where the last call ended, the next call's `since`.
    pub since: Option<String>,
    /// Calls not made since the last call: an allowance was spent.
    pub skipped: i64,
    /// Records left out since the last call: limits::MESSAGES_PER_CALL
    /// already waited.
    pub overflow: i64,
    /// The retry a failed call waits for, which a registration again
    /// starts at once.
    pub waiting: Option<Timer>,
}

impl Queue {
    /// A call's `skipped`: those an allowance stopped, and the calls the
    /// records left out past MESSAGES_PER_CALL would have taken.
    fn skipped(&self) -> i64 {
        let per_call = limits::MESSAGES_PER_CALL as i64;
        self.skipped + (self.overflow + per_call - 1) / per_call
    }
}

/// Why a webhook token connection closes at its token's expiry.
pub const TOKEN_EXPIRED_REASON: &str = "Webhook token expired; sign in again";

/// What a connection signed in with a webhook call's token may send
/// (§4.9.4 `token`): post, react, show typing, read history and leave, in
/// the bot's rooms and those its call listed (TOKEN_ROOM_METHODS); list its
/// rooms, read or set its profile; ping, and auth, refused as on any
/// connection already signed in.
pub const TOKEN_METHODS: [&str; 9] = [
    "message",
    "reactions",
    "activity",
    "history",
    "room_leave",
    "room_list",
    "me",
    "ping",
    "auth",
];
pub const TOKEN_ROOM_METHODS: [&str; 5] =
    ["message", "reactions", "activity", "history", "room_leave"];

/// Why webhook_token_check stops a frame.
pub enum WebhookTokenCheck {
    /// Past the token's expiry: the connection closes.
    Expired,
    Refused(RpcError),
}

/// What a connection signed in with a webhook call's token may do.
pub struct TokenSession {
    pub expires_ms: i64,
    pub room_tags: Vec<Vec<u8>>,
    /// Closes the connection when the token expires.
    pub timer: Option<Timer>,
}

/// One line of a call's answer (run_webhook_frames): a frame, an object
/// with a `method`, with its `id` where that is a string and its method as
/// an error's subject where short and plain; or the error, without `id`,
/// that a connection sending the line would get.
enum Line {
    Frame {
        text: String,
        subject: String,
        id: Option<String>,
    },
    Fault(RpcError),
}

impl Line {
    fn parse(text: &str, frame: &FrameLimits) -> Line {
        let value = decode_non_null::<Json>(text.as_bytes()).unwrap_or(Json::Null);
        if let Some(object) = value.as_object() {
            if let Some(method) = object
                .get("method")
                .and_then(Json::as_str)
                .filter(|m| !m.is_empty())
            {
                return Line::Frame {
                    text: text.to_owned(),
                    subject: error_subject(method).to_owned(),
                    id: object.get("id").and_then(Json::as_str).map(str::to_owned),
                };
            }
        }
        match parse_request(text.as_bytes(), frame) {
            (_, Some(e)) => Line::Fault(e),
            (_, None) => Line::Fault(RpcError::new(CODE_INVALID_REQUEST, "Invalid request")),
        }
    }
}

/// What an error about a webhook token's or answer's frame names first:
/// its method where that is short and plain, for a program to split on.
fn error_subject(method: &str) -> &str {
    let plain = (1..=64).contains(&method.len())
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'));
    if plain {
        method
    } else {
        "method"
    }
}

/// An error reply (§1.1) as a value.
fn reply_json(id: Option<&str>, e: RpcError) -> Json {
    encode_json(&error_response(id, e))
        .and_then(|raw| decode_non_null::<Json>(&raw))
        .unwrap_or(Json::Null)
}

/// A frame sent to a connection that is an error reply (§1.1).
fn error_reply(frame: &[u8]) -> Option<Json> {
    let value = decode_non_null::<Json>(frame)?;
    let object = value.as_object()?;
    (!object.contains_key("method") && object.get("error").and_then(Json::as_object).is_some())
        .then_some(value)
}

/// A call, built under the lock and made off it.
struct Prepared {
    hook: Webhook,
    you: Object,
    since: Option<String>,
    fields: Object,
    token_rooms: Vec<String>,
    records: usize,
}

/// What call_fields_locked built.
struct Fields {
    fields: Object,
    token_rooms: Vec<String>,
    /// The records that called the webhook.
    records: usize,
    /// Each item's index among those that called it, where the call is cut
    /// in two to fit.
    called: Vec<usize>,
    /// A full call's last_log_id, and the newest record that called it.
    latest: i64,
    newest: i64,
    /// Past CALL_BYTES with all that may go to fit already gone.
    oversized: bool,
}

/// Whether a bot in `rooms` is kept from `room_id`: a private room it has
/// not joined, or a thread of one, which is private whatever its own flag
/// says (State::audience).
fn hidden_from(st: &State, room_id: &str, rooms: &BTreeSet<String>) -> bool {
    let mut id = room_id;
    while let Some(room) = st.rooms.get(id) {
        if room.private && !rooms.contains(id) {
            return true;
        }
        match room.parent.as_deref() {
            Some(parent) => id = parent,
            None => break,
        }
    }
    false
}

/// The triggers of a message in `room_id` that a bot in `rooms` may be
/// called for (§4.9.2): none in a private room it has not joined, and
/// `joined` only where it joined the room or the thread's parent.
fn reasons_seen(st: &State, why: Trigger, room_id: &str, rooms: &BTreeSet<String>) -> Trigger {
    let room = st.rooms.get(room_id);
    if hidden_from(st, room_id, rooms) {
        return Trigger::NONE;
    }
    if !(why & Trigger::JOINED).is_empty() && !rooms.contains(room_id) {
        let parent = room.and_then(|r| r.parent.as_deref());
        if !parent.is_some_and(|p| rooms.contains(p)) {
            return Trigger(why.0 & !Trigger::JOINED.0);
        }
    }
    why
}

/// Whether a bot in `rooms` may be called for a reaction set in `room_id`:
/// in a room it or the thread's parent joined, a private room only for its
/// members, and with `all_public_rooms`, while it holds the role bot, any
/// public room.
fn reaction_seen(st: &State, hook: &Webhook, room_id: &str, rooms: &BTreeSet<String>) -> bool {
    if rooms.contains(room_id) {
        return true;
    }
    let Some(room) = st.rooms.get(room_id) else {
        return false;
    };
    if hidden_from(st, room_id, rooms) {
        return false;
    }
    let all_public = hook.filters.as_ref().is_some_and(|f| f.all_public_rooms);
    if all_public
        && st
            .users
            .get(&hook.user_id)
            .is_some_and(|u| u.has_role(super::bots::BOT_ROLE))
    {
        return true;
    }
    room.parent.as_deref().is_some_and(|p| rooms.contains(p))
}

fn log_id_of(o: &Object) -> i64 {
    o.get("log_id")
        .and_then(Json::as_str)
        .and_then(|id| id.parse().ok())
        .unwrap_or(0)
}

fn user_id_in(o: &Object) -> Option<&str> {
    o.get("from")
        .and_then(Json::as_object)
        .and_then(|f| f.get("user_id"))
        .and_then(Json::as_str)
}

fn rooms_of(st: &State, user_id: &str) -> BTreeSet<String> {
    st.users
        .get(user_id)
        .map(|u| u.joined.clone())
        .unwrap_or_default()
}

impl State {
    /// The webhooks a new message calls (§4.9.4): each that is not its
    /// sender's and whose triggers it matches.
    pub fn webhook_for_message_locked(&mut self, message_id: &str) {
        if !self.webhooks_on() || self.hooks.map.is_empty() {
            return;
        }
        let snapshot = self.snapshot(message_id);
        let log_id = log_id_of(&snapshot);
        let room_id = snapshot
            .get("room_id")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let from = user_id_in(&snapshot).unwrap_or("").to_owned();
        if log_id == 0 || room_id.is_empty() {
            return;
        }
        let mentioned = super::messages::mentions(snapshot.get("body").and_then(Json::as_object));
        let reply_author = snapshot
            .get("reply_to")
            .and_then(Json::as_object)
            .and_then(|r| r.get("message_id"))
            .and_then(Json::as_str)
            .and_then(|id| self.messages.get(id))
            .map(|m| m.owner.clone());
        let private = self.is_private(&room_id);
        let hooks: Vec<Webhook> = self
            .hooks
            .map
            .values()
            .filter(|h| h.user_id != from)
            .cloned()
            .collect();
        for hook in hooks {
            let mut why = Trigger::JOINED;
            if mentioned.contains(&hook.user_id) {
                why |= Trigger::MENTIONS;
            }
            if private {
                why |= Trigger::PRIVATE;
            }
            if reply_author.as_deref() == Some(hook.user_id.as_str()) {
                why |= Trigger::REPLIES;
            }
            if (why & hook.triggers).is_empty() {
                continue;
            }
            // Matched but not sent: the next call leaves `since` out.
            if !hook.callable() {
                self.hooks
                    .queues
                    .entry(hook.endpoint_id.clone())
                    .or_default()
                    .gap = true;
                continue;
            }
            // Behind a call being made it waits among at most
            // MESSAGES_PER_CALL: a match that depends on membership is
            // checked first, so one the bot may not see takes no place.
            let depends = private || (why & hook.triggers & Trigger(!Trigger::JOINED.0)).is_empty();
            let running = self
                .hooks
                .queues
                .get(&hook.endpoint_id)
                .is_some_and(|q| q.running);
            if depends && running {
                why = reasons_seen(self, why, &room_id, &rooms_of(self, &hook.user_id));
                if (why & hook.triggers).is_empty() {
                    continue;
                }
            }
            let item = Item {
                message: Some((snapshot.clone(), log_id)),
                reasons: why,
                ..Item::default()
            };
            self.queue_webhook_locked(&hook, item);
        }
    }

    /// The webhooks another user's new reaction set calls (§4.9.2
    /// `reactions`): each called, holding the trigger, not the reactor's,
    /// whose filters select the change (ext:push_filters), in a room its
    /// bot can see. A record that re-logs sets, a moved message's, never
    /// comes here.
    pub fn webhook_for_reactions_locked(&mut self, log_id: i64, before: &[String], author: &str) {
        if !self.webhooks_on() || self.hooks.map.is_empty() {
            return;
        }
        let Some(record) = self.records.get(&log_id).map(|r| r.value()) else {
            return;
        };
        let sets = record
            .get("reactions")
            .map(Json::as_list)
            .unwrap_or_default();
        let [set] = sets else {
            return;
        };
        let set = set.as_object().cloned().unwrap_or_default();
        let reactor = user_id_in(&set).unwrap_or("").to_owned();
        let after: Vec<String> = set
            .get("emojis")
            .map(Json::as_list)
            .unwrap_or_default()
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_owned)
            .collect();
        let room_id = record
            .get("room_id")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let message_id = record
            .get("message_id")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let hooks: Vec<Webhook> = self
            .hooks
            .map
            .values()
            .filter(|h| h.user_id != reactor && !(h.triggers & Trigger::REACTIONS).is_empty())
            .cloned()
            .collect();
        for hook in hooks {
            let mine = author == hook.user_id;
            if !reaction_change_selected(hook.filters.as_ref(), before, &after, mine) {
                continue;
            }
            if !hook.callable() {
                self.hooks
                    .queues
                    .entry(hook.endpoint_id.clone())
                    .or_default()
                    .gap = true;
                continue;
            }
            if !reaction_seen(self, &hook, &room_id, &rooms_of(self, &hook.user_id)) {
                continue;
            }
            let item = Item {
                reaction: Some(Reaction {
                    record: record.clone(),
                    log_id,
                    room_id: room_id.clone(),
                    message_id: message_id.clone(),
                    before: before.to_vec(),
                    after: after.clone(),
                    author: author.to_owned(),
                }),
                ..Item::default()
            };
            self.queue_webhook_locked(&hook, item);
        }
    }

    /// A `room_update` with `joined` or `left` that a user's connections
    /// get: the record of the bot's own membership always calls its
    /// webhooks (§4.9.4), with the room in `joined` or `left`.
    pub fn webhook_room_change_locked(&mut self, user_id: &str, frame: &Frame) {
        if !self.webhooks_on() || !self.hooks.map.values().any(|h| h.user_id == user_id) {
            return;
        }
        let Some(value) = decode_object(frame) else {
            return;
        };
        if value.get("method").and_then(Json::as_str) != Some("room_update") {
            return;
        }
        let params = value
            .get("params")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        let list = |name: &str| params.get(name).map(|v| v.as_list().to_vec());
        let (joined, left) = (list("joined"), list("left"));
        if joined.is_none() && left.is_none() {
            return;
        }
        let membership = list("memberships")
            .and_then(|m| m.first().and_then(Json::as_object).cloned())
            .filter(|m| m.get("log_id").and_then(Json::as_str).is_some())
            .map(|m| {
                let id = log_id_of(&m);
                (m, id)
            });
        let hooks: Vec<Webhook> = self
            .hooks
            .map
            .values()
            .filter(|h| h.user_id == user_id)
            .cloned()
            .collect();
        for hook in hooks {
            if !hook.callable() {
                if membership.is_some() {
                    self.hooks
                        .queues
                        .entry(hook.endpoint_id.clone())
                        .or_default()
                        .gap = true;
                }
                continue;
            }
            let item = Item {
                membership: membership.clone(),
                joined: joined.clone().unwrap_or_default(),
                left: left.clone().unwrap_or_default(),
                users: list("users").unwrap_or_default(),
                ..Item::default()
            };
            self.queue_webhook_locked(&hook, item);
        }
    }

    /// Adds to a webhook's next call, and makes it now unless one is being
    /// made, whose end makes the next with all that came meanwhile. At most
    /// MESSAGES_PER_CALL wait; past that a record is left out and counted
    /// in `skipped`. Where the day's allowance is spent, the call it would
    /// make is skipped at once, and counted.
    fn queue_webhook_locked(&mut self, hook: &Webhook, item: Item) {
        let spent = self.hooks.calls.spent(&hook.user_id, &time::now());
        let q = self
            .hooks
            .queues
            .entry(hook.endpoint_id.clone())
            .or_default();
        if !q.running && spent {
            q.skipped += 1;
            q.gap = true;
            return;
        }
        if q.items.len() >= limits::MESSAGES_PER_CALL {
            q.overflow += 1;
            q.gap = true;
            return;
        }
        q.items.push(item);
        if q.running {
            return;
        }
        q.running = true;
        let Some(server) = self.server.upgrade() else {
            return;
        };
        let endpoint_id = hook.endpoint_id.clone();
        thread::spawn(move || server.drain_webhook(&endpoint_id));
    }

    /// Drops an endpoint's calls in memory.
    pub fn drop_webhook_queue_locked(&mut self, endpoint_id: &str) {
        // Fired rather than stopped, so the call waiting on it ends.
        if let Some(timer) = self
            .hooks
            .queues
            .remove(endpoint_id)
            .and_then(|q| q.waiting)
        {
            timer.reset(Duration::from_nanos(0));
        }
    }

    /// Retries at once a call that waits for its retry: the bot is back.
    pub fn retry_webhook_now_locked(&mut self, endpoint_id: &str) {
        if let Some(timer) = self
            .hooks
            .queues
            .get_mut(endpoint_id)
            .and_then(|q| q.waiting.take())
        {
            timer.reset(Duration::from_nanos(0));
        }
    }

    /// Closes a bot's connections signed in with a call's token (1008,
    /// `reason`) once none of its webhooks is called, the rule a token
    /// signs in by.
    pub fn close_webhook_tokens_locked(&mut self, user_id: &str, reason: &str) {
        if self.hooks.of_user(user_id).iter().any(|h| h.callable()) {
            return;
        }
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        for id in &u.clients {
            if let Some(conn) = self.clients.get(id).filter(|c| c.webhook.is_some()) {
                conn.client.close_with_code(1008, reason);
            }
        }
    }

    /// Takes the next call off an endpoint's queue and builds it: None when
    /// nothing is left to call, which ends the drain; Some(None) when what
    /// was taken makes no call.
    fn next_call_locked(&mut self, endpoint_id: &str) -> Option<Option<Prepared>> {
        let closed = self.closed;
        let q = self.hooks.queues.get_mut(endpoint_id)?;
        if q.items.is_empty() || closed {
            q.running = false;
            return None;
        }
        let take = q.items.len().min(limits::MESSAGES_PER_CALL);
        let items: Vec<Item> = q.items.drain(..take).collect();
        let hook = self.hooks.by_endpoint(endpoint_id).map(|(_, h)| h.clone());
        let Some(hook) = hook.filter(Webhook::callable) else {
            let gone = self.hooks.by_endpoint(endpoint_id).is_none();
            let q = self.hooks.queues.get_mut(endpoint_id).expect("held above");
            q.items.clear();
            q.gap = true;
            q.running = false;
            if gone {
                self.hooks.queues.remove(endpoint_id);
            }
            return None;
        };
        Some(self.build_call_locked(&hook, items))
    }

    /// Builds one call for `items` (§4.9.4). The later half of a call past
    /// limits::CALL_BYTES waits for the next call. Charged to the day's
    /// allowances here, as it is made, delivered or not; one past them is
    /// skipped, and counted.
    fn build_call_locked(&mut self, hook: &Webhook, mut items: Vec<Item>) -> Option<Prepared> {
        let now = time::now();
        let ep = hook.endpoint_id.clone();
        if self.hooks.calls.spent(&hook.user_id, &now) {
            let q = self.hooks.queues.get_mut(&ep)?;
            q.skipped += 1;
            q.gap = true;
            return None;
        }
        // Gone, or no longer a bot: its records are dropped.
        let Some(u) = self.users.get(&hook.user_id).filter(|u| webhook_account(u)) else {
            self.hooks.queues.get_mut(&ep)?.gap = true;
            return None;
        };
        let you = webhook_you(u);
        let rooms = u.joined.clone();
        loop {
            let built = self.call_fields_locked(hook, &rooms, &mut items, &you)?;
            if built.oversized && built.called.len() > 1 {
                let cut = built.called[built.called.len().div_ceil(2)];
                if cut > 0 {
                    let rest: Vec<Item> = items.drain(cut..).collect();
                    self.hooks.queues.get_mut(&ep)?.items.splice(0..0, rest);
                    continue;
                }
            }
            if !self.hooks.calls.charge(&hook.user_id, &now) {
                let q = self.hooks.queues.get_mut(&ep)?;
                q.skipped += 1;
                q.gap = true;
                return None;
            }
            let q = self.hooks.queues.get_mut(&ep)?;
            let since = if q.gap { None } else { q.since.clone() };
            q.gap = false;
            q.skipped = 0;
            q.overflow = 0;
            // The next call says where this one ended, delivered or not: a
            // full call's last_log_id, a thin call's latest_log_id.
            let marker = if hook.mode == Mode::Thin {
                built.newest
            } else {
                built.latest
            };
            if marker > 0 {
                q.since = Some(format_id(marker));
            }
            return Some(Prepared {
                hook: hook.clone(),
                you: you.clone(),
                since,
                fields: built.fields,
                token_rooms: built.token_rooms,
                records: built.records,
            });
        }
    }

    /// The fields of a call for `items`, with only what the bot may see.
    /// Items in rooms past the MAX_TOKEN_ROOMS a token names go back to the
    /// queue, and those that call nothing now are dropped.
    fn call_fields_locked(
        &mut self,
        hook: &Webhook,
        rooms: &BTreeSet<String>,
        items: &mut Vec<Item>,
        you: &Object,
    ) -> Option<Fields> {
        let mut matched: Vec<(String, Trigger)> = Vec::new();
        let mut messages: Vec<(Object, i64)> = Vec::new();
        let mut memberships: Vec<(Object, i64)> = Vec::new();
        let mut reactions: Vec<Reaction> = Vec::new();
        let (mut joined, mut left, mut listed) = (Vec::new(), Vec::new(), Vec::new());
        let mut newest = 0i64;
        // The rooms the call lists, which its token names, with the newest
        // record of each, in the order first met.
        let mut call_rooms: Vec<(String, i64)> = Vec::new();
        let note_room = |call_rooms: &mut Vec<(String, i64)>, room: &str, id: i64| match call_rooms
            .iter_mut()
            .find(|(r, _)| r == room)
        {
            Some(entry) => entry.1 = entry.1.max(id),
            None => call_rooms.push((room.to_owned(), id)),
        };
        let mut called: Vec<usize> = Vec::new();
        let mut index = 0;
        while index < items.len() {
            let item = &items[index];
            let mut why = item.reasons;
            if let Some((m, _)) = &item.message {
                let room = m.get("room_id").and_then(Json::as_str).unwrap_or("");
                why = reasons_seen(self, why, room, rooms);
                if (why & hook.triggers).is_empty() {
                    items.remove(index);
                    continue;
                }
            }
            // The registration as it is now: its trigger and filters may
            // have changed while the set waited.
            if let Some(r) = &item.reaction {
                let mine = r.author == hook.user_id;
                if (hook.triggers & Trigger::REACTIONS).is_empty()
                    || !reaction_change_selected(hook.filters.as_ref(), &r.before, &r.after, mine)
                    || !reaction_seen(self, hook, &r.room_id, rooms)
                {
                    items.remove(index);
                    continue;
                }
            }
            let room = item.room_id();
            if let Some(room) = &room {
                if !call_rooms.iter().any(|(r, _)| r == room) && call_rooms.len() >= MAX_TOKEN_ROOMS
                {
                    let rest: Vec<Item> = items.drain(index..).collect();
                    self.hooks
                        .queues
                        .get_mut(&hook.endpoint_id)?
                        .items
                        .splice(0..0, rest);
                    break;
                }
            }
            let item = items[index].clone();
            if let Some((m, id)) = &item.membership {
                if !memberships.iter().any(|(_, held)| held == id) {
                    memberships.push((m.clone(), *id));
                }
                newest = newest.max(*id);
                if let Some(room) = &room {
                    note_room(&mut call_rooms, room, *id);
                }
            }
            joined.extend(item.joined);
            left.extend(item.left);
            listed.extend(item.users);
            if let Some(r) = item.reaction {
                called.push(index);
                newest = newest.max(r.log_id);
                note_room(&mut call_rooms, &r.room_id, r.log_id);
                reactions.push(r);
            }
            if let Some((m, id)) = item.message {
                called.push(index);
                let message_id = m
                    .get("message_id")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                match matched.iter_mut().find(|(held, _)| *held == message_id) {
                    Some(entry) => entry.1 |= why,
                    None => matched.push((message_id, why)),
                }
                newest = newest.max(id);
                note_room(&mut call_rooms, room.as_deref().unwrap_or(""), id);
                messages.push((m, id));
            }
            index += 1;
        }
        if messages.is_empty() && joined.is_empty() && left.is_empty() && reactions.is_empty() {
            return None;
        }
        // A full call's snapshot of each reacted message, a tombstone
        // included, which helps read the sets: not among the records that
        // called it, but its room is one of the call's.
        let mut snapshots: Vec<(Object, i64)> = Vec::new();
        if hook.mode == Mode::Full {
            let mut carried: BTreeSet<i64> = messages.iter().map(|(_, id)| *id).collect();
            let mut seen: BTreeSet<String> = BTreeSet::new();
            for r in &reactions {
                if !seen.insert(r.message_id.clone()) {
                    continue;
                }
                let current = self.snapshot(&r.message_id);
                let id = log_id_of(&current);
                if id == 0 || carried.contains(&id) {
                    continue;
                }
                let room = current
                    .get("room_id")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                if hidden_from(self, &room, rooms) {
                    continue;
                }
                if !call_rooms.iter().any(|(r, _)| *r == room) {
                    if call_rooms.len() >= MAX_TOKEN_ROOMS {
                        continue;
                    }
                    call_rooms.push((room, id));
                }
                carried.insert(id);
                snapshots.push((current, id));
            }
        }
        let token_rooms: Vec<String> = call_rooms.iter().map(|(r, _)| r.clone()).collect();
        memberships.sort_by_key(|(_, id)| *id);
        reactions.sort_by_key(|r| r.log_id);
        let bounds: Vec<i64> = [
            messages.first().map(|(_, id)| *id),
            messages.last().map(|(_, id)| *id),
            memberships.first().map(|(_, id)| *id),
            memberships.last().map(|(_, id)| *id),
            reactions.first().map(|r| r.log_id),
            reactions.last().map(|r| r.log_id),
        ]
        .into_iter()
        .flatten()
        .collect();
        let first = bounds.iter().min().copied().unwrap_or(0);
        let latest = bounds.iter().max().copied().unwrap_or(0);
        let records = messages.len() + reactions.len() + memberships.len();
        let skipped = self
            .hooks
            .queues
            .get(&hook.endpoint_id)
            .map(Queue::skipped)
            .unwrap_or(0);
        let mut fields = Object::new();
        if skipped > 0 {
            fields.insert("skipped".into(), skipped.into());
        }
        let done = |fields: Object, oversized: bool| Fields {
            fields,
            token_rooms: token_rooms.clone(),
            records,
            called: called.clone(),
            latest,
            newest,
            oversized,
        };
        if hook.mode == Mode::Thin {
            if newest > 0 {
                fields.insert("latest_log_id".into(), format_id(newest).into());
            }
            let thin: Vec<Json> = call_rooms
                .iter()
                .map(|(room, id)| {
                    let head = self.rooms.get(room).map(|r| r.latest_id).unwrap_or(0);
                    obj! {"room_id" => room.as_str(), "latest_log_id" => format_id(head.max(*id))}
                        .into()
                })
                .collect();
            if !thin.is_empty() {
                fields.insert("rooms".into(), thin.into());
            }
            return Some(done(fields, false));
        }
        let mut users: Vec<String> = vec![hook.user_id.clone()];
        let note_user = |users: &mut Vec<String>, m: &Object| {
            if let Some(id) = user_id_in(m) {
                if !users.iter().any(|u| u == id) {
                    users.push(id.to_owned());
                }
            }
        };
        let mut bare: Vec<(Object, i64)> = Vec::new();
        let mut out: Vec<(Object, i64)> = Vec::new();
        for (m, id) in &messages {
            note_user(&mut users, m);
            bare.push((m.clone(), *id));
            let mut shown = m.clone();
            // The message it replies to, as a full snapshot where retained
            // and not deleted, as Cloudflare's webhooks.message gives it; and
            // only where the bot sees it, as a reply stored under an earlier
            // rule may name a message in a private room it is not in.
            let reply = m
                .get("reply_to")
                .and_then(Json::as_object)
                .and_then(|r| r.get("message_id"))
                .and_then(Json::as_str)
                .filter(|id| self.visible_message_locked(&hook.user_id, id).is_some())
                .map(|id| self.snapshot(id));
            if let Some(target) =
                reply.filter(|t| !t.is_empty() && !t.get("deleted").is_some_and(Json::is_true))
            {
                note_user(&mut users, &target);
                shown.insert("reply_to".into(), target.into());
            }
            out.push((shown, *id));
        }
        for (s, _) in &snapshots {
            note_user(&mut users, s);
        }
        for r in &reactions {
            for set in r
                .record
                .get("reactions")
                .map(Json::as_list)
                .unwrap_or_default()
            {
                if let Some(set) = set.as_object() {
                    note_user(&mut users, set);
                }
            }
        }
        let in_order = |list: &[(Object, i64)]| -> Vec<Json> {
            let mut all: Vec<(Object, i64)> = list.to_vec();
            all.extend(snapshots.iter().cloned());
            if !snapshots.is_empty() {
                all.sort_by_key(|(_, id)| *id);
            }
            all.into_iter().map(|(m, _)| m.into()).collect()
        };
        let room_list: Vec<Json> = token_rooms
            .iter()
            .filter_map(|room| self.rooms.get(room))
            .map(|r| r.params(self.history_floor).into())
            .collect();
        let mut user_list: Vec<Object> = users
            .iter()
            .filter(|id| **id != hook.user_id)
            .filter_map(|id| self.users.get(id))
            .map(|u| u.profile())
            .collect();
        for user in &listed {
            let Some(user) = user.as_object() else {
                continue;
            };
            let Some(id) = user.get("user_id").and_then(Json::as_str) else {
                continue;
            };
            if id == hook.user_id || users.iter().any(|u| u == id) {
                continue;
            }
            users.push(id.to_owned());
            user_list.push(user.clone());
        }
        let id_of = |o: &Object| {
            o.get("user_id")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned()
        };
        user_list.sort_by_key(id_of);
        if first > 0 {
            fields.insert("first_log_id".into(), format_id(first).into());
            fields.insert("last_log_id".into(), format_id(latest).into());
        }
        if !matched.is_empty() {
            let matches: Vec<Json> = matched
                .iter()
                .map(|(id, why)| {
                    obj! {"message_id" => id.as_str(), "triggers" => webhook_trigger_names(*why)}
                        .into()
                })
                .collect();
            fields.insert("matches".into(), matches.into());
        }
        if !out.is_empty() || !snapshots.is_empty() {
            fields.insert("messages".into(), in_order(&out).into());
        }
        let list = |items: Vec<Object>| -> Json {
            items
                .into_iter()
                .map(Json::from)
                .collect::<Vec<Json>>()
                .into()
        };
        if !reactions.is_empty() {
            fields.insert(
                "reactions".into(),
                list(reactions.iter().map(|r| r.record.clone()).collect()),
            );
        }
        if !memberships.is_empty() {
            fields.insert(
                "memberships".into(),
                list(memberships.iter().map(|(m, _)| m.clone()).collect()),
            );
        }
        if !room_list.is_empty() {
            fields.insert("rooms".into(), room_list.into());
        }
        if !joined.is_empty() {
            fields.insert("joined".into(), joined.into());
        }
        if !left.is_empty() {
            fields.insert("left".into(), left.into());
        }
        if !user_list.is_empty() {
            fields.insert("users".into(), list(user_list));
        }
        // Within CALL_BYTES: first each reply_to bare, then without the
        // rooms and users that only help read the call, then (by the
        // caller) the later records put back for the next call.
        let size = |fields: &Object| {
            let mut params = obj! {
                "server" => hook.server.as_str(), "you" => you.clone(), "attempt" => 3i64,
                "since" => "0".repeat(20),
                "token" => "t".repeat(webhook::TOKEN_MAX_CHARS), "token_expires" => "0".repeat(13),
            };
            params.extend(fields.clone());
            encode_json(&obj! {"method" => "webhook", "params" => params}).map_or(0, |b| b.len())
        };
        if size(&fields) > limits::CALL_BYTES && !out.is_empty() {
            fields.insert("messages".into(), in_order(&bare).into());
        }
        if size(&fields) > limits::CALL_BYTES {
            fields.remove("rooms");
            fields.remove("users");
        }
        let mut oversized = size(&fields) > limits::CALL_BYTES;
        if oversized && called.len() <= 1 && !snapshots.is_empty() {
            // One record that still does not fit: without the snapshot
            // that only helps read it.
            if bare.is_empty() {
                fields.remove("messages");
            } else {
                fields.insert(
                    "messages".into(),
                    list(bare.iter().map(|(m, _)| m.clone()).collect()),
                );
            }
            oversized = size(&fields) > limits::CALL_BYTES;
        }
        Some(done(fields, oversized))
    }
}

impl State {
    /// Signs a bot in with a webhook call's token (§4.9.4 `token`, §3.2.1),
    /// from any origin: one this server signed that has not expired, for an
    /// account that is still a bot and holds a webhook that is called. The
    /// connection may then send only TOKEN_METHODS, in the bot's rooms and
    /// those the token names, until the token expires, when it closes. It
    /// keeps no credential and gets no token.
    pub fn authenticate_webhook_token_locked(
        &mut self,
        c: &Arc<super::client::Client>,
        req: &Request,
        token: &str,
    ) -> Result<Json, RpcError> {
        let signed_in = self
            .client_user(c)
            .is_some_and(|id| self.users.get(&id).is_some_and(|u| u.persists()));
        if signed_in {
            return Err(RpcError::new(
                CODE_DENIED,
                "You are already signed in, reconnect to switch accounts",
            ));
        }
        let invalid = || {
            RpcError::new(
                CODE_DENIED,
                "auth: this webhook token is not valid or has expired",
            )
        };
        if !self.webhooks_on() || token.len() > webhook::TOKEN_MAX_CHARS {
            return Err(invalid());
        }
        let now = time::now().unix_milli();
        let grant = webhook::verify_token(&self.hooks.keys, token, now).ok_or_else(invalid)?;
        let account = self.users.get(&grant.user_id).is_some_and(webhook_account);
        let called = self
            .hooks
            .of_user(&grant.user_id)
            .iter()
            .any(|h| h.callable());
        if grant.created_ms != 0 || !account || !called {
            return Err(invalid());
        }
        let sign_in = self.client_user(c).as_deref() != Some(grant.user_id.as_str());
        let result =
            self.switch_user_locked(c, req, &grant.user_id, Object::new(), sign_in, false, None)?;
        let server = self.server.clone();
        let client = c.clone();
        let wait = Duration::from_millis((grant.expires_ms - now).max(0));
        let timer = time::after_func(wait, move || {
            let Some(server) = server.upgrade() else {
                return;
            };
            let st = server.lock();
            if st
                .clients
                .get(&client.id)
                .is_some_and(|conn| conn.webhook.is_some())
            {
                client.close_with_code(1008, TOKEN_EXPIRED_REASON);
            }
        });
        if let Some(conn) = self.clients.get_mut(&c.id) {
            conn.webhook = Some(TokenSession {
                expires_ms: grant.expires_ms,
                room_tags: grant.room_tags,
                timer: Some(timer),
            });
        }
        Ok(result.into())
    }

    /// Whether a frame from a connection a webhook call's token signed in
    /// goes on (§4.9.4): a method beyond TOKEN_METHODS is refused, and so
    /// is one of TOKEN_ROOM_METHODS in a room that is neither the bot's nor
    /// one the call listed; a frame that names a message acts in the
    /// message's room too, as it is now. Messages read `<method>: <reason>`.
    pub fn webhook_token_check(
        &self,
        c: &super::client::Client,
        req: &Request,
    ) -> Result<(), WebhookTokenCheck> {
        let Some(session) = self
            .clients
            .get(&c.id)
            .and_then(|conn| conn.webhook.as_ref())
        else {
            return Ok(());
        };
        if time::now().unix_milli() >= session.expires_ms {
            return Err(WebhookTokenCheck::Expired);
        }
        let method = req.method.as_str();
        let subject = error_subject(method);
        if method == "auth" {
            return Err(WebhookTokenCheck::Refused(RpcError::new(
                CODE_DENIED,
                "You are already signed in, reconnect to switch accounts",
            )));
        }
        if !TOKEN_METHODS.contains(&method) {
            return Err(WebhookTokenCheck::Refused(RpcError::new(
                CODE_DENIED,
                format!("{subject}: not allowed with a webhook token"),
            )));
        }
        if !TOKEN_ROOM_METHODS.contains(&method) {
            return Ok(());
        }
        let refusal = || {
            WebhookTokenCheck::Refused(RpcError::new(
                CODE_DENIED,
                format!("{subject}: a webhook token acts only in the bot's rooms and the rooms its call listed"),
            ))
        };
        let joined = self
            .client_user(c)
            .and_then(|id| self.users.get(&id))
            .map(|u| u.joined.clone())
            .unwrap_or_default();
        let in_scope = |room_id: &str| {
            joined.contains(room_id)
                || (room_id.len() <= 64
                    && webhook::token_names_room(&self.hooks.keys, &session.room_tags, room_id))
        };
        let room = match req.params.get("room_id") {
            Some(raw) => match decode_non_null::<String>(&raw.0) {
                Some(room) => Some(room),
                None => return Err(refusal()),
            },
            None if matches!(method, "message" | "activity") => {
                Some(super::server::DEFAULT_ROOM_ID.to_owned())
            }
            None => None,
        };
        if room.is_some_and(|room| !in_scope(&room)) {
            return Err(refusal());
        }
        if matches!(method, "message" | "reactions") {
            let message = req
                .params
                .get("message_id")
                .and_then(|raw| decode_non_null::<String>(&raw.0))
                .filter(|id| id.len() <= 64);
            if let Some(source) = message
                .and_then(|id| self.messages.get(&id))
                .map(|m| m.room_id.clone())
            {
                if !in_scope(&source) {
                    return Err(refusal());
                }
            }
        }
        Ok(())
    }
}

impl Server {
    /// Makes an endpoint's calls until nothing waits.
    pub(crate) fn drain_webhook(self: &Arc<Self>, endpoint_id: &str) {
        loop {
            let next = self.lock().next_call_locked(endpoint_id);
            match next {
                None => return,
                Some(None) => continue,
                Some(Some(call)) => self.make_call(call),
            }
        }
    }

    /// Waits for a retry: `delay`, or less when the bot is back
    /// (retry_webhook_now_locked). Whether the webhook is still called.
    fn wait_for_retry(self: &Arc<Self>, endpoint_id: &str, delay: Duration) -> bool {
        let (tx, rx) = sync_channel::<()>(1);
        {
            let mut st = self.lock();
            let Some(q) = st.hooks.queues.get_mut(endpoint_id) else {
                return false;
            };
            q.waiting = Some(time::after_func(delay, move || {
                let _ = tx.try_send(());
            }));
        }
        let _ = rx.recv();
        let mut st = self.lock();
        if let Some(q) = st.hooks.queues.get_mut(endpoint_id) {
            q.waiting = None;
        }
        !st.closed
            && st
                .hooks
                .by_endpoint(endpoint_id)
                .is_some_and(|(_, h)| h.callable())
    }

    /// Makes one call, retried on the schedule while it times out, cannot
    /// connect, or gets 429 or 5xx; 410 removes the registration. A 2xx is
    /// `on` again; a call given up is `failing`, and FAILING_AFTER in a row
    /// stop it. Each outcome is written only while the webhook is still
    /// `on` or `failing`, so a pause, removal or verification meanwhile
    /// stands. Each attempt carries a token of its own.
    fn make_call(self: &Arc<Self>, call: Prepared) {
        let Prepared {
            hook,
            you,
            since,
            mut fields,
            token_rooms,
            records,
        } = call;
        let (keys, client) = {
            let mut st = self.lock();
            (st.hooks.keys.clone(), st.webhook_client())
        };
        let Some(key) = keys.first() else {
            return;
        };
        let msg_id = webhook::new_webhook_id("msg_");
        let ttl_ms = self.config.webhook_token_ttl.as_nanos() / 1_000_000;
        let mut reason = String::new();
        for attempt in 1.. {
            let expires = time::now().unix_milli() + ttl_ms;
            // user_ids are never reissued (§3.3), so the token needs no
            // creation time to tell two accounts apart.
            let Ok(token) = webhook::sign_token(key, &hook.user_id, 0, expires, &token_rooms)
            else {
                return;
            };
            fields.insert("token".into(), token.into());
            fields.insert("token_expires".into(), format_id(expires).into());
            let mut params = obj! {"server" => hook.server.as_str(), "you" => you.clone(), "attempt" => attempt as i64};
            if let Some(since) = &since {
                params.insert("since".into(), since.as_str().into());
            }
            params.extend(fields.clone());
            let body =
                encode_json(&obj! {"method" => "webhook", "params" => params}).unwrap_or_default();
            let outcome = post_webhook(
                &client,
                self.config.webhook_timeout,
                Post {
                    url: &hook.url,
                    endpoint_id: &hook.endpoint_id,
                    msg_id: &msg_id,
                    body: &body,
                    keys: &keys,
                    challenge: None,
                    read_body: true,
                },
            );
            if outcome.ok() {
                let current =
                    self.lock()
                        .update_webhook_locked(&hook.endpoint_id, &CALLED_STATES, |h| {
                            h.state = HookState::On;
                            h.reason = None;
                            h.failures = 0;
                        });
                if let Some(current) = current {
                    if !outcome.body.is_empty() {
                        self.run_webhook_frames(
                            &current,
                            &outcome.body,
                            expires,
                            &token_rooms,
                            records,
                        );
                    }
                }
                return;
            }
            if outcome.status == 410 {
                let mut st = self.lock();
                if let Some((key, _)) = st.hooks.by_endpoint(&hook.endpoint_id) {
                    let key = key.clone();
                    st.remove_webhook_locked(&key);
                }
                return;
            }
            reason = outcome.describe("delivery");
            let delay = if outcome.retryable() {
                webhook::retry_delay(&outcome, attempt - 1, &self.config.webhook_retry_delays)
            } else {
                None
            };
            let Some(delay) = delay else {
                break;
            };
            if !self.wait_for_retry(&hook.endpoint_id, delay) {
                return;
            }
        }
        let mut st = self.lock();
        let given = st.update_webhook_locked(&hook.endpoint_id, &CALLED_STATES, |h| {
            h.state = HookState::Failing;
            h.failures += 1;
            h.reason = Some(reason);
        });
        if given.is_some_and(|h| h.stopped()) {
            st.close_webhook_tokens_locked(&hook.user_id, "Webhook stopped after its calls failed");
        }
    }

    /// Runs the frames of a call's 2xx answer as the bot (§4.9.4), one a
    /// line, on a connection in memory that the call's token signed in:
    /// no broadcast reaches it and it shows the bot as no more online. At
    /// most frames_allowed(records) run; a request past them, or after
    /// the connection closed, is refused, and none runs once the webhook
    /// is no longer called. The error replies, those for lines that are
    /// not frames included, go to the webhook in one error call.
    pub(super) fn run_webhook_frames(
        self: &Arc<Self>,
        hook: &Webhook,
        body: &[u8],
        expires_ms: i64,
        rooms: &[String],
        records: usize,
    ) {
        let text = String::from_utf8_lossy(body);
        let lines: Vec<Line> = text
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| Line::parse(line, &self.config.frame))
            .collect();
        if lines.is_empty() {
            return;
        }
        let allowed = webhook::frames_allowed(records);
        let mut errors = Vec::new();
        let note = |errors: &mut Vec<Json>, reply: Json| {
            if errors.len() < limits::ERRORS_PER_CALL {
                errors.push(reply);
            }
        };
        let (client, rx) = self.webhook_connection(hook);
        {
            let mut st = self.lock();
            let room_tags = st
                .hooks
                .keys
                .first()
                .map(|key| {
                    rooms
                        .iter()
                        .map(|room| webhook::room_tag(key, room))
                        .collect()
                })
                .unwrap_or_default();
            st.clients.insert(
                client.id,
                super::client::Conn::detached(
                    client.clone(),
                    &hook.user_id,
                    TokenSession {
                        expires_ms,
                        room_tags,
                        timer: None,
                    },
                ),
            );
        }
        let still_called = || {
            self.lock()
                .hooks
                .by_endpoint(&hook.endpoint_id)
                .is_some_and(|(_, h)| h.callable())
        };
        let (mut ran, mut stopped) = (0, false);
        for line in lines {
            let (frame, subject, id) = match line {
                Line::Fault(e) => {
                    note(&mut errors, reply_json(None, e));
                    continue;
                }
                Line::Frame { text, subject, id } => (text, subject, id),
            };
            if !still_called() {
                stopped = true;
                break;
            }
            // A frame past the size limit closes a socket that sends it,
            // so it closes this connection too.
            if frame.len() > self.config.frame.max_bytes {
                note(
                    &mut errors,
                    reply_json(
                        None,
                        RpcError::new(CODE_TOO_LARGE, "Frame exceeds the maximum size"),
                    ),
                );
                client
                    .close_with_code(ws::STATUS_MESSAGE_TOO_BIG, "Frame exceeds the maximum size");
                continue;
            }
            let closed = client.is_closing();
            if closed || ran >= allowed {
                let why = if closed {
                    format!("{subject}: not run, as the connection the response ran on closed")
                } else {
                    format!(
                        "{subject}: past the {allowed} frames that a response to this call may run"
                    )
                };
                // A notification gets no error, here as anywhere (§1.1).
                if let Some(id) = id {
                    note(
                        &mut errors,
                        reply_json(Some(&id), RpcError::new(CODE_DENIED, why)),
                    );
                }
                continue;
            }
            ran += 1;
            self.process_frame(&client, frame.as_bytes());
            for batch in rx.try_iter() {
                for sent in &batch.frames {
                    if let Some(reply) = error_reply(sent) {
                        note(&mut errors, reply);
                    }
                }
            }
        }
        self.lock().clients.remove(&client.id);
        if !errors.is_empty() && !stopped {
            let server = self.clone();
            let hook = hook.clone();
            thread::spawn(move || server.send_webhook_errors(&hook, errors));
        }
    }

    /// The connection in memory that a call's answer runs on, and what is
    /// queued to it.
    fn webhook_connection(
        &self,
        hook: &Webhook,
    ) -> (
        Arc<super::client::Client>,
        std::sync::mpsc::Receiver<super::client::OutboundBatch>,
    ) {
        // Room for every reply and notice of the frames one line runs,
        // drained after each.
        let (out, rx) = sync_channel(256);
        let base_url = if self.config.public_url.is_empty() {
            hook.server
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1)
                .trim_end_matches("/ws")
                .to_owned()
        } else {
            self.config.public_url.clone()
        };
        let client = Arc::new(super::client::Client::detached(
            ws::detached(),
            out,
            base_url,
            IpKey::webhook(&hook.user_id),
            &self.config,
        ));
        (client, rx)
    }

    /// An error call (§4.9.4): the error replies of a call's answer, with
    /// only `server` and `you`, signed as any call with its own
    /// `webhook-id`. Never retried, its response ignored, `since` not
    /// moved, and not charged to the day's calls, as at most one follows
    /// each call. Sent only while the webhook is still called; at most
    /// ERRORS_PER_CALL errors, halved while past CALL_BYTES.
    fn send_webhook_errors(self: &Arc<Self>, hook: &Webhook, errors: Vec<Json>) {
        let (current, you, keys, client) = {
            let mut st = self.lock();
            let Some((_, current)) = st.hooks.by_endpoint(&hook.endpoint_id) else {
                return;
            };
            if current.user_id != hook.user_id || !current.callable() {
                return;
            }
            let current = current.clone();
            let Some(you) = st.users.get(&hook.user_id).map(webhook_you) else {
                return;
            };
            (current, you, st.hooks.keys.clone(), st.webhook_client())
        };
        let mut kept = errors;
        kept.truncate(limits::ERRORS_PER_CALL);
        let body_of = |kept: &[Json]| {
            encode_json(&obj! {"method" => "webhook", "params" => obj! {
                "server" => current.server.as_str(),
                "you" => you.clone(),
                "errors" => kept.to_vec(),
            }})
            .unwrap_or_default()
        };
        let mut body = body_of(&kept);
        while body.len() > limits::CALL_BYTES && kept.len() > 1 {
            kept.truncate(kept.len().div_ceil(2));
            body = body_of(&kept);
        }
        post_webhook(
            &client,
            self.config.webhook_timeout,
            Post {
                url: &current.url,
                endpoint_id: &current.endpoint_id,
                msg_id: &webhook::new_webhook_id("msg_"),
                body: &body,
                keys: &keys,
                challenge: None,
                read_body: false,
            },
        );
    }
}
