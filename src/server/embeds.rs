//! Embeds (§4.8): the uploads and live text the server hosts, and their
//! write URLs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rust_stdlib::os::{self};
use rust_stdlib::path;
use rust_stdlib::time::{self, Duration, Timer};
use rust_stdlib_crypto::{rand, subtle};

use super::client::Client;
use super::commands::js_words;
use super::host_list::HostList;
use super::live_text::{terminal_og, LiveEnd, LiveKind, LiveText, LIVE_PATH};
use super::protocol::*;
use super::server::State;
use super::toggles::{Feature, UPLOADS_OFF};
use super::unfurl::Preview;
use crate::obj;

/// HTTP paths for embed content (§4.8.3). Write URLs carry a one-time
/// token; file URLs carry the embed_id and an unguessable secret, since HTTP
/// requests are not authenticated, and live text URLs the secret alone
/// (`LIVE_PATH`).
pub const WRITE_PATH: &str = "/write/";
pub const FILE_PATH: &str = "/files/";

/// Bounds body.embeds.
pub const MAX_EMBEDS_PER_MESSAGE: usize = 32;

/// Bounds how long one upload body may take to arrive.
pub const UPLOAD_READ_TIMEOUT: Duration = Duration::from_mins(15);

pub const LINK_KIND: &str = "link";

/// Names upload files, so stale ones can be told apart from anything else in
/// the directory.
pub const UPLOAD_SUFFIX: &str = ".upload";

/// What a hosted upload is for. It decides the upload's size limit and
/// types, whether eviction and retention may remove it, and how long
/// clients may cache it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EmbedPurpose {
    /// An embed of `EmbedState.message_id`.
    #[default]
    Message,
    /// The `/avatar` of this user (§4.8.6).
    Avatar(String),
    /// The server's avatar, from `/server avatar` (§3.1).
    ServerAvatar,
    /// The image of this custom emoji key, from `/emoji add` (ext:emoji).
    Emoji(String),
}

impl EmbedPurpose {
    /// Whether the upload is an image the server keeps apart from any
    /// message: one of AVATAR_TYPES, never evicted or expired.
    pub fn image(&self) -> bool {
        *self != EmbedPurpose::Message
    }

    /// The upload's Cache-Control, as on apron-server-cloudflare: a file
    /// never changes under its URL. Custom emoji and the server's avatar
    /// live until removed or replaced; a user's avatar is kept a week by
    /// browsers, so clients show it offline, and a day by shared caches, so
    /// one removed stops being served within a day; an attachment a week.
    pub(super) fn cache_control(&self) -> &'static str {
        match self {
            EmbedPurpose::ServerAvatar | EmbedPurpose::Emoji(_) => {
                "public, max-age=31536000, immutable"
            }
            EmbedPurpose::Avatar(_) => "public, max-age=604800, s-maxage=86400, immutable",
            EmbedPurpose::Message => "public, max-age=604800, immutable",
        }
    }
}

/// A message's live text while it is open (§4.8.3): pending until its write
/// arrives, then streaming until it ends.
#[derive(Debug)]
pub struct LiveEmbed {
    pub kind: LiveKind,
    pub owner: String,
    /// How long it may stream from its `PUT`: the owner's, decided at the
    /// start.
    pub max: rust_stdlib::time::Duration,
    /// What it keeps: a terminal's last bytes, or the bytes an append may
    /// add.
    pub limit: usize,
    /// When it ends at the latest: its write URL's expiry while pending,
    /// then its time limit.
    pub deadline: rust_stdlib::time::Time,
    /// A command's message, posted when the write arrives.
    pub post: Option<LivePost>,
    pub text: Arc<LiveText>,
}

/// What `/embed-terminal` and `/embed-append` post when their write
/// arrives: the room, the opening text, the reply, and the sender as the
/// message shows them.
#[derive(Clone, Debug)]
pub struct LivePost {
    pub room_id: String,
    pub text: String,
    pub reply_to: Option<String>,
    pub from: Object,
}

/// A server-hosted embed: an upload, live text, or a link preview
/// (`unfurl`). Other embed kinds are body content with only an embed_id.
/// A finished v9 `stream` embed keeps its `text` as owned fields. An embed
/// that is no longer in `State.embeds` was removed; its write, file, and
/// live text URLs are dead.
#[derive(Debug, Default)]
pub struct EmbedState {
    pub id: String,
    pub kind: String,
    /// The message the embed belongs to, for `EmbedPurpose::Message`.
    pub message_id: String,
    pub purpose: EmbedPurpose,
    /// The user who asked for an image write (`/avatar`, `/emoji`,
    /// `/server`), in memory only: a custom emoji needs them to hold an
    /// EMOJI_ROLES role still when the write finishes.
    pub uploader: String,
    pub base_url: String,
    pub secret: String,
    pub token: String,
    pub title: String,
    /// The sender's og.image.alt, kept in the server's og.
    pub alt: String,
    /// Expires an unused write URL, then bounds a live text's duration.
    pub timer: Option<Timer>,
    pub started: bool,
    pub finished: bool,
    /// The server fields restored on every save: an upload's url and og, a
    /// live text's url, a finished terminal's output, a v9 stream's text.
    pub owned: Object,
    /// The file holding a finished upload's content, `size` its length, and
    /// `seq` its place in `State.uploads`, oldest first.
    pub path: String,
    pub size: i64,
    pub seq: i64,
    pub content_type: String,
    pub live: Option<LiveEmbed>,
}

impl EmbedState {
    /// A link preview, whose image is hosted like an upload.
    pub fn is_link(&self) -> bool {
        self.kind == LINK_KIND
    }

    /// Ends the embed's live text, if it has one open.
    pub fn end_live(&self, why: LiveEnd) {
        if let Some(live) = &self.live {
            live.text.end(why);
        }
    }

    pub fn file_url(&self) -> String {
        format!("{}{FILE_PATH}{}/{}", self.base_url, self.id, self.secret)
    }

    pub fn live_url(&self) -> String {
        format!("{}{LIVE_PATH}{}", self.base_url, self.secret)
    }

    pub fn write_url(&self) -> String {
        format!("{}{WRITE_PATH}{}", self.base_url, self.token)
    }
}

fn embed_list(value: Option<&Json>) -> &[Json] {
    value.map(Json::as_list).unwrap_or(&[])
}

fn embed_id(embed: &Json) -> Option<&str> {
    embed.as_object()?.get("embed_id")?.as_str()
}

fn og_image_alt(og: Option<&Json>) -> String {
    og.and_then(Json::as_object)
        .and_then(|og| og.get("image"))
        .and_then(Json::as_object)
        .and_then(|image| image.get("alt"))
        .and_then(Json::as_str)
        .and_then(|alt| og_line(alt, OG_MEDIA_ALT_CODE_POINTS))
        .unwrap_or_default()
}

/// The fields of a sender's `og` this server keeps, as single lines of at
/// most this many code points (apron-server-cloudflare's OG_TEXT_FIELDS).
const OG_TEXT_FIELDS: [(&str, usize); 3] =
    [("title", 256), ("description", 512), ("site_name", 128)];

/// The media of a sender's `og` this server keeps from `og_media_hosts`, and
/// their bounds (apron-server-cloudflare's OG_MEDIA_*).
const OG_MEDIA_FIELDS: [&str; 3] = ["image", "video", "audio"];
const OG_MEDIA_URL_BYTES: usize = 2048;
const OG_MEDIA_TYPE_BYTES: usize = 128;
const OG_MEDIA_ALT_CODE_POINTS: usize = 512;
const OG_MEDIA_MAX_DIMENSION: i64 = 16_384;

/// The media hosts a sender's `og` may name when `--unfurl.media-hosts` is
/// not set: big platforms' own image CDNs, whose access logs whoever posts a
/// link cannot read, and which do not redirect elsewhere
/// (apron-server-cloudflare's DEFAULT_OG_MEDIA_HOSTS).
pub const DEFAULT_OG_MEDIA_HOSTS: [&str; 17] = [
    "i.ytimg.com",
    "img.youtube.com",
    "yt3.ggpht.com",
    "yt3.googleusercontent.com",
    "i.vimeocdn.com",
    "opengraph.githubassets.com",
    "repository-images.githubusercontent.com",
    "avatars.githubusercontent.com",
    "pbs.twimg.com",
    "cdn.bsky.app",
    "i.redd.it",
    "preview.redd.it",
    "external-preview.redd.it",
    "upload.wikimedia.org",
    "i.imgur.com",
    "static-cdn.jtvnw.net",
    "substackcdn.com",
];

pub fn default_og_media_hosts() -> HostList {
    HostList::of(&DEFAULT_OG_MEDIA_HOSTS)
}

/// Reads `--unfurl.media-hosts`: none given is DEFAULT_OG_MEDIA_HOSTS, and
/// only empty ones keep no media.
pub fn parse_og_media_hosts(entries: &[String]) -> Result<HostList, String> {
    match HostList::parse(entries, "--unfurl.media-hosts")? {
        Some(hosts) => Ok(hosts),
        None if entries.is_empty() => Ok(default_og_media_hosts()),
        None => Ok(HostList::default()),
    }
}

/// A sender's `og` media URL, kept only when it is `https:` on one of
/// `hosts`, without credentials or a port, and spelled so that a WHATWG URL
/// parser reads the same host: a host of letters, digits, dots and dashes
/// with no trailing dot, ended by `/`, `\`, `?` or `#`. A backslash before
/// the query reads as `/`, as browsers read it; other bytes outside
/// printable ASCII are percent-encoded, as browsers encode them.
fn og_media_url(raw: &str, hosts: &HostList) -> Option<String> {
    if raw.len() > OG_MEDIA_URL_BYTES {
        return None;
    }
    let scheme = raw.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &raw[8..];
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let host = rest[..end].to_ascii_lowercase();
    let host_ok = !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !host_ok || !hosts.allows(&host) {
        return None;
    }
    let mut url = format!("https://{host}");
    let path = &rest[end..];
    let query = path.find(['?', '#']).unwrap_or(path.len());
    if !path.starts_with(['/', '\\']) {
        url.push('/');
    }
    for (i, b) in path.bytes().enumerate() {
        match b {
            b'\\' if i < query => url.push('/'),
            0x21..=0x7e => url.push(b as char),
            _ => url.push_str(&format!("%{b:02X}")),
        }
    }
    Some(url)
}

/// A sender's `og` media object with a kept `url` (og_media_url) and its
/// bounded `type`, `width`, `height` and `alt`, or `None`.
fn og_media(value: &Json, hosts: &HostList) -> Option<Object> {
    let media = value.as_object()?;
    let url = og_media_url(media.get("url")?.as_str()?, hosts)?;
    let mut kept = obj! {"url" => url};
    if let Some(kind) = media.get("type").and_then(Json::as_str) {
        let valid = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
        };
        if kind.len() <= OG_MEDIA_TYPE_BYTES
            && kind
                .split_once('/')
                .is_some_and(|(a, b)| valid(a) && valid(b))
        {
            kept.insert("type".into(), kind.into());
        }
    }
    for field in ["width", "height"] {
        if let Some(&Json::Number(size)) = media.get(field) {
            if size.fract() == 0.0 && size > 0.0 && size <= OG_MEDIA_MAX_DIMENSION as f64 {
                kept.insert(field.into(), (size as i64).into());
            }
        }
    }
    if let Some(alt) = media
        .get("alt")
        .and_then(Json::as_str)
        .and_then(|alt| og_line(alt, OG_MEDIA_ALT_CODE_POINTS))
    {
        kept.insert("alt".into(), alt.into());
    }
    Some(kept)
}

/// Reduces a sender's `og` to its text fields, each one plain line, and its
/// media on one of `media_hosts`, so a client never loads media from a host
/// whose logs a sender may read; drops `og` when nothing is left. The
/// server's own og, of a link preview or upload, replaces it.
fn clean_og(embed: &mut Object, media_hosts: &HostList) {
    let Some(og) = embed.remove("og") else {
        return;
    };
    let Some(og) = og.as_object() else {
        return;
    };
    let mut clean = Object::new();
    for (field, max) in OG_TEXT_FIELDS {
        if let Some(line) = og
            .get(field)
            .and_then(Json::as_str)
            .and_then(|v| og_line(v, max))
        {
            clean.insert(field.into(), line.into());
        }
    }
    if !media_hosts.is_empty() {
        for field in OG_MEDIA_FIELDS {
            if let Some(media) = og.get(field).and_then(|v| og_media(v, media_hosts)) {
                clean.insert(field.into(), media.into());
            }
        }
    }
    if !clean.is_empty() {
        embed.insert("og".into(), clean.into());
    }
}

/// `value` as one line: controls and bidirectional overrides become spaces,
/// runs of whitespace one space, trimmed, and cut to `max` code points with
/// an ellipsis; `None` when nothing is left. Whitespace is JavaScript's, as
/// Cloudflare's ogLine reads it (js_words).
pub(super) fn og_line(value: &str, max: usize) -> Option<String> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let spaced: String = value
        .chars()
        .map(|c| if unsafe_char(c) { ' ' } else { c })
        .collect();
    let line = js_words(&spaced).collect::<Vec<_>>().join(" ");
    if line.is_empty() {
        return None;
    }
    if line.chars().count() <= max {
        return Some(line);
    }
    let cut: String = line.chars().take(max - 1).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// Drops an embed's `og.image`, and its `og` when nothing else is left.
fn without_image(embed: &mut Object) {
    let Some(og) = embed.get_mut("og").and_then(Json::as_object_mut) else {
        return;
    };
    og.remove("image");
    if og.is_empty() {
        embed.remove("og");
    }
}

/// Swaps one embed in a body for `update`, or removes it when `update` is
/// `None`. Reports whether the embed was present.
pub fn replace_embed(body: &mut Object, id: &str, update: Option<&dyn Fn(&mut Object)>) -> bool {
    let Some(Json::Array(embeds)) = body.get_mut("embeds") else {
        return false;
    };
    let Some(i) = embeds.iter().position(|e| embed_id(e) == Some(id)) else {
        return false;
    };
    match update {
        None => {
            embeds.remove(i);
            if embeds.is_empty() {
                body.remove("embeds");
            }
        }
        Some(update) => {
            if let Some(embed) = embeds[i].as_object_mut() {
                update(embed);
            }
        }
    }
    true
}

impl State {
    pub fn next_embed_id(&mut self) -> String {
        self.embed_number += 1;
        format!("embed_{}", self.embed_number)
    }

    /// Records `path`, of `size` bytes, as the finished file of hosted embed
    /// `id`, newest in the eviction order, and returns its file URL.
    pub fn host_file_locked(&mut self, id: &str, path: String, size: i64) -> String {
        self.upload_seq += 1;
        let seq = self.upload_seq;
        let e = self.embeds.get_mut(id).expect("a registered embed");
        e.finished = true;
        e.path = path;
        e.size = size;
        e.seq = seq;
        let url = e.file_url();
        self.uploads.insert((seq, id.to_owned()));
        self.upload_bytes += size;
        self.touch_embed(id);
        url
    }

    /// Registers a link preview of `url` as a hosted embed of a message,
    /// with `file` holding the preview's image, and returns the embed to
    /// append to the message's body.
    pub fn add_link_embed_locked(
        &mut self,
        message_id: &str,
        base_url: &str,
        url: &str,
        preview: &Preview,
        file: Option<String>,
    ) -> Object {
        let id = self.next_embed_id();
        self.embeds.insert(
            id.clone(),
            EmbedState {
                id: id.clone(),
                kind: LINK_KIND.into(),
                message_id: message_id.to_owned(),
                base_url: base_url.to_owned(),
                secret: rand::text(),
                started: true,
                finished: true,
                ..EmbedState::default()
            },
        );
        let image_url = match (file, &preview.image) {
            (Some(path), Some(image)) => {
                let e = self.embeds.get_mut(&id).expect("just registered");
                e.content_type = image.content_type.clone();
                Some(self.host_file_locked(&id, path, image.bytes.len() as i64))
            }
            _ => None,
        };
        let owned = obj! {"url" => url, "og" => preview.og(image_url.as_deref())};
        self.embeds.get_mut(&id).expect("just registered").owned = owned.clone();
        self.touch_embed(&id);
        let mut embed = obj! {"embed_id" => id.as_str(), "kind" => LINK_KIND};
        embed.extend(owned);
        embed
    }

    /// Applies embed identity (§4.8.2) to a submitted body. An embed with
    /// embed_id keeps that embed of the current snapshot, with its kind and
    /// server-owned fields restored from the server's records; a live
    /// text's takes only a terminal's new title. One without is new and gets
    /// an embed_id, and a new upload, terminal or append embed gets a write
    /// URL, listed in the second result (§4.8.3). A message has at most one
    /// append and starts at most one live text (§4.8.5). Senders' og keeps
    /// media only from Config.og_media_hosts.
    pub fn resolve_embeds_locked(
        &mut self,
        c: &Arc<Client>,
        message_id: &str,
        current: Option<&Object>,
        body: &mut Object,
    ) -> Result<(Vec<Json>, Vec<Json>), RpcError> {
        let submitted: Vec<Json> = embed_list(body.get("embeds")).to_vec();
        let mut previous: BTreeMap<String, Object> = BTreeMap::new();
        if let Some(current_body) = current
            .and_then(|c| c.get("body"))
            .and_then(Json::as_object)
        {
            for value in embed_list(current_body.get("embeds")) {
                if let (Some(embed), Some(id)) = (value.as_object(), embed_id(value)) {
                    previous.insert(id.to_owned(), embed.clone());
                }
            }
        }
        let kind_of = |value: &Json| {
            value
                .as_object()
                .and_then(|e| e.get("kind"))
                .and_then(Json::as_str)
                .map(str::to_owned)
        };
        let mut kept = BTreeSet::new();
        for (i, value) in submitted.iter().enumerate() {
            let Some(raw) = value.as_object().and_then(|e| e.get("embed_id")) else {
                continue;
            };
            let id = raw.as_str().unwrap_or("");
            // A live text's kind cannot change, nor another embed become one.
            let changed = previous.get(id).is_some_and(|before| {
                let (was, now) = (kind_of(&before.clone().into()), kind_of(value));
                was != now
                    && [&was, &now]
                        .iter()
                        .any(|k| k.as_deref().and_then(LiveKind::parse).is_some())
            });
            if changed || !previous.contains_key(id) || !kept.insert(id.to_owned()) {
                let shown = encode_json(raw)
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default();
                return Err(invalid_params(format!(
                    "body.embeds[{i}]: unknown embed_id {shown}"
                )));
            }
        }

        let live_kind = |value: &Json| kind_of(value).as_deref().and_then(LiveKind::parse);
        let appends = submitted
            .iter()
            .filter(|value| match embed_id(value) {
                None => live_kind(value) == Some(LiveKind::Append),
                Some(id) => previous[id].get("kind").and_then(Json::as_str) == Some("append"),
            })
            .count();
        if appends > 1 {
            return Err(invalid_params("Messages have at most one append embed"));
        }
        let fresh_live = submitted
            .iter()
            .filter(|value| embed_id(value).is_none() && live_kind(value).is_some())
            .count();
        if fresh_live > 1 {
            return Err(RpcError::new(
                CODE_DENIED,
                "Messages can start one live text (terminal or append) at a time",
            ));
        }
        let new_uploads = submitted
            .iter()
            .filter(|value| {
                embed_id(value).is_none()
                    && value
                        .as_object()
                        .and_then(|e| e.get("kind"))
                        .and_then(Json::as_str)
                        == Some("upload")
            })
            .count();
        if new_uploads > 0 {
            if !self.feature_on(Feature::Uploads) {
                return Err(RpcError::new(CODE_DENIED, UPLOADS_OFF));
            }
            let user_id = self.client_user(c).unwrap_or_default();
            self.charge_uploads_locked(&user_id, new_uploads as u32)?;
        }
        let mut embeds: Vec<Json> = Vec::with_capacity(submitted.len());
        let mut written: Vec<Json> = Vec::new();
        for value in submitted {
            let mut embed = value.as_object().cloned().unwrap_or_default();
            if let Some(id) = embed_id(&value).map(str::to_owned) {
                let before = &previous[&id];
                if let Some(kind) = before
                    .get("kind")
                    .and_then(Json::as_str)
                    .and_then(LiveKind::parse)
                {
                    // The server owns a live text's url and output, and a
                    // terminal's og (§4.8.1, §4.8.2); a terminal takes a new
                    // title, and its og with it.
                    let mut restored = before.clone();
                    restored.remove("title");
                    restored.remove("og");
                    if kind == LiveKind::Terminal {
                        let title = embed
                            .get("title")
                            .and_then(Json::as_str)
                            .and_then(|t| og_line(t, 256))
                            .unwrap_or_default();
                        restored.insert("og".into(), terminal_og(&title).into());
                        if !title.is_empty() {
                            restored.insert("title".into(), title.into());
                        }
                    }
                    if let Some(e) = self.embeds.get(&id) {
                        restored.extend(e.owned.clone());
                    }
                    embeds.push(restored.into());
                    continue;
                }
                if let Some(kind) = before.get("kind").cloned() {
                    embed.insert("kind".into(), kind);
                }
                clean_og(&mut embed, &self.config.og_media_hosts);
                embed.remove("write_url");
                if let Some(e) = self.embeds.get(&id) {
                    embed.remove("url");
                    embed.remove("text");
                    embed.extend(e.owned.clone());
                }
                embeds.push(embed.into());
                continue;
            }
            let kind = embed
                .get("kind")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(kind) = LiveKind::parse(&kind) {
                let user_id = self.client_user(c).unwrap_or_default();
                let text = body.get("text").and_then(Json::as_str).unwrap_or("").len();
                let limit = self.live_start_room_locked(&user_id, kind, text)?;
                let id = self.open_live_locked(c, &user_id, kind, message_id, limit)?;
                let e = self.embeds.get_mut(&id).expect("just opened");
                let mut live = obj! {"embed_id" => id.as_str(), "kind" => kind.as_str()};
                if kind == LiveKind::Terminal {
                    if let Some(title) = embed
                        .get("title")
                        .and_then(Json::as_str)
                        .and_then(|t| og_line(t, 256))
                    {
                        e.title = title.clone();
                        live.insert("title".into(), title.into());
                    }
                    live.insert("og".into(), terminal_og(&e.title).into());
                }
                live.extend(e.owned.clone());
                written.push(
                    obj! {"embed_id" => id.as_str(), "kind" => kind.as_str(), "write_url" => e.write_url()}
                        .into(),
                );
                embeds.push(live.into());
                continue;
            }
            let id = self.next_embed_id();
            let alt = og_image_alt(embed.get("og"));
            clean_og(&mut embed, &self.config.og_media_hosts);
            embed.remove("write_url");
            embed.insert("embed_id".into(), id.as_str().into());
            if kind == "upload" {
                embed.remove("url");
                embed.remove("text");
                let title = embed
                    .get("title")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_owned();
                let window = self.config.upload_start_timeout;
                self.new_write_locked(c, &id, &kind, message_id, window);
                let e = self.embeds.get_mut(&id).expect("just registered");
                e.alt = alt;
                e.title = title;
                written.push(
                    obj! {"embed_id" => id.as_str(), "kind" => kind.as_str(), "write_url" => e.write_url()}
                        .into(),
                );
            }
            embeds.push(embed.into());
        }
        Ok((embeds, written))
    }

    /// Registers a hosted embed awaiting its write. A write URL unused
    /// within `window` expires, and the embed is dropped.
    pub fn new_write_locked(
        &mut self,
        c: &Arc<Client>,
        id: &str,
        kind: &str,
        message_id: &str,
        window: Duration,
    ) {
        let token = rand::text();
        let server = self.server.clone();
        let expired = id.to_owned();
        let timer = time::after_func(window, move || {
            let Some(server) = server.upgrade() else {
                return;
            };
            let mut st = server.lock();
            if st.embeds.get(&expired).is_some_and(|e| !e.started) {
                st.fail_write_locked(&expired);
            }
        });
        self.embeds.insert(
            id.to_owned(),
            EmbedState {
                id: id.to_owned(),
                kind: kind.to_owned(),
                message_id: message_id.to_owned(),
                base_url: c.base_url.clone(),
                secret: rand::text(),
                token: token.clone(),
                timer: Some(timer),
                ..EmbedState::default()
            },
        );
        self.touch_embed(id);
        self.writes.insert(token, id.to_owned());
    }

    /// Deletes the hosted content of embeds a save removed from the current
    /// snapshot (§4.8.2); a `None` body, as for a tombstone, removes every
    /// embed.
    pub fn release_embeds_locked(&mut self, current: Option<&Object>, body: Option<&Object>) {
        let Some(current) = current else {
            return;
        };
        let remaining: BTreeSet<&str> = body
            .map(|b| embed_list(b.get("embeds")))
            .unwrap_or(&[])
            .iter()
            .filter_map(embed_id)
            .collect();
        let removed: Vec<String> = current
            .get("body")
            .and_then(Json::as_object)
            .map(|b| embed_list(b.get("embeds")))
            .unwrap_or(&[])
            .iter()
            .filter_map(embed_id)
            .filter(|id| !remaining.contains(id))
            .map(str::to_owned)
            .collect();
        for id in removed {
            self.remove_embed_locked(&id);
        }
    }

    /// Forgets a hosted embed and its content, invalidating its write, file,
    /// and live text URLs. A live text it had ends, publishing nothing.
    pub fn remove_embed_locked(&mut self, id: &str) {
        let Some(e) = self.embeds.remove(id) else {
            return;
        };
        if let Some(timer) = &e.timer {
            timer.stop();
        }
        if e.live.is_some() {
            e.end_live(LiveEnd::Removed);
            self.live_ids.remove(&e.secret);
        }
        if self.uploads.remove(&(e.seq, e.id.clone())) {
            self.upload_bytes -= e.size;
        }
        if !e.path.is_empty() {
            let _ = os::remove(&e.path);
        }
        self.writes.remove(&e.token);
        self.touch_embed(id);
    }

    /// Finishes a write that never started or failed: the embed is published
    /// out of its message (§4.8.3).
    pub fn fail_write_locked(&mut self, id: &str) {
        let message_id = self
            .embeds
            .get(id)
            .map(|e| e.message_id.clone())
            .unwrap_or_default();
        if self.messages.contains_key(&message_id) {
            self.republish_locked(&message_id, |body| replace_embed(body, id, None));
        }
        self.remove_embed_locked(id);
    }

    /// Records the hosted upload behind a user's avatar, deleting the content
    /// of the one it replaces.
    pub fn set_avatar_embed_locked(&mut self, user_id: &str, embed: Option<String>) {
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        if let Some(old) = u.avatar_embed.clone() {
            if Some(&old) != embed.as_ref() {
                self.remove_embed_locked(&old);
            }
        }
        if let Some(u) = self.users.get_mut(user_id) {
            u.avatar_embed = embed;
        }
        self.touch_user(user_id);
    }

    /// Totals the finished uploads of one message.
    pub fn message_upload_bytes_locked(&self, message_id: &str) -> i64 {
        self.uploads
            .iter()
            .filter_map(|(_, id)| self.embeds.get(id))
            .filter(|e| {
                e.message_id == message_id && !e.is_link() && e.purpose == EmbedPurpose::Message
            })
            .map(|e| e.size)
            .sum()
    }

    /// Removes hosted files, other than `keep`, while they exceed
    /// max_upload_storage_bytes: link preview images first, then the
    /// oldest message uploads. Each affected message is republished once:
    /// a link keeps its card without `og.image`, and an upload embed leaves
    /// the message, as for a failed write (§4.8.3). Avatars and custom emoji
    /// count toward the total but are never removed.
    pub fn evict_uploads_locked(&mut self, keep: &str) {
        let (links, uploads): (Vec<String>, Vec<String>) = self
            .uploads
            .iter()
            .map(|(_, id)| id.clone())
            .partition(|id| self.embeds.get(id).is_some_and(EmbedState::is_link));
        let mut evicted: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for id in links.into_iter().chain(uploads) {
            if self.upload_bytes <= self.config.max_upload_storage_bytes {
                break;
            }
            let Some(e) = self.embeds.get(&id) else {
                continue;
            };
            if id == keep || e.purpose.image() {
                continue;
            }
            let (message_id, link) = (e.message_id.clone(), e.is_link());
            if !evicted.contains_key(&message_id) {
                order.push(message_id.clone());
            }
            evicted
                .entry(message_id)
                .or_default()
                .push((id.clone(), link));
            if link {
                self.remove_link_image_locked(&id);
            } else {
                self.remove_embed_locked(&id);
            }
        }
        for message_id in order {
            if !self.messages.contains_key(&message_id) {
                continue;
            }
            let ids = &evicted[&message_id];
            self.republish_locked(&message_id, |body| {
                let mut changed = false;
                for (id, link) in ids {
                    let update: Option<&dyn Fn(&mut Object)> =
                        if *link { Some(&without_image) } else { None };
                    changed = replace_embed(body, id, update) || changed;
                }
                changed
            });
        }
    }

    /// Deletes a link preview's hosted image, keeping the preview.
    fn remove_link_image_locked(&mut self, id: &str) {
        let Some(e) = self.embeds.get_mut(id) else {
            return;
        };
        let path = std::mem::take(&mut e.path);
        let key = (e.seq, e.id.clone());
        let size = std::mem::take(&mut e.size);
        e.seq = 0;
        e.content_type.clear();
        without_image(&mut e.owned);
        if self.uploads.remove(&key) {
            self.upload_bytes -= size;
        }
        if !path.is_empty() {
            let _ = os::remove(&path);
        }
        self.touch_embed(id);
    }

    /// Resolves "embed_id/secret" from a file path.
    pub fn lookup_embed_locked(&self, path: &str) -> Option<&EmbedState> {
        let (id, secret) = path.split_once('/')?;
        let e = self.embeds.get(id)?;
        if subtle::constant_time_compare(secret.as_bytes(), e.secret.as_bytes()) != 1 {
            return None;
        }
        Some(e)
    }

    /// Removes upload files in the upload directory that no restored embed
    /// holds, such as those of a run without persistence.
    pub fn remove_stale_uploads(&self, keep: &BTreeSet<String>) {
        let pattern = path::join(&[self.upload_dir.as_str(), &format!("*{UPLOAD_SUFFIX}")]);
        for name in path::filepath::glob(&pattern).unwrap_or_default() {
            if !keep.contains(&name) {
                let _ = os::remove(&name);
            }
        }
    }
}
