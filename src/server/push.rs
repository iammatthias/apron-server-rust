//! Push (§4.9): registrations, their triggers (§4.9.2), the payload, and
//! their delivery to Web Push services (§4.9.3).

use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::sync::Arc;
use std::thread;

use rust_stdlib::net::netip::Addr;
use rust_stdlib::net::url;
use rust_stdlib::time::{self, Duration, Time};

use super::client::Client as Connection;
use super::host_list::HostList;
use super::messages::mentions;
use super::protocol::*;
use super::push_delivery::DoneFn;
use super::server::{Server, State};
use super::status::retry_after;
use super::users::UserState;
use super::webpush::{self, PushKeys};
use crate::obj;
use crate::rate::{every, Limiter};

pub const MAX_PUSH_TEXT_RUNES: usize = 200;
pub const MAX_PUSHES_PER_USER: usize = 5;
pub const MAX_PUSH_URL_BYTES: usize = 512;
/// Bounds the JSON payload every kind delivers (§4.9).
pub const MAX_PUSH_PAYLOAD_BYTES: usize = 2048;
/// Bound a registration's wake list: more names than MAX_TRIGGERS are
/// `denied`, and a name longer than MAX_TRIGGER_CHARS UTF-16 code units
/// (JavaScript's length) is `too_large`, as on Cloudflare.
pub const MAX_TRIGGERS: usize = 16;
pub const MAX_TRIGGER_CHARS: usize = 64;
/// How long a registration lasts unless registered again (§4.9); clients
/// register on each connection. PUSH_SWEEP_INTERVAL is how often expired
/// registrations are looked for.
pub const PUSH_EXPIRY: Duration = super::users::DORMANCY;
pub const PUSH_SWEEP_INTERVAL: Duration = Duration::from_hours(1);
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(10);
/// Deliveries run in lanes per push host, at most MAX_PUSH_PER_HOST at once
/// to one host, and at most MAX_CONCURRENT_PUSH_POST in all. A user has at
/// most MAX_PUSH_QUEUED_PER_USER deliveries waiting or running, a host
/// MAX_PUSH_QUEUED_PER_HOST, and the server MAX_PUSH_QUEUED; beyond them a
/// delivery is dropped, as pushes are best effort.
pub const MAX_CONCURRENT_PUSH_POST: usize = 32;
pub const MAX_PUSH_PER_HOST: usize = 8;
pub const MAX_PUSH_QUEUED_PER_USER: usize = 20;
pub const MAX_PUSH_QUEUED_PER_HOST: usize = 256;
pub const MAX_PUSH_QUEUED: usize = 1024;
/// Bounds the pushes delivered to one user in a UTC day: those the endpoint
/// accepted (2xx), and those still on their way.
pub const MAX_PUSHES_PER_USER_DAY: i64 = 1000;
/// `push_register` requests one user may make a minute, across their
/// connections, refused ones included (apron-server-cloudflare's
/// `registersPerUserMinute`).
pub const PUSH_REGISTERS_PER_MINUTE: i64 = 10;
/// The Topic of a push that carries only a count: the push service keeps
/// the newest undelivered one, so counts never land out of order. A push
/// with `read` has none, as each room's must arrive (§4.9.3).
pub const UNREAD_TOPIC: &str = "unread";
/// How much of a push service's answer is read so that its connection can
/// be reused.
pub const MAX_PUSH_RESPONSE_DRAIN: u64 = 64 << 10;

/// The browsers' own push services, which endpoints may name when
/// `--push.hosts` is not set (apron-server-cloudflare's `PUSH_HOSTS`).
pub const DEFAULT_PUSH_HOSTS: [&str; 5] = [
    "fcm.googleapis.com",
    "*.push.services.mozilla.com",
    "web.push.apple.com",
    "*.push.apple.com",
    "*.notify.windows.com",
];

/// The push services endpoints may name when `--push.hosts` is not set.
pub fn default_push_hosts() -> HostList {
    HostList::of(&DEFAULT_PUSH_HOSTS)
}

/// Reads `--push.hosts`: host names or `*.` suffixes, or a standalone `*`;
/// none gives DEFAULT_PUSH_HOSTS.
pub fn parse_push_hosts(entries: &[String]) -> Result<HostList, String> {
    Ok(HostList::parse(entries, "--push.hosts")?.unwrap_or_else(default_push_hosts))
}

/// A set of triggers (§4.9.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trigger(pub u8);

impl Trigger {
    pub const MENTIONS: Trigger = Trigger(1);
    pub const REPLIES: Trigger = Trigger(2);
    pub const PRIVATE: Trigger = Trigger(4);
    pub const JOINED: Trigger = Trigger(8);
    pub const UNREAD: Trigger = Trigger(16);
    /// Webhooks only (webhooks.rs): a change to a reaction set.
    pub const REACTIONS: Trigger = Trigger(32);
    pub const NONE: Trigger = Trigger(0);
    /// The triggers of a registration without `triggers`.
    pub const DEFAULT: Trigger = Trigger(1 | 2);
    /// The triggers that push with Urgency high; joined and unread are
    /// normal (§4.9.3).
    pub const URGENT: Trigger = Trigger(1 | 2 | 4);

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The triggers in the set, in advertised order.
    pub fn names(self) -> Vec<String> {
        TRIGGER_NAMES
            .iter()
            .filter(|(_, scope)| !(self & *scope).is_empty())
            .map(|(name, _)| (*name).to_owned())
            .collect()
    }
}

impl BitOr for Trigger {
    type Output = Trigger;
    fn bitor(self, other: Trigger) -> Trigger {
        Trigger(self.0 | other.0)
    }
}

impl BitOrAssign for Trigger {
    fn bitor_assign(&mut self, other: Trigger) {
        self.0 |= other.0;
    }
}

impl BitAnd for Trigger {
    type Output = Trigger;
    fn bitand(self, other: Trigger) -> Trigger {
        Trigger(self.0 & other.0)
    }
}

/// The triggers this server implements for webpush, in the order
/// `server.push.webpush.triggers` advertises them.
pub const TRIGGER_NAMES: [(&str, Trigger); 5] = [
    ("mentions", Trigger::MENTIONS),
    ("replies", Trigger::REPLIES),
    ("private", Trigger::PRIVATE),
    ("joined", Trigger::JOINED),
    ("unread", Trigger::UNREAD),
];

/// Reads a `triggers` list, ignoring triggers this server does not
/// implement (§4.9.2).
pub fn parse_triggers(names: &[String]) -> Trigger {
    let mut triggers = Trigger::NONE;
    for name in names {
        for (trigger_name, trigger) in TRIGGER_NAMES {
            if trigger_name == name {
                triggers |= trigger;
            }
        }
    }
    triggers
}

/// Reports whether s is the shape of a client's push_id (§4.9),
/// `^[A-Za-z0-9_-]{1,64}$`.
pub fn valid_push_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One push endpoint of a user (§4.9), identified by the user and its url,
/// keyed in `State.pushes` by `push_key`.
#[derive(Clone, Debug)]
pub struct PushRegistration {
    pub user_id: String,
    pub kind: String,
    pub url: String,
    pub push_id: String,
    /// The SHA-256 of the /invite-device token the registering connection
    /// signed in with, zero for none, so replacing that token removes only
    /// the registrations it made.
    pub device: [u8; 32],
    /// The subscription's keys, which encrypt the payload (§4.9.3).
    pub keys: PushKeys,
    pub triggers: Trigger,
    /// Why the latest delivery failed, while it is `failing` (§4.9.1): set
    /// when a delivery fails and cleared when one succeeds.
    pub failing: Option<String>,
    /// When the client last registered it; it expires PUSH_EXPIRY later.
    pub renewed: Time,
    /// The unread count the endpoint last accepted, -1 when none was since
    /// the server started; a count-only push is sent only when the count
    /// differs (§4.9.3). sent numbers the pushes handed to the deliverer and accepted
    /// the latest of them the endpoint accepted, so a push accepted late
    /// does not record an older count.
    pub last_unread: i64,
    pub sent: u64,
    pub accepted: u64,
    /// The count of the latest push sent, while in_flight: a count-only
    /// push for the same count waits on its outcome.
    pub pending_unread: i64,
    pub in_flight: bool,
    /// Tells this registration from a later one of the same user and url, so
    /// a delivery's outcome applies only to the registration it was sent
    /// for (Go compares the pointers).
    pub generation: u64,
}

impl Default for PushRegistration {
    fn default() -> PushRegistration {
        PushRegistration {
            user_id: String::new(),
            kind: "webpush".into(),
            url: String::new(),
            push_id: String::new(),
            device: [0; 32],
            keys: PushKeys::default(),
            triggers: Trigger::NONE,
            failing: None,
            renewed: time::now(),
            last_unread: -1,
            sent: 0,
            accepted: 0,
            pending_unread: 0,
            in_flight: false,
            generation: 0,
        }
    }
}

impl PushRegistration {
    /// Reports whether the registration has not expired at now.
    pub fn live(&self, now: &Time) -> bool {
        now.before(&self.renewed.add(PUSH_EXPIRY))
    }

    /// Reports whether the registration has the trigger `unread` (§4.9.2).
    pub fn takes_unread(&self) -> bool {
        !(self.triggers & Trigger::UNREAD).is_empty()
    }

    /// Its `state` and `reason` as a push_register result (§4.9.1).
    pub fn state(&self) -> Object {
        match &self.failing {
            Some(reason) => obj! {"state" => "failing", "reason" => reason.as_str()},
            None => obj! {"state" => "on"},
        }
    }
}

/// Identifies a registration in `State.pushes` and the store: its user and
/// url, which holds no space.
pub fn push_key(user_id: &str, url: &str) -> String {
    format!("{user_id} {url}")
}

/// The roles whose holders may wake for `joined` (§4.9.4), every message
/// in a room they joined: moderators, as apron-server-cloudflare's
/// JOINED_WAKE_ROLES.
pub const JOINED_WAKE_ROLES: [&str; 2] = ["admin", "mod"];

/// The `push` object of the server frame (§3.1, §4.9), None when it
/// offers no kind: each kind with its public configuration and triggers.
/// webpush's `joined` is listed only where the connection's user may push
/// for it, since a server advertises only the triggers it implements
/// (§4.9.2).
pub fn server_push_params(st: &State, joined: bool) -> Option<Object> {
    let mut push = Object::new();
    if let Some(vapid) = &st.vapid {
        let mut triggers = Trigger::URGENT | Trigger::UNREAD;
        if joined {
            triggers |= Trigger::JOINED;
        }
        push.insert(
            "webpush".into(),
            obj! {"vapid_key" => vapid.public.as_str(), "triggers" => triggers.names()}.into(),
        );
    }
    if st.webhooks_on() {
        push.insert("webhook".into(), st.webhook_config().into());
    }
    (!push.is_empty()).then_some(push)
}

impl UserState {
    /// How many pushes the user's endpoints accepted on now's UTC day.
    pub fn pushes_today_locked(&mut self, now: &Time) -> i64 {
        let day = now.utc().format("2006-01-02");
        if day != self.push_day {
            self.push_day = day;
            self.pushes_today = 0;
        }
        self.pushes_today
    }
}

impl State {
    /// Whether a user may be woken for `joined`: an account holding one of
    /// JOINED_WAKE_ROLES, and no bot, since has_any_role never holds for a
    /// bot.
    pub fn wakes_joined(&self, user_id: &str) -> bool {
        self.users
            .get(user_id)
            .is_some_and(|u| u.persists() && u.has_any_role(&JOINED_WAKE_ROLES))
    }

    /// The keys of a user's registrations, ordered by url.
    pub fn sorted_pushes(&self, user_id: &str) -> Vec<String> {
        let prefix = format!("{user_id} ");
        self.pushes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Whether a registration's url passes check_push_url as configured
    /// now: one kept from a wider --push.hosts, or from
    /// --push.allow-insecure, is passed over, as Cloudflare's claimPushes
    /// passes over one its endpoint check refuses.
    pub fn push_endpoint_allowed(&self, url: &str) -> bool {
        check_push_url(
            url,
            self.config.allow_insecure_push,
            &self.config.push_hosts,
        )
        .is_ok()
    }

    pub fn user_has_pushes(&self, user_id: &str) -> bool {
        !self.sorted_pushes(user_id).is_empty()
    }

    pub fn user_takes_unread(&self, user_id: &str) -> bool {
        self.sorted_pushes(user_id)
            .iter()
            .any(|k| self.pushes[k].takes_unread())
    }

    pub fn touch_push(&mut self, key: &str) {
        self.dirty.pushes.insert(key.to_owned());
    }

    /// Records a registration, replacing the user's registration of the
    /// same url. One of the same kind and p256dh is the same subscription,
    /// as Cloudflare matches a delivery's outcome on user, url and p256dh:
    /// it keeps its generation and its deliveries, so an outcome still on
    /// its way applies to it.
    pub fn add_push_locked(&mut self, mut p: PushRegistration) {
        let key = push_key(&p.user_id, &p.url);
        match self
            .pushes
            .get(&key)
            .filter(|old| old.kind == p.kind && old.keys.p256dh == p.keys.p256dh)
        {
            Some(old) => {
                p.generation = old.generation;
                p.last_unread = old.last_unread;
                p.sent = old.sent;
                p.accepted = old.accepted;
                p.pending_unread = old.pending_unread;
                p.in_flight = old.in_flight;
            }
            None => {
                p.generation = self.next_generation;
                self.next_generation += 1;
            }
        }
        self.pushes.insert(key.clone(), p);
        self.touch_push(&key);
    }

    /// The key of the registration of generation, sent_key unless a rename
    /// has moved it since, which keeps its generation.
    fn push_key_of(&self, sent_key: &str, generation: u64) -> Option<String> {
        if self
            .pushes
            .get(sent_key)
            .is_some_and(|p| p.generation == generation)
        {
            return Some(sent_key.to_owned());
        }
        self.pushes
            .iter()
            .find(|(_, p)| p.generation == generation)
            .map(|(key, _)| key.clone())
    }

    /// Forgets a registration. A user left without registrations has no
    /// unread counts kept.
    pub fn remove_push_locked(&mut self, key: &str) {
        let Some(p) = self.pushes.remove(key) else {
            return;
        };
        self.touch_push(key);
        if !self.user_has_pushes(&p.user_id) {
            if let Some(u) = self.users.get_mut(&p.user_id) {
                u.unread = None;
            }
            self.stop_badge_locked(&p.user_id);
        }
    }

    /// Forgets the user's webpush registrations whose device `which`
    /// selects, those --push.disable left unloaded included.
    pub fn remove_pushes_of_locked(&mut self, user_id: &str, which: impl Fn(&[u8; 32]) -> bool) {
        for key in self.sorted_pushes(user_id) {
            if which(&self.pushes[&key].device) {
                self.remove_push_locked(&key);
            }
        }
        let prefix = format!("{user_id} ");
        let parked: Vec<String> = self
            .parked_pushes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(_, p)| p.kind == "webpush" && which(&p.device_key()))
            .map(|(k, _)| k.clone())
            .collect();
        for key in parked {
            self.parked_pushes.remove(&key);
            self.touch_push(&key);
        }
    }

    /// Forgets the user's registrations that were not registered again
    /// within PUSH_EXPIRY.
    pub fn expire_pushes_locked(&mut self, user_id: &str, now: &Time) {
        for key in self.sorted_pushes(user_id) {
            if !self.pushes[&key].live(now) {
                self.remove_push_locked(&key);
            }
        }
    }

    /// Hands a payload carrying the count unread to the deliverer, unless
    /// the user has had MAX_PUSHES_PER_USER_DAY pushes today, counting
    /// those still on their way. A push the
    /// endpoint accepts, with a 2xx, counts toward them and records unread
    /// as the count the endpoint has, and ends its `failing`; one answered
    /// 403, 404 or 410 forgets the registration, and any other failure
    /// marks it `failing` with why (§4.9.1). A count-only push replaces one
    /// still waiting for the same registration.
    pub fn deliver_push_locked(
        &mut self,
        key: &str,
        unread: i64,
        payload: Vec<u8>,
        urgency: &'static str,
        count_only: bool,
    ) {
        let Some(p) = self.pushes.get(key) else {
            return;
        };
        if !self.push_endpoint_allowed(&p.url) {
            return;
        }
        let now = time::now();
        let Some(u) = self.users.get_mut(&p.user_id) else {
            return;
        };
        // Those still on their way count, so one round cannot pass the cap;
        // a count replacing one still waiting takes no more of it.
        let in_flight = self.push.queued_for(&p.user_id) as i64;
        let room = u.pushes_today_locked(&now) + in_flight < MAX_PUSHES_PER_USER_DAY;
        let seq = p.sent + 1;
        let registration = p.clone();
        let generation = p.generation;
        let server = self.server.clone();
        let sent_key = key.to_owned();
        let done: DoneFn = Box::new(move |status: u16| {
            let accepted = (200..300).contains(&status);
            // 404 and 410: the subscription is gone (RFC 8030 §7.3). 403:
            // the endpoint refuses this server's key, as after a key change.
            let gone = matches!(status, 403 | 404 | 410);
            let Some(server) = server.upgrade() else {
                return;
            };
            let mut st = server.lock();
            let held = st.push_key_of(&sent_key, generation);
            // A rename moved the registration while this push was on its
            // way. Cloudflare matches an outcome on the old user_id, so it
            // changes no state there: only the stranded in_flight is
            // cleared, and an accepted push still counts toward the day.
            if let Some(moved) = held.as_deref().filter(|k| *k != sent_key) {
                let moved = moved.to_owned();
                if let Some(p) = st.pushes.get_mut(&moved).filter(|p| p.sent == seq) {
                    p.in_flight = false;
                }
                if accepted {
                    if let Some(u) = st.users.get_mut(registration_user(&moved)) {
                        u.pushes_today_locked(&time::now());
                        u.pushes_today += 1;
                    }
                }
                return;
            }
            let done_key = held.clone().unwrap_or(sent_key);
            // Only the latest push sent decides the registration's state, as
            // Cloudflare notes a registration by its last push: an older one
            // answered late changes nothing but the count it carried.
            let (current, latest) = match held.and_then(|key| st.pushes.get_mut(&key)) {
                Some(p) if p.sent == seq => {
                    p.in_flight = false;
                    (true, true)
                }
                Some(_) => (true, false),
                None => (false, false),
            };
            if !accepted && !gone {
                if latest {
                    let reason = match status {
                        0 => "delivery: could not reach the push service".to_owned(),
                        _ => format!("delivery: HTTP {status} from the push service"),
                    };
                    if let Some(p) = st.pushes.get_mut(&done_key) {
                        if p.failing.as_deref() != Some(reason.as_str()) {
                            p.failing = Some(reason);
                            st.touch_push(&done_key);
                        }
                    }
                }
                return;
            }
            let user_id = registration_user(&done_key);
            let Some(u) = st.users.get_mut(user_id) else {
                return;
            };
            if accepted {
                u.pushes_today_locked(&time::now());
                u.pushes_today += 1;
                if let Some(p) = st.pushes.get_mut(&done_key).filter(|_| current) {
                    let recovered = latest && p.failing.take().is_some();
                    if seq > p.accepted {
                        p.accepted = seq;
                        p.last_unread = unread;
                    }
                    if recovered {
                        st.touch_push(&done_key);
                    }
                }
            } else if latest {
                st.remove_push_locked(&done_key);
            }
        });
        let latest = if count_only {
            key.to_owned()
        } else {
            String::new()
        };
        // done waits for the lock held here, so it sees these.
        if self
            .push
            .deliver(registration, payload, urgency, latest, room, done)
        {
            let p = self.pushes.get_mut(key).expect("registration exists");
            p.sent = seq;
            p.pending_unread = unread;
            p.in_flight = true;
        }
    }
}

/// The user_id part of a push_key.
pub(super) fn registration_user(key: &str) -> &str {
    key.split_once(' ').map_or(key, |(user, _)| user)
}

/// The payload every kind delivers (§4.9): push_id, unread, and the message
/// without log_id, format, embeds, or ext, its text truncated to
/// MAX_PUSH_TEXT_RUNES. When the JSON is longer than MAX_PUSH_PAYLOAD_BYTES
/// the message is cut to fit: mentions go first, then text is shortened,
/// and then body is dropped, from keeps only user_id, and reply_to goes, in
/// turn.
pub fn push_payload(push_id: &str, unread: i64, snapshot: &Object) -> Vec<u8> {
    let field = |name: &str| snapshot.get(name).cloned().unwrap_or(Json::Null);
    let mut message = obj! {
        "message_id" => field("message_id"),
        "room_id" => field("room_id"),
        "from" => field("from"),
    };
    if let Some(reply) = snapshot.get("reply_to").and_then(Json::as_object) {
        let id = reply.get("message_id").cloned().unwrap_or(Json::Null);
        message.insert("reply_to".into(), obj! {"message_id" => id}.into());
    }
    let mut text = String::new();
    let mut mentioned = Vec::new();
    // Text a mentioned user saved (ext:editors) is theirs, not the sender's
    // that `from` names: a push sent after such a save leaves it out.
    let theirs = super::editors::edited_by_other(snapshot);
    if let Some(body) = snapshot.get("body").and_then(Json::as_object) {
        text = body
            .get("text")
            .and_then(Json::as_str)
            .filter(|_| !theirs)
            .unwrap_or("")
            .to_owned();
        mentioned = mentions(Some(body));
    }
    if text.chars().count() > MAX_PUSH_TEXT_RUNES {
        text = text
            .chars()
            .take(MAX_PUSH_TEXT_RUNES - 1)
            .collect::<String>()
            + "…";
    }
    let encode = |message: &Object| -> Vec<u8> {
        let mut envelope = obj! {"unread" => unread, "message" => message.clone()};
        if !push_id.is_empty() {
            envelope.insert("push_id".into(), push_id.into());
        }
        encode_json(&envelope).unwrap_or_default()
    };
    let set_body = |message: &mut Object, text: &str, mentioned: &[String]| {
        let mut body = Object::new();
        if !text.is_empty() {
            body.insert("text".into(), text.into());
        }
        if !mentioned.is_empty() {
            body.insert("mentions".into(), mentioned.to_vec().into());
        }
        if body.is_empty() {
            message.remove("body");
        } else {
            message.insert("body".into(), body.into());
        }
    };
    let fits = |payload: &[u8]| payload.len() <= MAX_PUSH_PAYLOAD_BYTES;
    set_body(&mut message, &text, &mentioned);
    let payload = encode(&message);
    if fits(&payload) {
        return payload;
    }
    set_body(&mut message, &text, &[]);
    let payload = encode(&message);
    if fits(&payload) {
        return payload;
    }
    // The longest prefix of the text that fits, found by bisection.
    let runes: Vec<char> = text.chars().collect();
    let prefix = |message: &mut Object, n: usize| -> (bool, Vec<u8>) {
        let shortened: String = runes[..n].iter().collect::<String>() + "…";
        set_body(message, &shortened, &[]);
        let payload = encode(message);
        (fits(&payload), payload)
    };
    let (mut low, mut high) = (0, runes.len());
    while low < high {
        let middle = (low + high).div_ceil(2);
        if prefix(&mut message, middle).0 {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if low > 0 {
        let (ok, payload) = prefix(&mut message, low);
        if ok {
            return payload;
        }
    }
    let mut payload = Vec::new();
    for cut in 0..3 {
        match cut {
            0 => set_body(&mut message, "", &[]),
            1 => {
                if let Some(Json::Object(from)) = message.get("from") {
                    let id = from.get("user_id").cloned().unwrap_or(Json::Null);
                    message.insert("from".into(), obj! {"user_id" => id}.into());
                }
            }
            _ => {
                message.remove("reply_to");
            }
        }
        payload = encode(&message);
        if fits(&payload) {
            break;
        }
    }
    payload
}

/// Host names that resolve only inside a network, never to a public push
/// service (Cloudflare's INTERNAL_HOST_SUFFIXES).
const INTERNAL_HOST_SUFFIXES: [&str; 9] = [
    "localhost",
    "localdomain",
    "local",
    "internal",
    "intranet",
    "lan",
    "home.arpa",
    "corp",
    "private",
];

/// An endpoint in the one form a registration is kept under: an absolute
/// URL with a host and no whitespace, with its scheme and host lowercased
/// and no default port, returned with the parsed URL. None when it is not
/// one.
pub fn normalize_push_url(endpoint: &str) -> Option<(String, url::Url)> {
    let mut parsed = url::parse(endpoint)
        .ok()
        .filter(|u| !u.host.is_empty() && u.opaque.is_empty())
        .filter(|_| !endpoint.chars().any(|c| c <= ' '))?;
    parsed.scheme = parsed.scheme.to_lowercase();
    parsed.host = webpush::host_port(&parsed.scheme.clone(), &parsed);
    parsed.host_raw = None;
    Some((parsed.to_string(), parsed))
}

/// Normalizes an endpoint (normalize_push_url) and checks it as
/// Cloudflare's pushEndpointError does: https, no credentials, no port but
/// https's own, no trailing dot, a host that names a public push service
/// rather than an address, a single label or an internal suffix, and one
/// `hosts` allows. allow_insecure, for tests, admits http, ports and
/// internal hosts. Names that resolve to internal addresses are refused when
/// dialing.
pub fn check_push_url(
    endpoint: &str,
    allow_insecure: bool,
    hosts: &HostList,
) -> Result<String, &'static str> {
    let Some((normalized, parsed)) = normalize_push_url(endpoint) else {
        return Err("url must be an https URL");
    };
    if parsed.scheme != "https" && !(allow_insecure && parsed.scheme == "http") {
        return Err("url must be an https URL");
    }
    // normalize_push_url dropped a default port, so any port left is another.
    if parsed.user.is_some() || (!allow_insecure && !parsed.port().is_empty()) {
        return Err("url must not carry credentials or a port");
    }
    let host = parsed.hostname().to_lowercase();
    if host.ends_with('.') {
        return Err("url must not end its host with a dot");
    }
    let internal = || {
        host.contains(':')
            || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || host.parse::<Addr>().is_ok()
            || !host.contains('.')
            || INTERNAL_HOST_SUFFIXES
                .iter()
                .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    };
    if !allow_insecure && internal() {
        return Err("url must name a public push service");
    }
    if !hosts.allows(&host) {
        return Err("push service not allowed here");
    }
    Ok(normalized)
}

impl Server {
    /// Forgets expired registrations every PUSH_SWEEP_INTERVAL until the
    /// server shuts down, so the store drops them though their users stay
    /// away, and discards the history Config.retention expired.
    pub(crate) fn sweep(self: &Arc<Self>) {
        let server = Arc::downgrade(self);
        let stopped = self.stopped.clone();
        thread::spawn(move || loop {
            if stopped.wait_timeout(PUSH_SWEEP_INTERVAL) {
                return;
            }
            let Some(server) = server.upgrade() else {
                return;
            };
            let mut st = server.lock();
            let now = time::now();
            let ids: Vec<String> = st.users.keys().cloned().collect();
            for id in ids {
                st.expire_pushes_locked(&id, &now);
            }
            let window = st.push_coalesce.max(st.joined_coalesce);
            st.push_woken.retain(|_, woken| now.sub(woken) < window);
            st.expire_history_locked(&now);
            st.mark_dormant(now.unix_milli());
            st.sweep_idle_bots_locked(&now);
        });
    }

    /// Records a push endpoint for the caller (§4.9.1): kind webpush, with
    /// the subscription's keys (§4.9.3). Registering a url again replaces
    /// the caller's registration of it and renews it, keeping its state;
    /// other users' registrations of the same url are their own. A user
    /// holds at most MAX_PUSHES_PER_USER: another replaces the one least
    /// recently registered. Accounts and bots only: a guest's identity lasts
    /// one connection, so there is no one to push to. At most
    /// PUSH_REGISTERS_PER_MINUTE a user, counted before the params are
    /// checked, so refused registrations count too. The result is the
    /// registration's `state`.
    pub(crate) fn register_push(
        self: &Arc<Self>,
        c: &Arc<Connection>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        let mut st = self.lock();
        let user_id = st.push_user(c)?;
        admit_push_register(st.users.get_mut(&user_id).expect("user exists"))?;
        // In Cloudflare's order, so a request with several problems gets
        // the same error.
        let kind = parse_string(&req.params, "kind", true)?;
        if kind == "webhook" && st.webhooks_on() {
            return self.register_webhook(&mut st, c, &user_id, req);
        }
        if kind != "webpush" || st.vapid.is_none() {
            let mut offered = Vec::new();
            if st.vapid.is_some() {
                offered.push("webpush");
            }
            if st.webhooks_on() {
                offered.push("webhook");
            }
            return Err(invalid_params(format!(
                "Unknown push kind; this server offers {}",
                offered.join(" and ")
            )));
        }
        let endpoint = parse_string(&req.params, "url", true)?;
        let mut triggers = Trigger::DEFAULT;
        if let Some(raw) = req.params.get("triggers") {
            let Some(names) = decode_non_null::<Vec<String>>(&raw.0) else {
                return Err(invalid_params("triggers must be an array of trigger names"));
            };
            if names.len() > MAX_TRIGGERS {
                return Err(RpcError::new(
                    CODE_DENIED,
                    format!("triggers lists at most {MAX_TRIGGERS} trigger names"),
                ));
            }
            if names
                .iter()
                .any(|name| name.encode_utf16().count() > MAX_TRIGGER_CHARS)
            {
                return Err(RpcError::new(
                    CODE_TOO_LARGE,
                    format!("Trigger names in triggers are at most {MAX_TRIGGER_CHARS} characters"),
                ));
            }
            triggers = parse_triggers(&names);
            // joined counts only for those who may push for it (§4.9.2).
            if !st.wakes_joined(&user_id) {
                triggers = Trigger(triggers.0 & !Trigger::JOINED.0);
            }
            if triggers.is_empty() {
                return Err(invalid_params(
                    "triggers does not select a trigger that this server supports for webpush",
                ));
            }
        }
        // ext:push_filters: none applies to webpush.
        super::webhook_filters::push_filters_param(&req.params, false)?;
        let push_id = parse_string(&req.params, "push_id", false)?;
        if req.params.contains_key("push_id") && !valid_push_id(&push_id) {
            return Err(invalid_params(
                "push_id must be 1 to 64 letters, digits, _ or -",
            ));
        }
        let url_too_large = || {
            RpcError::new(
                CODE_TOO_LARGE,
                format!("url is at most {MAX_PUSH_URL_BYTES} bytes"),
            )
        };
        // Its size first, so a url past it is too_large whatever else is
        // wrong with it (§1.1), then again as kept.
        if endpoint.len() > MAX_PUSH_URL_BYTES {
            return Err(url_too_large());
        }
        let endpoint = check_push_url(
            &endpoint,
            self.config.allow_insecure_push,
            &self.config.push_hosts,
        )
        .map_err(invalid_params)?;
        if endpoint.len() > MAX_PUSH_URL_BYTES {
            return Err(url_too_large());
        }
        let keys = parse_subscription_keys(&req.params)?;

        let device = st.clients[&c.id].device;
        let now = time::now();
        st.expire_pushes_locked(&user_id, &now);
        let keys_held = st.sorted_pushes(&user_id);
        let key = push_key(&user_id, &endpoint);
        if !keys_held.contains(&key) && keys_held.len() >= MAX_PUSHES_PER_USER {
            let mut oldest = &keys_held[0];
            for k in &keys_held {
                if st.pushes[k].renewed.before(&st.pushes[oldest].renewed) {
                    oldest = k;
                }
            }
            let oldest = oldest.clone();
            st.remove_push_locked(&oldest);
        }
        // Registering the same url and kind again keeps its state (§4.9.1).
        let failing = st
            .pushes
            .get(&key)
            .filter(|p| p.kind == kind)
            .and_then(|p| p.failing.clone());
        let registration = PushRegistration {
            user_id,
            kind,
            url: endpoint,
            push_id,
            device,
            keys,
            triggers,
            failing,
            renewed: now,
            ..PushRegistration::default()
        };
        let state = registration.state();
        st.add_push_locked(registration);
        // One registration a user and url (§4.9.1): a webhook of the same
        // url gives way.
        st.remove_webhook_locked(&key);
        Ok((Json::Object(state), false))
    }

    /// Removes the caller's registration of a url, of any kind, or without
    /// `url`, all of the caller's registrations of `kind` (§4.9.1). An
    /// unknown url is already unregistered, and a kind this server does not
    /// offer has none. Neither `url` nor `kind` is `invalid_params`, so a
    /// forgotten `url` never removes everything.
    pub(crate) fn unregister_push(
        self: &Arc<Self>,
        c: &Arc<Connection>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        let mut st = self.lock();
        let user_id = st.push_user(c)?;
        if !req.params.contains_key("url") {
            if !req.params.contains_key("kind") {
                return Err(invalid_params(
                    "push_unregister needs url, or kind to remove all of that kind",
                ));
            }
            let kind = parse_string(&req.params, "kind", true)?;
            for key in st.sorted_pushes(&user_id) {
                if st.pushes[&key].kind == kind {
                    st.remove_push_locked(&key);
                }
            }
            if kind == "webhook" {
                st.remove_webhooks_of_locked(&user_id, "Webhook removed");
            }
            return Ok((Json::Object(Object::new()), false));
        }
        let mut endpoint = parse_string(&req.params, "url", true)?;
        if let Some((normalized, _)) = normalize_push_url(&endpoint) {
            endpoint = normalized;
        }
        let key = push_key(&user_id, &endpoint);
        st.remove_push_locked(&key);
        st.remove_webhook_locked(&key);
        Ok((Json::Object(Object::new()), false))
    }
}

impl State {
    fn push_user(&self, c: &Connection) -> Result<String, RpcError> {
        let Some(user_id) = self.client_user(c) else {
            return Err(RpcError::new(CODE_DENIED, "Not authenticated"));
        };
        if !self.users[&user_id].persists() {
            return Err(RpcError::new(
                CODE_DENIED,
                "Sign in to receive push notifications",
            ));
        }
        Ok(user_id)
    }
}

/// Takes one of the user's PUSH_REGISTERS_PER_MINUTE, or says how long to
/// wait for the next.
pub(super) fn admit_push_register(u: &mut UserState) -> Result<(), RpcError> {
    let limiter = u.push_registers.get_or_insert_with(|| {
        Limiter::new(
            every(Duration::from_nanos(
                time::MINUTE.as_nanos() / PUSH_REGISTERS_PER_MINUTE,
            )),
            PUSH_REGISTERS_PER_MINUTE,
        )
    });
    let now = time::now();
    let reservation = limiter.reserve_n(&now, 1);
    let delay = reservation.delay_from(&now);
    if delay.as_nanos() > 0 {
        limiter.cancel_at(&reservation, &now);
        return Err(retry_after("Push registrations limited", delay));
    }
    Ok(())
}

/// Reads a webpush registration's `subscription_keys` (§4.9.3).
fn parse_subscription_keys(params: &Params) -> Result<PushKeys, RpcError> {
    let raw = params
        .get("subscription_keys")
        .and_then(|raw| decode_non_null::<Params>(&raw.0))
        .ok_or_else(|| invalid_params("subscription_keys is required"))?;
    let p256dh =
        parse_string(&raw, "p256dh", true).map_err(|_| invalid_params(webpush::BAD_P256DH))?;
    let auth = parse_string(&raw, "auth", true).map_err(|_| invalid_params(webpush::BAD_AUTH))?;
    webpush::parse_push_keys(&p256dh, &auth).map_err(invalid_params)
}
