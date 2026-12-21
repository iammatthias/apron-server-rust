use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rust_stdlib::encoding::json::jsontext::Value;
use rust_stdlib::time::Timer;

use super::client::{Client, ClientId, Frame, SignIn, TokenKind};
use super::dedup::DedupCache;
use super::limits::Window;
use super::protocol::*;
use super::server::{Server, State, DEFAULT_ROOM_ID};
use super::status::Cause;
use super::status::*;
use super::user_ids::{normalize_name, GUEST_ID_PREFIX};
use super::users_list::{client_string, MAX_AGENT_BYTES};
use super::webauthn::PasskeyUser;
use crate::obj;
use crate::rate::Limiter;

pub const DORMANCY: rust_stdlib::time::Duration = rust_stdlib::time::Duration::from_hours(60 * 24);
pub const MAX_NAME_RUNES: usize = 64;
/// Bounds a profile's ext, which is sent to everyone who shares a room with
/// the user.
pub const MAX_PROFILE_EXT_BYTES: usize = 16 << 10;
/// Most roles one user holds (apron-server-cloudflare's MAX_ROLES_PER_USER).
pub const MAX_ROLES: usize = 8;
/// The role that lets a user run the admin commands.
pub const ADMIN_ROLE: &str = "admin";
/// The role that lets a user create and edit top-level rooms and move
/// others' messages, as `admin` does.
pub const MOD_ROLE: &str = "mod";
/// The role that lets a user move others' messages, and nothing else.
pub const THREADER_ROLE: &str = "threader";
/// The role for a user the admin trusts: trusted posting limits and `/emoji`.
pub const FRIEND_ROLE: &str = "friend";
/// The roles whose accounts create and edit top-level rooms besides
/// `general` (apron-server-cloudflare's ROOM_CREATOR_ROLES).
pub const ROOM_CREATOR_ROLES: &[&str] = &[ADMIN_ROLE, MOD_ROLE];
/// The roles whose accounts move others' messages between rooms
/// (apron-server-cloudflare's MODERATOR_ROLES).
pub const MODERATOR_ROLES: &[&str] = &[ADMIN_ROLE, MOD_ROLE, THREADER_ROLE];
/// The moderator roles an owner's bot acts on (apron-server-cloudflare's
/// BOT_MODERATOR_ROLES), so a script can re-thread conversations. Its owner
/// holds its token, so `admin` and `mod` are labels on it.
pub const BOT_MODERATOR_ROLES: &[&str] = &[THREADER_ROLE];
/// The roles whose accounts may run `/emoji` (apron-server-cloudflare's
/// EMOJI_ROLES).
pub const EMOJI_ROLES: &[&str] = &[ADMIN_ROLE, MOD_ROLE, FRIEND_ROLE];
/// The key of `you`'s ext that lists what the user may do to others'
/// messages and memberships (EXTENSIONS.md, `ext:permissions`).
pub const PERMISSIONS_KEY: &str = "permissions";
/// Why a bot's `me` with a name without "bot" in it is denied
/// (apron-server-cloudflare's BOT_NAME_RULE).
pub const BOT_NAME_RULE: &str = "Bot names must contain the substring \"bot\"";

/// Reports whether a bot may take `name`: one with "bot" in it, in any case
/// (apron-server-cloudflare's BOT_NAME_PATTERN), so `""` may not.
pub fn bot_name_allowed(name: &str) -> bool {
    name.to_lowercase().contains("bot")
}

pub const INVALID_ROLE: &str =
    "Roles must be 1 to 24 lowercase letters, digits, _ or -, starting with a letter";

/// Reports whether `role` is a role name: 1 to 24 lowercase letters,
/// digits, `_` or `-`, starting with a letter.
pub fn valid_role(role: &str) -> bool {
    let bytes = role.as_bytes();
    (1..=24).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Everything the server keeps for one user_id across its connections: the
/// profile (§3.3), joined rooms (§4.2.2), request deduplication (§1.2), and
/// push registrations (§4.9). Guest users are retired when their last
/// connection closes; accounts and bots persist.
pub struct UserState {
    pub id: String,
    pub name: String,
    pub avatar: String,
    pub ext: ExtObject,
    /// The account's sign-in address (§4.11), lowercased; empty for guests
    /// and passkey users without one.
    pub email: String,
    /// The server roles (§3.3), in the order given, at most MAX_ROLES;
    /// guests have none. Stored with the user.
    pub roles: Vec<String>,
    /// The hosted /avatar upload behind avatar, if any (an embed_id).
    pub avatar_embed: Option<String>,
    /// Tells a timer scheduled for this identity from a later one with the
    /// same user_id (Go compares the pointers).
    pub generation: u64,

    pub clients: BTreeSet<ClientId>,
    pub joined: BTreeSet<String>,
    /// Each room the user left, and has not rejoined, to the log_id of the
    /// leave, for room_list's `left` (§4.2.1).
    pub left_at: BTreeMap<String, i64>,
    pub dedup: DedupCache,
    /// A passkey user's handle and credentials (§4.10).
    pub passkey: Option<PasskeyUser>,
    /// The account a `/invite-bot` bot belongs to (bots.rs); `None` for
    /// every other user.
    pub owner: Option<String>,
    /// An account that signs in with a token alone, with no passkey or
    /// email address needed: the user `admin` (admin.rs) and those an admin
    /// invites (invites.rs).
    pub invited: bool,
    /// Last account activity. For a bot, when it last signed in, posted
    /// or reacted, in Unix milliseconds, for the idle bot sweep; 0 once the
    /// sweep signed it out (bots.rs).
    pub active: i64,
    /// When the account was marked dormant, in Unix milliseconds; 0 while
    /// it is not.
    pub dormant_at: i64,
    /// A membership added after marking stays visible until the next dormancy.
    pub dormant_rooms: BTreeSet<String>,
    /// Bounds the URLs of the user's messages that are unfurled.
    pub unfurls: Option<Limiter>,
    /// Bound the user's typing relays and read cursor relays, each
    /// ACTIVITY_RELAYS_PER_MINUTE; `typing_notice_at` is when the user was
    /// last told typing was throttled, in Unix milliseconds.
    pub typing_relays: Option<Limiter>,
    pub read_relays: Option<Limiter>,
    pub typing_notice_at: i64,
    /// When each of the user's relayed typing indicators runs out, by room,
    /// in Unix milliseconds, so the stop that ends one is relayed outside
    /// the allowance (activity.rs). At most MAX_TYPING_ROOMS.
    pub typing_until: BTreeMap<String, i64>,

    /// The chosen status, set with `me` (§4.5.1); `mute` and `room_mutes`
    /// their mutes; `shown` the shown status as last noted, and `offline_at`
    /// the Unix milliseconds when it last became offline; `status` the shown
    /// status published to others, and `seen` the Unix milliseconds when it
    /// last became offline, 0 if unknown (§4.5.2).
    pub chosen: String,
    pub mute: MuteState,
    pub room_mutes: BTreeMap<String, MuteState>,
    pub mute_timer: Option<Timer>,
    pub room_mute_timers: BTreeMap<String, Timer>,
    pub shown: String,
    pub offline_at: i64,
    pub seen: i64,
    pub status: String,
    /// When a change of the user's status last went to others, and until
    /// when one a closed connection caused waits, in Unix milliseconds; 0
    /// for none. `status_timer` sends a change that waits, due at
    /// `status_due` (0 for none) and fired on the next presence boundary.
    pub announced_at: i64,
    pub status_hold: i64,
    pub status_due: i64,
    pub status_timer: Option<Timer>,
    /// The user's mute and `me` status changes in the last minute.
    pub status_changes: Window,
    /// The rooms the user has not joined where a message mentioned or
    /// replied to them, from the first such message, for unread counts.
    pub pings: BTreeMap<String, i64>,
    /// The counts known per room while the user has registrations.
    pub unread: Option<BTreeMap<String, i64>>,
    pub badge_timer: Option<Timer>,
    /// The latest read cursor of each room still to push to the user's
    /// `unread` registrations, the longest waiting first (§4.9.3).
    pub pending_reads: Vec<(String, String)>,
    /// The UTC day pushes_today counts the pushes delivered to the user on,
    /// against MAX_PUSHES_PER_USER_DAY.
    pub push_day: String,
    pub pushes_today: i64,
    pub push_registers: Option<Limiter>,
    /// The wakes passed over while the user was attended (wake.rs).
    pub held: Vec<super::wake::HeldWake>,
}

/// The kinds of identity (`UserState::kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    Guest,
    Account,
    Bot,
}

impl UserState {
    pub fn new(id: &str, name: &str, generation: u64) -> UserState {
        UserState {
            id: id.to_owned(),
            name: name.to_owned(),
            avatar: String::new(),
            ext: ExtObject::new(),
            email: String::new(),
            roles: Vec::new(),
            avatar_embed: None,
            generation,
            clients: BTreeSet::new(),
            joined: BTreeSet::new(),
            left_at: BTreeMap::new(),
            dedup: DedupCache::default(),
            passkey: None,
            owner: None,
            invited: false,
            active: rust_stdlib::time::now().unix_milli(),
            dormant_at: 0,
            dormant_rooms: BTreeSet::new(),
            unfurls: None,
            chosen: STATUS_ONLINE.into(),
            mute: MuteState::default(),
            room_mutes: BTreeMap::new(),
            mute_timer: None,
            room_mute_timers: BTreeMap::new(),
            shown: STATUS_OFFLINE.into(),
            offline_at: 0,
            seen: 0,
            status: STATUS_OFFLINE.into(),
            announced_at: 0,
            status_hold: 0,
            status_due: 0,
            status_timer: None,
            status_changes: Window::default(),
            typing_relays: None,
            read_relays: None,
            typing_notice_at: 0,
            typing_until: BTreeMap::new(),
            pings: BTreeMap::new(),
            unread: None,
            badge_timer: None,
            pending_reads: Vec::new(),
            push_day: String::new(),
            pushes_today: 0,
            push_registers: None,
            held: Vec::new(),
        }
    }

    /// The recorded user object carried in logged records (a message's or
    /// reaction's from, a membership's user): user_id and name. Avatars and
    /// ext travel only in current objects (§3.3, §4.8.6).
    pub fn from(&self) -> Object {
        let mut value = obj! {"user_id" => self.id.as_str()};
        if !self.name.is_empty() {
            value.insert("name".into(), self.name.as_str().into());
        }
        value
    }

    /// What kind of identity the user is: a bot (`bot`), an account, which
    /// signed in with a passkey, an email address or an account token, or a
    /// guest, who does not outlive their connections.
    pub fn kind(&self) -> Identity {
        if self.bot() {
            Identity::Bot
        } else if self.persists() {
            Identity::Account
        } else {
            Identity::Guest
        }
    }

    /// Reports whether the user is an account, so it persists across
    /// connections and restarts, and it is no guest or bot.
    pub fn account(&self) -> bool {
        self.kind() == Identity::Account
    }

    /// Reports whether the user is a bot, which signs in only with its
    /// token: an account's `/invite-bot` bot, or a user with the `bot` role.
    pub fn bot(&self) -> bool {
        self.owner.is_some() || self.has_role(super::bots::BOT_ROLE)
    }

    /// Reports whether the user outlives its connections and restarts: an
    /// account or a bot, not a guest.
    pub fn persists(&self) -> bool {
        self.passkey.is_some() || !self.email.is_empty() || self.invited || self.bot()
    }

    pub fn dormant(&self) -> bool {
        self.dormant_at > 0
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// Reports whether the user may delete anyone's message in its room: a
    /// registered user, not an owner's bot, with `admin` or `mod`.
    pub fn may_delete_any(&self) -> bool {
        self.persists()
            && self.owner.is_none()
            && [ADMIN_ROLE, MOD_ROLE]
                .iter()
                .any(|role| self.has_role(role))
    }

    /// Reports whether the user may move others' messages between rooms
    /// (`move_any`) and add anyone to a thread: an account, or a user made a
    /// bot by `/role`, with a moderator role (MODERATOR_ROLES), or an
    /// owner's bot with `threader` (BOT_MODERATOR_ROLES).
    pub fn may_move_any(&self) -> bool {
        let roles = if self.owner.is_some() {
            BOT_MODERATOR_ROLES
        } else {
            MODERATOR_ROLES
        };
        self.persists() && roles.iter().any(|role| self.has_role(role))
    }

    /// Reports whether the user holds one of `roles` and is no bot, whose
    /// roles grant nothing. Guests hold no roles: seeding and `/role` both
    /// refuse them.
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        !self.bot() && roles.iter().any(|role| self.has_role(role))
    }

    /// The complete current user object for user and users (§3.3), with the
    /// published shown status, and seen when it is offline (§4.5.2); `you`
    /// has the chosen status instead.
    pub fn profile(&self) -> Object {
        let mut value = self.from();
        value.insert("status".into(), self.status.as_str().into());
        self.add_seen(&mut value);
        if !self.avatar.is_empty() {
            value.insert("avatar".into(), self.avatar.as_str().into());
        }
        // An account's roles are always sent, [] when it has none, so a
        // role taken away clears the one a client kept (§3.3); guests hold
        // none.
        if self.persists() {
            value.insert("roles".into(), self.roles.clone().into());
        }
        if !self.ext.is_empty() {
            value.insert("ext".into(), Json::Ext(self.ext.clone()));
        }
        value
    }
}

/// Denies a read-only guest's writes (Config.guest_posting).
pub const GUEST_READ_ONLY: &str = "Guests can only read. Sign in or register to post or join rooms";

impl State {
    /// Reports whether the user is a guest on a server whose guests only
    /// read.
    pub fn read_only_guest(&self, user_id: &str) -> bool {
        !self.config.guest_posting && self.users.get(user_id).is_some_and(|u| !u.persists())
    }
}

impl State {
    /// What u may do beyond PROTOCOL.md's defaults (`ext:permissions`,
    /// EXTENSIONS.md), as the keys that differ from their defaults:
    /// `write: false` for a guest while guests only read; `add_members` for
    /// an admin, or any account while addmember is on; `move_any` for
    /// UserState::may_move_any. A bot never has `add_members`.
    pub fn permissions_locked(&self, u: &UserState) -> Vec<(&'static str, bool)> {
        let mut permissions = Vec::new();
        if !u.persists() {
            if !self.config.guest_posting {
                permissions.push(("write", false));
            }
            return permissions;
        }
        if u.account()
            && (u.has_role(ADMIN_ROLE) || self.feature_on(super::toggles::Feature::AddMember))
        {
            permissions.push(("add_members", true));
        }
        if u.may_move_any() {
            permissions.push(("move_any", true));
        }
        permissions
    }

    /// The `ext` of u's `you` holding only their permissions.
    pub fn permissions_ext_locked(&self, u: &UserState) -> ExtObject {
        let fields: Vec<String> = self
            .permissions_locked(u)
            .iter()
            .map(|(key, value)| format!("\"{key}\":{value}"))
            .collect();
        let raw = format!("{{{}}}", fields.join(","));
        ExtObject::from([(PERMISSIONS_KEY.to_owned(), Value::from(raw.into_bytes()))])
    }

    /// The user's own current object, `you` (§3.3), with their permissions
    /// in its ext.
    pub fn you_locked(&self, u: &UserState) -> Object {
        let mut you = u.you();
        let mut ext = ext_of(you.get("ext"));
        ext.extend(self.permissions_ext_locked(u));
        you.insert("ext".into(), Json::Ext(ext));
        you
    }
}

impl State {
    /// Honors a requested user_id when it is requestable and was never
    /// assigned, ignoring case, nor names a room; otherwise assigns the next
    /// unused guest_<n> (§3.2).
    pub(super) fn wake_account(&mut self, id: &str) {
        if let Some(u) = self.users.get_mut(id).filter(|u| u.persists() && !u.bot()) {
            u.active = rust_stdlib::time::now().unix_milli();
            u.dormant_at = 0;
            u.dormant_rooms.clear();
            self.touch_user(id);
        }
    }

    pub(super) fn mark_dormant(&mut self, now: i64) {
        let cutoff = now - DORMANCY.milliseconds();
        for (id, u) in &mut self.users {
            if !u.persists() || u.bot() {
                continue;
            }
            if !u.clients.is_empty() {
                u.active = now;
                self.dirty.users.insert(id.clone());
            }
            let dormant = u.roles.is_empty()
                && id != super::admin::ADMIN_USER_ID
                && !id.contains('@')
                && u.clients.is_empty()
                && u.active.max(u.seen) < cutoff;
            if dormant != u.dormant() {
                if dormant {
                    u.dormant_at = now;
                    u.dormant_rooms.clone_from(&u.joined);
                } else {
                    u.dormant_at = 0;
                    u.dormant_rooms.clear();
                }
                self.dirty.users.insert(id.clone());
            }
        }
    }

    /// Claims the next free `guest_<n>` and returns it with its number.
    pub fn next_guest_id_locked(&mut self) -> (String, u64) {
        loop {
            self.guest_number += 1;
            let id = format!("{GUEST_ID_PREFIX}{}", self.guest_number);
            if self.claim_user_id_locked(&id) {
                return (id, self.guest_number);
            }
        }
    }

    /// Reports whether `id` may not be assigned: it was assigned before,
    /// ignoring case, names a room, is granted a role, or is `admin`, which
    /// only the admin token signs in as.
    pub fn user_id_taken_locked(&self, id: &str) -> bool {
        let key = id.to_lowercase();
        self.used_ids.contains(&key)
            || self.used_ids.contains(&format!("bot_{key}"))
            || self.room_named_locked(id)
            || self.granted_ids.contains(&key)
            || key == super::admin::ADMIN_USER_ID
    }

    /// Marks `id` used and reports whether it was free
    /// (`user_id_taken_locked`).
    pub fn claim_user_id_locked(&mut self, id: &str) -> bool {
        if self.user_id_taken_locked(id) {
            return false;
        }
        let key = id.to_lowercase();
        self.used_ids.insert(key.clone());
        self.touch_used_id(&key);
        true
    }

    /// Reports whether `id` names a room, ignoring case, so a user_id never
    /// passes for a room_id to a reader that folds case.
    pub fn room_named_locked(&self, id: &str) -> bool {
        self.rooms.contains_key(id) || id.eq_ignore_ascii_case(DEFAULT_ROOM_ID)
    }

    pub fn new_user_locked(&mut self, id: &str, name: &str) -> UserState {
        let generation = self.next_generation;
        self.next_generation += 1;
        UserState::new(id, name, generation)
    }

    /// Replies with user as `you` and extra fields beside it (§3.2, §3.3),
    /// then makes user the connection's identity. Every notification a
    /// sign-in causes on its connection follows the result (§3.2). `token`
    /// is the kind of token a `token` auth presented, for `/users online`.
    #[allow(clippy::too_many_arguments)]
    pub fn switch_user_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        user_id: &str,
        extra: Object,
        sign_in: bool,
        join_default: bool,
        token: Option<TokenKind>,
    ) -> Result<Object, RpcError> {
        self.note_bot_active_locked(user_id);
        self.wake_account(user_id);
        let mut result = obj! {"you" => self.you_locked(&self.users[user_id])};
        result.extend(extra);
        c.send_result(req, result.clone().into());
        self.attach_locked(c, user_id);
        // Kept from every auth that signs the connection in, the same user
        // again included, as Cloudflare's becomeRegistered keeps it.
        if let Some(conn) = self.clients.get_mut(&c.id) {
            // A non-string agent is ignored, as it always was.
            let agent = parse_string(&req.params, "agent", false).unwrap_or_default();
            conn.sign_in = SignIn {
                agent: client_string(&agent, MAX_AGENT_BYTES),
                scheme: parse_string(&req.params, "scheme", false).unwrap_or_default(),
                token,
            };
        }
        self.make_room_locked(c, user_id);
        if join_default {
            self.join_default_room_locked(user_id);
        }
        if sign_in {
            self.send_after_auth_locked(c);
        }
        Ok(result)
    }

    /// Makes room for c, just signed in as user_id, within
    /// Limits.connections_per_user (apron-server-cloudflare's makeRoomFor):
    /// past it the account's other connections close, first those that
    /// missed a ping (pinged, then nothing heard for more than an interval
    /// and a half), least recently heard first, then the oldest. Each gets a
    /// `denied` error first (§1.1), so its client shows it signed out rather
    /// than reconnecting and closing another in turn; c gets a `~private`
    /// notice saying which closed. Refusing the newest instead would lock a
    /// person out of the tab in front of them.
    fn make_room_locked(&mut self, c: &Arc<Client>, user_id: &str) {
        let limit = self.config.limits.connections_per_user;
        let u = &self.users[user_id];
        if limit == 0 || !u.persists() {
            return;
        }
        let now = rust_stdlib::time::now().unix_nano();
        let quiet_after = self.config.ping_interval.as_nanos() * 3 / 2;
        let mut others: Vec<Contact> = u
            .clients
            .iter()
            .filter(|id| **id != c.id)
            .filter_map(|id| self.clients.get(id))
            .filter(|conn| !conn.client.is_closing())
            .map(|conn| {
                let client = &conn.client;
                let heard = client.last_frame.load(std::sync::atomic::Ordering::Relaxed);
                // One that never pinged is never taken for quiet: an idle bot
                // that doesn't ping is not gone.
                let pinged = client.pinged.load(std::sync::atomic::Ordering::Relaxed);
                Contact {
                    id: conn.client.id,
                    opened: client.opened,
                    heard,
                    quiet: pinged && now - heard > quiet_after,
                }
            })
            .collect();
        let open = others.len() + 1;
        if open <= limit {
            return;
        }
        others.sort_by_key(|o| (!o.quiet, if o.quiet { o.heard } else { o.opened }));
        let evicted: Vec<Contact> = others.into_iter().take(open - limit).collect();
        let denied = RpcError::new(
            CODE_DENIED,
            format!("Signed out here: this account signed in on a newer connection, and at most {limit} may be open at once. Sign in to use it here again"),
        );
        for o in &evicted {
            self.revoke_connection_locked(o.id, denied.clone());
        }
        let text = eviction_notice(open, limit, &evicted, now);
        c.enqueue(&super::client::unscoped_private_notice(&text));
    }

    /// Makes user the connection's identity and announces the status others
    /// see of it and of the identity the connection leaves (§4.5). A guest
    /// identity left without connections is retired, logging its leaves.
    pub fn attach_locked(&mut self, c: &Arc<Client>, user_id: &str) {
        let previous = self.client_user(c);
        if previous.as_deref() == Some(user_id) {
            return;
        }
        if let Some(previous) = &previous {
            if let Some(u) = self.users.get_mut(previous) {
                u.clients.remove(&c.id);
            }
        }
        // A pending email proposal was made by the previous identity: it is
        // dropped, so the connection cannot approve it as the next one
        // (§4.11.3).
        let proposal = self
            .clients
            .get_mut(&c.id)
            .and_then(|conn| conn.proposal.take());
        if let Some(id) = proposal {
            self.email.drop_proposal(id);
        }
        if let Some(conn) = self.clients.get_mut(&c.id) {
            conn.user = Some(user_id.to_owned());
            conn.listed_joined = false;
        }
        if let Some(u) = self.users.get_mut(user_id) {
            u.clients.insert(c.id);
        }
        // The previous identity's departure goes first, then the user's own
        // status.
        if let Some(previous) = previous {
            let retire = self
                .users
                .get(&previous)
                .is_some_and(|u| u.clients.is_empty() && !u.persists());
            if retire {
                self.retire_locked(&previous);
            } else {
                self.announce_status_locked(&previous, Cause::Closed);
            }
        }
        self.announce_status_locked(user_id, Cause::Connection);
        self.sync_server_locked(c);
    }

    /// Forgets a closed connection, retiring its guest identity.
    pub fn detach_locked(&mut self, conn: super::client::Conn) {
        self.sweep_presence_locked();
        self.release_proposal_locked(&conn);
        let Some(user_id) = conn.user else { return };
        let Some(u) = self.users.get_mut(&user_id) else {
            return;
        };
        u.clients.remove(&conn.client.id);
        if u.clients.is_empty() && !u.persists() {
            self.retire_locked(&user_id);
            return;
        }
        self.announce_status_locked(&user_id, Cause::Closed);
    }

    /// Closes a connection whose sign-in was revoked, with a connection-level
    /// error, and signs it out at once. The close waits behind the frames
    /// already queued, and every request resolves its identity under the
    /// lock, so from here on nothing the connection sent runs as the user,
    /// in flight or not.
    pub fn revoke_connection_locked(&mut self, id: ClientId, e: RpcError) {
        let Some(conn) = self.clients.get_mut(&id) else {
            return;
        };
        conn.client.close_with_error(e);
        conn.ceremony = None;
        let proposal = conn.proposal.take();
        let Some(user_id) = conn.user.take() else {
            return;
        };
        if let Some(proposal) = proposal {
            self.email.drop_proposal(proposal);
        }
        let Some(u) = self.users.get_mut(&user_id) else {
            return;
        };
        u.clients.remove(&id);
        if u.clients.is_empty() && !u.persists() {
            self.retire_locked(&user_id);
            return;
        }
        self.announce_status_locked(&user_id, Cause::Closed);
    }

    /// Removes a guest identity for good. It leaves every room it joined,
    /// logging each leave as a membership for the remaining members
    /// (§4.2.2), and removes no thread it leaves empty: a closed connection
    /// is not a leave. Its user_id is never reissued (§3.3).
    pub fn retire_locked(&mut self, user_id: &str) {
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        let mut rooms: Vec<(i64, String)> = u
            .joined
            .iter()
            .filter_map(|id| self.rooms.get(id).map(|r| (r.created_id, id.clone())))
            .collect();
        rooms.sort();
        // Its registrations go first, so its leaves send it no badge pushes.
        let registrations: Vec<String> = self.sorted_pushes(user_id);
        for key in registrations {
            self.remove_push_locked(&key);
        }
        for (_, room_id) in rooms {
            self.depart_locked(user_id, &room_id);
            if let Some(r) = self.rooms.get_mut(&room_id) {
                r.reads.remove(user_id);
            }
        }
        self.stop_timers_locked(user_id);
        self.set_avatar_embed_locked(user_id, None);
        self.users.remove(user_id);
        self.touch_user(user_id);
    }

    /// Stops u's timers: the ends of its timed mutes, its coalesced status,
    /// and its pending badge pushes.
    pub fn stop_timers_locked(&mut self, user_id: &str) {
        if let Some(u) = self.users.get_mut(user_id) {
            if let Some(timer) = u.mute_timer.take() {
                timer.stop();
            }
            if let Some(timer) = u.status_timer.take() {
                timer.stop();
            }
            u.status_due = 0;
            for (_, timer) in std::mem::take(&mut u.room_mute_timers) {
                timer.stop();
            }
        }
        self.stop_badge_locked(user_id);
    }

    /// Lists the other users who share a joined room with u, by user_id.
    pub fn sharers_locked(&self, user_id: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        if let Some(u) = self.users.get(user_id) {
            for room_id in &u.joined {
                if let Some(r) = self.rooms.get(room_id) {
                    for id in &r.members {
                        if id != user_id {
                            seen.insert(id.clone());
                        }
                    }
                }
            }
        }
        seen.into_iter().collect()
    }

    /// Sends a `user` notification after a profile change: `you` to the
    /// user's connections other than `except`, and `new` to everyone who
    /// shares a room with them (§3.3). `removed` lists fields the change
    /// removed, and `cleared` the ext keys it removed, both announced as
    /// empty values.
    pub fn notify_profile_locked(
        &mut self,
        user_id: &str,
        except: Option<&Client>,
        cleared: &ExtObject,
        removed: &[&str],
    ) {
        self.wake_account(user_id);
        // The profile goes to every sharer, so it publishes the shown
        // status, one held back to coalesce included.
        self.publish_locked(user_id);
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        let profile = with_cleared(with_removed(u.profile(), removed), cleared);
        let you = Frame::from(notification(
            "user",
            obj! {"you" => with_cleared(with_removed(self.you_locked(u), removed), cleared)},
        ));
        for id in &u.clients {
            if except.is_some_and(|c| c.id == *id) {
                continue;
            }
            if let Some(conn) = self.clients.get(id) {
                conn.client.enqueue_frame(you.clone());
            }
        }
        let others = Frame::from(notification("user", obj! {"new" => profile}));
        for other in self.sharers_locked(user_id) {
            self.send_to_user(&other, &others);
        }
    }

    /// Sends `user` with `new` and `old` to everyone who shares a room
    /// with the user, which took over from the identity `old` under a new
    /// user_id (§3.3.3). The user has no other connections to send `you`.
    pub fn notify_user_id_change_locked(&mut self, user_id: &str, old: Object) {
        self.publish_locked(user_id);
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        let frame = Frame::from(notification(
            "user",
            obj! {"new" => u.profile(), "old" => old},
        ));
        for other in self.sharers_locked(user_id) {
            self.send_to_user(&other, &frame);
        }
    }

    /// Applies a `me` request (§3.3): a given field replaces the current
    /// value, an omitted one stays, and an empty value ("" or {}) removes
    /// the field, which the result and notifications carry as that empty
    /// value.
    pub fn update_profile_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        let name = parse_string(&req.params, "name", false)?;
        let avatar = parse_string(&req.params, "avatar", false)?;
        let (mut ext_write, has_ext) = parse_ext(&req.params, "ext")?;
        // The server owns the permissions it sends in `you` (EXTENSIONS.md).
        ext_write.remove(PERMISSIONS_KEY);
        let mut status = parse_string(&req.params, "status", false)?;
        let has_name = req.params.contains_key("name");
        // An avatar comes only from /avatar (§4.8.6), so `me` takes only ""
        // to remove it and ignores any other value, as Cloudflare does.
        let has_avatar = req.params.contains_key("avatar") && avatar.is_empty();
        let has_status = req.params.contains_key("status");

        let Some(user_id) = self.client_user(c) else {
            return Err(RpcError::new(
                CODE_DENIED,
                "Sign in before sending requests",
            ));
        };
        let u = &self.users[&user_id];
        // A guest keeps the name it was given, `Guest <n>`.
        if has_name && !u.persists() {
            return Err(RpcError::new(
                CODE_DENIED,
                "Only registered users may change their name",
            ));
        }
        // A guest keeps no profile, as on Cloudflare.
        if has_ext && !u.persists() {
            return Err(RpcError::new(
                CODE_DENIED,
                "Only registered users may change their profile",
            ));
        }
        // A bot names itself, so long as the name says it is one.
        if has_name && u.bot() && !bot_name_allowed(&name) {
            return Err(RpcError::new(CODE_DENIED, BOT_NAME_RULE));
        }
        if has_status && !settable_status(&status) {
            status = STATUS_NONE.into();
        }
        // ext merges into the kept one (§4.12), and the limit applies to the
        // result.
        let mut ext = u.ext.clone();
        if has_ext {
            ext = merge_ext(&u.ext, &ext_write);
            if encoded_size(&Json::Ext(ext.clone())) > MAX_PROFILE_EXT_BYTES {
                return Err(RpcError::new(
                    CODE_TOO_LARGE,
                    format!("Your profile's ext would be over {MAX_PROFILE_EXT_BYTES} bytes"),
                ));
            }
        }
        // A status change counts against the user's limit on status
        // changes, with mutes (§4.5 lets servers limit them).
        let status_changed = has_status && status != u.chosen;
        if status_changed {
            let limit = self.config.limits.status_changes_per_user_minute;
            let u = self.users.get_mut(&user_id).expect("user exists");
            if let Some(wait) = u
                .status_changes
                .wait(rust_stdlib::time::now().unix_milli(), limit)
            {
                return Err(retry_after_seconds("Status changes limited", wait));
            }
        }
        let u = &self.users[&user_id];
        if (has_name && normalize_name(&name) != u.name)
            || (has_avatar && avatar != u.avatar)
            || (has_ext && ext != u.ext)
        {
            self.charge_post_locked(c, &user_id, None)?;
        }
        let u = &self.users[&user_id];
        let (before, before_you) = (u.profile(), self.you_locked(u));
        self.touch_user(&user_id);
        let mut removed: Vec<&str> = Vec::new();
        if has_name {
            let u = self.users.get_mut(&user_id).expect("user exists");
            u.name = normalize_name(&name);
            if u.name.is_empty() {
                removed.push("name");
            }
        }
        if has_avatar && avatar != self.users[&user_id].avatar {
            self.set_avatar_embed_locked(&user_id, None);
            self.users.get_mut(&user_id).expect("user exists").avatar = avatar.clone();
        }
        if has_avatar && avatar.is_empty() {
            removed.push("avatar");
        }
        let cleared = cleared_ext(&self.users[&user_id].ext, &ext_write);
        self.users.get_mut(&user_id).expect("user exists").ext = ext;
        if has_status {
            // A change of the chosen status is sent at once, with the
            // profile.
            let u = self.users.get_mut(&user_id).expect("user exists");
            if status_changed {
                u.status_changes.note(rust_stdlib::time::now().unix_milli());
            }
            u.chosen = status;
            self.publish_locked(&user_id);
        }
        let u = &self.users[&user_id];
        let you = self.you_locked(u);
        let result = obj! {"you" => with_removed(you.clone(), &removed)};
        if !json_equal(&before, &u.profile()) || !json_equal(&before_you, &you) {
            self.notify_profile_locked(&user_id, Some(c), &cleared, &removed);
        }
        c.send_result(req, result.clone().into());
        Ok((result.into(), true))
    }

    /// Gives an account the roles Config.roles grants it, by its user_id or
    /// email address, and a bot `bot`, and reports whether its roles
    /// changed. Each grant is given once and remembered in
    /// `State.role_grants`, so a role an admin took away stays away across
    /// restarts while the grant stays configured.
    pub fn grant_roles_locked(&mut self, user_id: &str) -> bool {
        let Some(u) = self.users.get_mut(user_id) else {
            return false;
        };
        let mut changed = false;
        if u.owner.is_some() {
            if !u.has_role(super::bots::BOT_ROLE) {
                u.roles = vec![super::bots::BOT_ROLE.to_owned()];
                changed = true;
            }
        } else if u.account() {
            for (role, holders) in &self.config.roles {
                for holder in holders {
                    let held = holder.eq_ignore_ascii_case(&u.id)
                        || (!u.email.is_empty() && holder.eq_ignore_ascii_case(&u.email));
                    let grant = format!("{role}={}", holder.to_lowercase());
                    if !held || self.role_grants.contains(&grant) {
                        continue;
                    }
                    self.role_grants.insert(grant);
                    if !u.has_role(role) && u.roles.len() < MAX_ROLES {
                        u.roles.push(role.clone());
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.dirty.users.insert(user_id.to_owned());
        }
        changed
    }
}

/// Adds each removed field to a profile as its empty value.
pub fn with_removed(mut profile: Object, removed: &[&str]) -> Object {
    for field in removed {
        profile.insert((*field).to_owned(), "".into());
    }
    profile
}

/// Adds each cleared ext key to a profile's ext as its empty value (§4.12).
pub fn with_cleared(mut profile: Object, cleared: &ExtObject) -> Object {
    if cleared.is_empty() {
        return profile;
    }
    let mut ext = ext_of(profile.get("ext"));
    ext.extend(cleared.iter().map(|(k, v)| (k.clone(), v.clone())));
    profile.insert("ext".into(), Json::Ext(ext));
    profile
}

pub fn json_equal(a: &Object, b: &Object) -> bool {
    match (encode_json(a), encode_json(b)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

impl Server {
    pub(crate) fn authenticate(
        self: &Arc<Self>,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<Json, RpcError> {
        let mut st = self.lock();
        // A revoked connection is closing: an auth read before the close was
        // queued must not sign it in again (revoke_connection_locked).
        if c.is_closing() {
            return Err(RpcError::new(CODE_DENIED, "This connection is closing"));
        }
        let scheme = parse_string(&req.params, "scheme", true)?;
        // A scheme the server does not offer is unsupported (§3.2), even one
        // the protocol does not define, whatever else the request holds, and
        // before an attempt is charged.
        match scheme.as_str() {
            "webauthn" => {
                if self.config.web_authn.is_none() {
                    return Err(RpcError::new(CODE_UNSUPPORTED, "Passkeys are disabled"));
                }
                if !st.webauthn_offered(c) {
                    let to = if c.origin.is_empty() {
                        "a connection that sends no Origin".to_owned()
                    } else {
                        format!("origin {}", super::webauthn::quoted_origin(&c.origin))
                    };
                    return Err(RpcError::new(
                        CODE_UNSUPPORTED,
                        format!("Passkeys are not offered to {to}"),
                    ));
                }
            }
            "email" => {
                if self.config.email_sender.is_none() {
                    return Err(RpcError::new(CODE_UNSUPPORTED, "Email sign-in is disabled"));
                }
            }
            "external" => {
                // This server has no sign-in page (§4.11.5).
                return Err(RpcError::new(
                    CODE_UNSUPPORTED,
                    "External sign-in is not offered",
                ));
            }
            "token" | "guest" => {}
            _ => {
                return Err(RpcError::new(
                    CODE_UNSUPPORTED,
                    "Unknown authentication scheme",
                ));
            }
        }
        // Every attempt counts, failed ones too, but not a guest auth that
        // changes nothing (Cloudflare's handleAuth).
        if scheme != "guest" || st.client_user(c).is_none() {
            st.charge_auth_locked(c)?;
        }
        // A user_id is never empty, nor contains whitespace or control
        // characters (§2.4): requesting one that could be no user_id is
        // invalid_params, with any scheme.
        if req.params.contains_key("user_id") {
            let requested = parse_string(&req.params, "user_id", true)?;
            if !valid_id(&requested) {
                return Err(invalid_params(
                    "user_id must not be empty, or contain whitespace or control characters",
                ));
            }
        }
        match scheme.as_str() {
            "webauthn" => return st.authenticate_passkey(c, req),
            "email" => return st.authenticate_email(c, req),
            "token" => return st.authenticate_token(c, req),
            _ => {}
        }
        if let Some(user_id) = st.client_user(c) {
            // Guest auth on a signed-in connection answers with the identity
            // it has. It signs the connection in as no other user, so it is
            // no sign-in and sends nothing after its result (§4.5).
            let result = obj! {"you" => st.you_locked(&st.users[&user_id])};
            c.send_result(req, result.clone().into());
            return Ok(result.into());
        }
        // A requested name or user_id is not honored (§3.2 lets the server
        // assign identity), as apron-server-cloudflare's guests are not.
        let (id, number) = st.next_guest_id_locked();
        let user = st.new_user_locked(&id, &format!("Guest {number}"));
        st.users.insert(id.clone(), user);
        st.touch_user(&id);
        // A new guest joins the default room, so their room list is not
        // empty.
        Ok(st
            .switch_user_locked(c, req, &id, Object::new(), true, true, None)?
            .into())
    }

    pub(crate) fn update_profile(
        self: &Arc<Self>,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        self.lock().update_profile_locked(c, req)
    }
}

/// One of an account's connections, as make_room_locked weighs it: when it
/// opened and was last heard from, in Unix nanoseconds, and whether it has
/// missed a ping.
struct Contact {
    id: ClientId,
    opened: i64,
    heard: i64,
    quiet: bool,
}

/// The `~private` notice to a connection whose sign-in closed others of
/// the account's: how many were open, which closed, and how to report it.
/// A time on another UTC day than now carries its date.
fn eviction_notice(open: usize, limit: usize, evicted: &[Contact], now: i64) -> String {
    let utc = |ns: i64| rust_stdlib::time::unix(0, ns).utc();
    let day = utc(now).format("2006-01-02");
    let at = |ns: i64| {
        if utc(ns).format("2006-01-02") == day {
            utc(ns).format("15:04")
        } else {
            utc(ns).format("2006-01-02 15:04")
        }
    };
    let times: Vec<String> = evicted.iter().map(|o| at(o.opened)).collect();
    let opened = match times.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => times.concat(),
    };
    let quiet = evicted.iter().all(|o| o.quiet);
    let (headline, which) = if let [one] = evicted {
        if quiet {
            (
                "Signed out a connection that stopped answering.".to_owned(),
                format!(
                    "one not heard from since {} UTC (opened {opened} UTC) was",
                    at(one.heard)
                ),
            )
        } else {
            (
                "Signed out your oldest connection.".to_owned(),
                format!("the oldest (opened {opened} UTC) was"),
            )
        }
    } else {
        let n = evicted.len();
        let oldest = evicted.iter().all(|o| !o.quiet);
        if quiet {
            (
                format!("Signed out {n} connections that stopped answering."),
                format!("{n} not heard from lately (opened {opened} UTC) were"),
            )
        } else if oldest {
            (
                format!("Signed out your {n} oldest connections."),
                format!("the {n} oldest (opened {opened} UTC) were"),
            )
        } else {
            (
                format!("Signed out {n} of your connections."),
                format!(
                    "those that stopped answering, then the oldest (opened {opened} UTC), were"
                ),
            )
        }
    };
    format!(
        "**{headline}** This account had {open} connections open, more than the {limit} this server allows at once, so {which} closed to make room for this one.\n\nIf this doesn't sound right then it could be a bug, please report it to the server admin with the time {} UTC.",
        utc(now).format("2006-01-02 15:04")
    )
}
