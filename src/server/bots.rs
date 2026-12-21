//! `/invite-bot`: an account gets one bot of its own, made as `bot_<user_id>`
//! and named after it, or a moderator names another bot. Each gets a
//! bearer token that signs in as the bot through the `token` scheme (§3.2),
//! from any origin, until `/invite-bot` again mints a new one. It follows
//! apron-server-cloudflare's `/invite-bot`.
//!
//! A bot is a user with an owner and no credential: it persists as an
//! account does, but `account()` is false for it, so it gets no account
//! commands, and it can never add a passkey or an email address.

use std::sync::Arc;

use rust_stdlib::time::{self, Duration, Time};
use rust_stdlib_crypto::sha256;

use super::client::{Client, ClientId, TokenKind};
use super::commands::CommandCtx;
use super::email::web_socket_url;
use super::protocol::*;
use super::remap::{Fate, Remap};
use super::server::State;
use super::tokens::{Held, TokenTable};
use super::user_ids::normalize_name;
use super::users::UserState;
use super::webauthn::SessionKey;
use super::webhooks::HookState;

/// Starts every bot's user_id, followed by its owner's. No other user may
/// have one (`user_ids::requestable`).
pub const BOT_ID_PREFIX: &str = "bot_";
pub const BOT_TOKEN_PREFIX: &str = "apron_bot_";
/// The one server role (§3.3) a bot holds.
pub const BOT_ROLE: &str = "bot";
/// Refuses a bot's request to add a passkey or an email address.
pub const BOT_SIGNS_IN_WITH_TOKEN: &str =
    "A bot signs in only with its token; it cannot add a passkey or an email address";

/// A bot token, kept by the SHA-256 of the token: the bot it signs in as and
/// the account that minted it.
#[derive(Clone, Debug)]
pub struct BotToken {
    pub bot: String,
    pub owner: String,
    pub created: Time,
}

/// The bot tokens, one a bot.
pub type BotTokens = TokenTable<BotToken>;

impl Held for BotToken {
    const ONE_PER_HOLDER: bool = true;
    fn holder(&self) -> &str {
        &self.bot
    }
    fn set_holder(&mut self, to: &str) {
        self.bot = to.to_owned();
    }
}

impl BotTokens {
    /// The keys of the tokens `owner` minted.
    pub fn owned_by(&self, owner: &str) -> Vec<SessionKey> {
        self.iter()
            .filter(|(_, token)| token.owner == owner)
            .map(|(key, _)| *key)
            .collect()
    }

    /// Removes the tokens of the bots `remap` drops and the tokens their
    /// owners minted, or gives the tokens the renamed owner minted to the
    /// new user_id, and returns their keys.
    pub(super) fn remap(&mut self, remap: &Remap) -> Vec<SessionKey> {
        let mut changed = self.remap_holders(remap);
        for from in remap.sources() {
            match remap.fate(from) {
                Fate::Rename(to) => {
                    for key in self.owned_by(from) {
                        self.get_mut(&key).expect("listed").owner = to.to_owned();
                        changed.push(key);
                    }
                }
                _ => {
                    for key in self.last_of(from).into_iter().chain(self.owned_by(from)) {
                        self.remove(&key);
                        changed.push(key);
                    }
                }
            }
        }
        changed
    }
}

/// The name of an account's bot: "Bot of" and the account's name, or its
/// user_id when it has none, within the name limits.
fn bot_name(owner: &UserState) -> String {
    let of = if owner.name.is_empty() {
        &owner.id
    } else {
        &owner.name
    };
    normalize_name(&format!("Bot of {of}"))
}

impl State {
    pub fn touch_bot(&mut self, key: SessionKey) {
        self.dirty.bots.insert(key);
    }

    /// The user_ids of the bots `owner` owns. Named bots can have unrelated ids.
    pub fn bots_of(&self, owner: &str) -> Vec<String> {
        self.users
            .values()
            .filter(|u| u.owner.as_deref() == Some(owner))
            .map(|u| u.id.clone())
            .collect()
    }

    /// Makes the sender's bot, or renames it after the sender's current
    /// name, and mints its token, replacing the last one: every connection
    /// of the bot closes. A new bot joins the default
    /// room, as a new guest does. The token goes to this connection only, in
    /// a ~private notice before the result (§1).
    pub(super) fn invite_bot_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c,
            room_id,
            args,
            ..
        } = *cx;
        let owner_id = cx.user_id.to_owned();
        let owner = &self.users[&owner_id];
        let privileged = owner.has_any_role(&["admin", "mod"]);
        let default = format!("bot_{owner_id}");
        let bot_id = if args.is_empty() {
            default.clone()
        } else {
            if !privileged {
                return Err(RpcError::new(
                    CODE_DENIED,
                    "/invite-bot <bot_user_id> needs one of the roles admin, mod",
                ));
            }
            let [id] = super::commands::user_id_args(args, "Usage: /invite-bot [<bot_user_id>]")?;
            let suffix = id.strip_prefix(BOT_ID_PREFIX).unwrap_or("").as_bytes();
            if !(1..=60).contains(&suffix.len())
                || !suffix[0].is_ascii_alphanumeric()
                || suffix.ends_with(b"-")
                || !suffix
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(invalid_params("bot_user_id must start with bot_, then 1 to 60 letters, digits, _ or -, starting with a letter or digit and ending with a letter, digit or _"));
            }
            id.to_owned()
        };
        let custom = bot_id != default;
        let existing = self.users.get(&bot_id);
        let name = if custom {
            existing
                .map(|u| u.name.clone())
                .unwrap_or_else(|| normalize_name(&bot_id))
        } else {
            bot_name(owner)
        };
        let exists = existing.is_some();
        if let Some(bot) = existing {
            match bot.owner.as_deref() {
                Some(id) if id == owner_id => {}
                Some("") if privileged => {}
                Some(_) => {
                    return Err(RpcError::new(
                        CODE_DENIED,
                        format!("{bot_id} belongs to another user"),
                    ))
                }
                None if custom => return Err(invalid_params(format!("user_id {bot_id} is taken"))),
                None => {
                    return Err(RpcError::new(
                        CODE_DENIED,
                        format!(
                        "The user_id {bot_id} belongs to someone else, so you cannot have a bot"
                    ),
                    ))
                }
            }
        } else if custom {
            let named = &bot_id[4..];
            if self.user_id_taken_locked(&bot_id) {
                return Err(invalid_params(format!("user_id {bot_id} is taken")));
            }
            if self.used_ids.contains(&named.to_lowercase()) {
                return Err(RpcError::new(
                    CODE_DENIED,
                    format!("{bot_id} is kept for {named}'s own bot"),
                ));
            }
        }
        if !exists {
            self.charge_registration_locked(c, true)?;
        }
        // A user_id is never reissued (§3.3): one a user held before the
        // bot_ prefix was reserved stays theirs.
        if !exists && !self.claim_user_id_locked(&bot_id) {
            return Err(RpcError::new(
                CODE_DENIED,
                format!("The user_id {bot_id} was taken, so you cannot have a bot"),
            ));
        }

        // The old token goes before the new one is minted, so the bot never
        // has two.
        let previous = self.bots.last_of(&bot_id);
        if let Some(old) = previous {
            self.bots.remove(&old);
            self.touch_bot(old);
        }
        // Whatever ran as the bot, with the old token or a webhook call's,
        // loses its connections, as on Cloudflare.
        self.revoke_bot_locked(&bot_id);

        if !exists {
            let mut bot = self.new_user_locked(&bot_id, &name);
            bot.owner = Some(owner_id.clone());
            self.users.insert(bot_id.clone(), bot);
            self.touch_user(&bot_id);
            self.grant_roles_locked(&bot_id);
            self.join_default_room_locked(&bot_id);
        } else if self.users[&bot_id].name != name {
            self.users.get_mut(&bot_id).expect("bot exists").name = name.clone();
            self.touch_user(&bot_id);
            self.notify_profile_locked(&bot_id, None, &ExtObject::new(), &[]);
        }

        if exists {
            self.users.get_mut(&bot_id).unwrap().owner = Some(owner_id.clone());
            self.touch_user(&bot_id);
        }
        let (token, key) = super::invites::new_token(BOT_TOKEN_PREFIX);
        self.bots.insert(
            key,
            BotToken {
                bot: bot_id.clone(),
                owner: owner_id,
                created: time::now(),
            },
        );
        self.touch_bot(key);

        let server = web_socket_url(&self.config.public_url);
        let server = if server.is_empty() {
            "this server's WebSocket URL".to_owned()
        } else {
            server
        };
        let text = format!(
            "Your bot signs in as **{name}** (`{bot_id}`) with this token. It replaces any earlier one, and anyone who has it can post as your bot, so keep it secret.\n\n```\n{token}\n```\n\nIf you're using an LLM, you can give it these instructions:\n\n```\nRead https://apron.chat/protocol\nConnect to {server}\nAuth using token scheme with this token: \"{token}\"\n```"
        );
        c.enqueue(&super::commands::private_notice(
            &self.rooms[room_id],
            &text,
        ));
        Ok(Object::new())
    }

    /// Closes and signs out every connection of the bot, those a webhook
    /// call's token signed in included, then forgets the bot's push
    /// registrations.
    fn revoke_bot_locked(&mut self, bot_id: &str) {
        let revoked: Vec<ClientId> = self
            .users
            .get(bot_id)
            .map(|u| u.clients.iter().copied().collect())
            .unwrap_or_default();
        for id in revoked {
            self.revoke_connection_locked(
                id,
                RpcError::new(CODE_DENIED, "Bot token replaced; sign in with the new one"),
            );
        }
        self.remove_pushes_of_locked(bot_id, |_| true);
    }

    /// Signs the connection in as a bot with its token, from any origin. The
    /// result carries no session token: the bot keeps its own.
    pub(super) fn authenticate_bot_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        token: &str,
    ) -> Result<Json, RpcError> {
        let key = sha256::sum256(token.as_bytes());
        let Some(bot_id) = self
            .bots
            .get(&key)
            .map(|b| b.bot.clone())
            .filter(|id| self.users.contains_key(id))
        else {
            return Err(RpcError::new(
                CODE_DENIED,
                "Bot token is not valid; its owner can get a new one with /invite-bot",
            ));
        };
        self.set_conn_token(c, key);
        let sign_in = self.client_user(c).as_deref() != Some(&bot_id);
        Ok(self
            .switch_user_locked(
                c,
                req,
                &bot_id,
                Object::new(),
                sign_in,
                false,
                Some(TokenKind::Bot),
            )?
            .into())
    }
}

/// How long a bot may go without signing in, posting or reacting before
/// the idle bot sweep signs it out, and how often the sweep runs.
pub const BOT_IDLE: Duration = super::users::DORMANCY;
pub const BOT_SWEEP_INTERVAL: Duration = Duration::from_hours(24);
/// Bots one sweep signs out; a full batch makes the next sweep due at once.
pub const BOT_SWEEP_BATCH: usize = 4;
/// A bot's activity is noted at most this often.
const BOT_ACTIVE_WRITE: Duration = Duration::from_hours(1);

impl State {
    /// Notes that a user whose only role is `bot` signed in, posted or
    /// reacted, for the idle bot sweep; at most hourly. Anyone else is left
    /// as is.
    pub fn note_bot_active_locked(&mut self, user_id: &str) {
        let now = time::now().unix_milli();
        let Some(u) = self.users.get_mut(user_id) else {
            return;
        };
        if u.roles != [BOT_ROLE] || now - u.active < BOT_ACTIVE_WRITE.milliseconds() {
            return;
        }
        u.active = now;
        self.touch_user(user_id);
    }

    /// The idle bot sweep, apron-server-cloudflare's: once due, signs out up
    /// to BOT_SWEEP_BATCH users whose only role is `bot` and that have been
    /// inactive for BOT_IDLE, oldest first. Each is closed, leaves its rooms
    /// with logged leaves, and loses its tokens; its account and what it
    /// posted stay, and its owner's next `/invite-bot` brings it back. The
    /// first sweep after a start with none due only sets one 60 days out, so
    /// bots active before are not taken for idle.
    pub fn sweep_idle_bots_locked(&mut self, now: &Time) {
        let now = now.unix_milli();
        if self.bot_sweep_at == 0 {
            self.bot_sweep_at = now + BOT_IDLE.milliseconds();
            return;
        }
        if now < self.bot_sweep_at {
            return;
        }
        let before = now - BOT_IDLE.milliseconds();
        let mut idle: Vec<(i64, String)> = self
            .users
            .values()
            .filter(|u| u.roles == [BOT_ROLE] && u.active > 0 && u.active < before)
            .map(|u| (u.active, u.id.clone()))
            .collect();
        idle.sort();
        idle.truncate(BOT_SWEEP_BATCH);
        self.bot_sweep_at = if idle.len() == BOT_SWEEP_BATCH {
            now
        } else {
            now + BOT_SWEEP_INTERVAL.milliseconds()
        };
        for (_, user_id) in idle {
            // A bot its webhook calls, or will once verified, stays signed in
            // however rarely it is called: not one paused, stopped after its
            // calls failed, or failing its verification.
            let called = self
                .hooks
                .of_user(&user_id)
                .iter()
                .any(|h| h.callable() || h.state == HookState::Verifying);
            if called {
                if let Some(u) = self.users.get_mut(&user_id) {
                    u.active = now;
                }
                self.touch_user(&user_id);
                continue;
            }
            self.sign_out_bot_locked(&user_id);
        }
    }

    fn sign_out_bot_locked(&mut self, user_id: &str) {
        let clients: Vec<ClientId> = self.users[user_id].clients.iter().copied().collect();
        for id in clients {
            self.revoke_connection_locked(
                id,
                RpcError::new(
                    CODE_DENIED,
                    "Signed out after 60 days without signing in or posting",
                ),
            );
        }
        let rooms: Vec<String> = self.users[user_id].joined.iter().cloned().collect();
        for room_id in rooms {
            self.leave_locked(user_id, &room_id);
        }
        if let Some(key) = self.bots.last_of(user_id) {
            self.bots.remove(&key);
            self.touch_bot(key);
        }
        if let Some(key) = self.invites.last_of(user_id) {
            self.invites.remove(&key);
            self.touch_invite(key);
        }
        let devices: Vec<SessionKey> = self.devices.of(user_id).map(|(key, _)| key).collect();
        for key in devices {
            self.devices.remove(&key);
            self.touch_device(key);
        }
        self.remove_pushes_of_locked(user_id, |_| true);
        if let Some(u) = self.users.get_mut(user_id) {
            u.active = 0;
        }
        self.touch_user(user_id);
    }
}
