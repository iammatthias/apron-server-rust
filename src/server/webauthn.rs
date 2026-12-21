//! Passkeys (§4.10) and the bearer token sessions of passkey and email
//! sign-in (§3.2): webauthn.go, ported call for call against
//! `crate::webauthn`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rust_stdlib::encoding::base64::URL_SAFE_NO_PAD;
use rust_stdlib::encoding::json::jsontext::Value;
use rust_stdlib::net::http;
use rust_stdlib::time::{self, Duration, Time};
use rust_stdlib_crypto::{rand, sha256};

use super::bots::{BOT_SIGNS_IN_WITH_TOKEN, BOT_TOKEN_PREFIX};
use super::client::{Client, TokenKind};
use super::devices::DEVICE_TOKEN_PREFIX;
use super::protocol::*;
use super::remap::Remap;
use super::rooms::room_update;
use super::server::State;
use super::tokens::{Held, TokenTable};
use super::user_ids::{candidate_user_id, normalize_name};
use crate::obj;
use crate::webauthn::protocol::{
    self as wa, AuthenticatorSelection, ResidentKeyRequirement, UserVerificationRequirement,
};
use crate::webauthn::{self, Credential, SessionData, User};

pub use crate::webauthn::WebAuthn;

pub const PASSKEY_LIFETIME: Duration = Duration::from_mins(2);

/// Where a browser looks for an RP ID's related origins:
/// https://www.w3.org/TR/webauthn-3/#sctn-related-origins
pub const RELATED_ORIGINS_PATH: &str = "/.well-known/webauthn";

/// `GET` or `HEAD` of `/.well-known/webauthn` on the host that is the RP ID:
/// `--webauthn.origin`s as WebAuthn related origins, so a frontend on
/// another site may use this RP ID (apron-server-cloudflare's
/// handleRelatedOrigins). On another host, where a browser never looks, or
/// with any other method, the path is unknown.
pub(crate) fn handle_related_origins(
    w: &mut dyn http::ResponseWriter,
    r: &mut http::Request,
    rp_id: &str,
    body: &[u8],
) {
    let host = match rust_stdlib::net::split_host_port(&r.host) {
        Ok((host, _)) => host,
        Err(_) => r.host.clone(),
    };
    if (r.method != http::METHOD_GET && r.method != http::METHOD_HEAD)
        || !host.eq_ignore_ascii_case(rp_id)
    {
        http::not_found(w, r);
        return;
    }
    let header = w.header();
    header.set("Content-Type", "application/json");
    header.set("Cache-Control", "public, max-age=300");
    header.set("X-Content-Type-Options", "nosniff");
    if r.method == http::METHOD_HEAD {
        w.write_header(http::STATUS_OK);
        return;
    }
    let _ = std::io::Write::write_all(w, body);
}
pub const SESSION_LIFETIME: Duration = Duration::from_hours(30 * 24);
/// Sessions one account keeps, far more devices and browsers than one
/// person signs in from. Every passkey or email sign-in adds one, so the
/// bound keeps an account signing in again and again from growing the
/// store (apron-server-go's maxSessionsPerUser).
pub const MAX_SESSIONS_PER_USER: usize = 100;
/// Passkeys one account may hold (Cloudflare's MAX_PASSKEYS_PER_USER).
pub const MAX_PASSKEYS: usize = 8;

/// A passkey user's handle and credentials, persisted with the user
/// (persist.rs). Go's `passkeyUser` also points back at its user; here the
/// user owns it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PasskeyUser {
    pub handle: Vec<u8>,
    pub credentials: Vec<Credential>,
    /// A discoverable credential retains the handle issued before a merge.
    pub handles: BTreeMap<Vec<u8>, Vec<u8>>,
    /// When each credential, by its ID, was added and last used, for
    /// `/logins`; one stored before these were kept has none.
    pub times: BTreeMap<Vec<u8>, PasskeyTimes>,
}

/// When a passkey was added and last signed in with, in Unix milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PasskeyTimes {
    pub added: i64,
    pub used: i64,
}

/// The `webauthn::User` of one ceremony: Go's `passkeyUser`, or, for a
/// guest's registration, the new account as Cloudflare offers it, with its
/// user_id as the user name and its name as the display name.
pub(super) struct PasskeyView<'a> {
    pub(super) user_id: &'a str,
    pub(super) handle: &'a [u8],
    pub(super) credentials: &'a [Credential],
    pub(super) user_name: String,
    pub(super) label: String,
}

impl User for PasskeyView<'_> {
    fn webauthn_id(&self) -> &[u8] {
        self.handle
    }
    fn webauthn_name(&self) -> String {
        self.user_name.clone()
    }
    fn webauthn_display_name(&self) -> String {
        self.label.clone()
    }
    fn webauthn_credentials(&self) -> &[Credential] {
        self.credentials
    }
}

/// Go's `passkeyUser.WebAuthnName`: the user's name, or its user_id.
pub(super) fn passkey_name(name: &str, user_id: &str) -> String {
    if name.is_empty() {
        user_id.to_owned()
    } else {
        name.to_owned()
    }
}

#[derive(Clone, Debug)]
pub struct PasskeyCeremony {
    pub challenge_id: String,
    pub action: String,
    pub identity_id: String,
    pub rp_id: String,
    pub origin: String,
    /// The user handle a registration's passkey gets; empty for a login.
    pub handle: Vec<u8>,
    /// The new account a guest's registration makes: the user_id picked at
    /// begin, claimed only when it finishes, and its name; both empty for a
    /// login, or a passkey added to an account.
    pub candidate_id: String,
    pub name: String,
    pub data: SessionData,
    pub expires: Time,
}

/// A bearer token's sign-in (§3.2): the account it resumes, bound to the
/// frontend origin that signed in, or to none for a code from the passkey
/// page (§4.10.1), whose ceremony ran on the server's own origin.
#[derive(Clone, Debug)]
pub struct Session {
    pub user: String,
    pub origin: String,
    pub any_origin: bool,
    pub expires: Time,
}

/// The start of a session token bound to no origin, as Cloudflare's
/// `SESSION_TOKEN_PREFIX` marks one.
pub const UNBOUND_SESSION_PREFIX: &str = "apron_session_";

/// The SHA-256 of a bearer token.
pub type SessionKey = [u8; 32];

impl Held for Session {
    const ONE_PER_HOLDER: bool = false;
    fn holder(&self) -> &str {
        &self.user
    }
    fn set_holder(&mut self, to: &str) {
        self.user = to.to_owned();
    }
}

/// The sessions by key, with an index by expiry every change keeps in step,
/// so a prune visits only the expired sessions.
#[derive(Default)]
pub struct Sessions {
    tokens: TokenTable<Session>,
    by_expiry: BTreeSet<(i64, SessionKey)>,
}

impl Sessions {
    pub fn get(&self, key: &SessionKey) -> Option<&Session> {
        self.tokens.get(key)
    }

    pub fn keys(&self) -> impl Iterator<Item = &SessionKey> {
        self.tokens.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    pub fn insert(&mut self, key: SessionKey, session: Session) {
        self.remove(&key);
        self.by_expiry.insert((session.expires.unix_nano(), key));
        self.tokens.insert(key, session);
    }

    pub fn remove(&mut self, key: &SessionKey) -> Option<Session> {
        let session = self.tokens.remove(key)?;
        self.by_expiry.remove(&(session.expires.unix_nano(), *key));
        Some(session)
    }

    /// Removes the sessions of every user `remap` drops or renames, so a
    /// renamed user signs in again, and returns their keys.
    pub(super) fn remap(&mut self, remap: &Remap) -> Vec<SessionKey> {
        let keys = self.tokens.remove_holders(remap);
        for key in &keys {
            self.by_expiry.retain(|(_, k)| k != key);
        }
        keys
    }

    /// Removes every session of user, and returns their keys.
    pub fn remove_of(&mut self, user: &str) -> Vec<SessionKey> {
        let keys: Vec<SessionKey> = self.tokens.of(user).map(|(key, _)| key).collect();
        for key in &keys {
            self.remove(key);
        }
        keys
    }

    /// Removes the user's sessions past MAX_SESSIONS_PER_USER, never `keep`:
    /// those that expire soonest, used least recently, go first. Returns
    /// their keys.
    fn cap(&mut self, user: &str, keep: &SessionKey) -> Vec<SessionKey> {
        let mut held: Vec<(i64, SessionKey)> = self
            .tokens
            .of(user)
            .filter(|(key, _)| key != keep)
            .map(|(key, session)| (session.expires.unix_nano(), key))
            .collect();
        let excess = (held.len() + 1).saturating_sub(MAX_SESSIONS_PER_USER);
        held.sort_unstable();
        let gone: Vec<SessionKey> = held.into_iter().take(excess).map(|(_, key)| key).collect();
        for key in &gone {
            self.remove(key);
        }
        gone
    }

    pub fn renew(&mut self, key: &SessionKey, expires: Time) {
        if let Some(mut session) = self.remove(key) {
            session.expires = expires;
            self.insert(*key, session);
        }
    }

    /// The sessions expired at `now`.
    pub fn expired(&self, now: &Time) -> Vec<SessionKey> {
        self.by_expiry
            .range(..=(now.unix_nano(), [u8::MAX; 32]))
            .map(|(_, key)| *key)
            .filter(|key| !now.before(&self.tokens.get(key).expect("indexed").expires))
            .collect()
    }
}

fn denied(message: &str) -> RpcError {
    RpcError::new(CODE_DENIED, message)
}

/// The JSON of a connection's Origin as a refusal quotes it, bounded as
/// apron-server-cloudflare bounds it.
pub(super) fn quoted_origin(origin: &str) -> String {
    let bounded: String = origin.chars().take(200).collect();
    String::from_utf8(encode_json(&Json::from(bounded)).unwrap_or_default()).unwrap_or_default()
}

/// The refusal of a ceremony in the client to a connection whose Origin is
/// not one of `--webauthn.origin` (§4.10): `page` when the passkey page is
/// the way in (§4.10.1). A connection with no Origin sends an empty one.
pub(super) fn passkey_origin_refusal(origin: &str, page: bool) -> RpcError {
    let refused = if origin.is_empty() {
        "This connection sends no Origin".to_owned()
    } else {
        format!(
            "Origin {} is not configured for passkeys",
            quoted_origin(origin)
        )
    };
    let remedy = if page {
        Some("use a code from the passkey page in external.url")
    } else if origin.is_empty() {
        Some("passkeys need a configured origin")
    } else {
        None
    };
    match remedy {
        Some(remedy) => denied(&format!("{refused}; {remedy}")),
        None => denied(&refused),
    }
}

fn missing_challenge() -> RpcError {
    denied("Passkey challenge is missing or expired")
}

fn verification_failed() -> RpcError {
    denied("Passkey verification failed")
}

impl State {
    fn ceremony_slot(&mut self, c: &Client) -> &mut Option<PasskeyCeremony> {
        &mut self
            .clients
            .get_mut(&c.id)
            .expect("a connection is registered while it reads")
            .ceremony
    }

    /// Runs with passkeys configured. One outstanding challenge is retained
    /// per connection; finishing consumes it even on failure. Auth responses
    /// are never deduplicated, so replay cannot resurrect a consumed
    /// challenge.
    pub fn authenticate_passkey(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<Json, RpcError> {
        let w = self
            .config
            .web_authn
            .clone()
            .expect("authenticate checks passkeys are configured");
        let action = parse_string(&req.params, "action", true)?;
        if action.is_empty() {
            return Err(invalid_params("action must be a non-empty string"));
        }
        let now = time::now();
        self.prune_sessions_locked(&now);
        match action.as_str() {
            "register" | "login" => {
                let step = parse_string(&req.params, "step", true)?;
                if step.is_empty() {
                    return Err(invalid_params("step must be a non-empty string"));
                }
                match step.as_str() {
                    "begin" => self.begin_passkey(c, req, &action, &w, &now),
                    // A code from the passkey page finishes the exchange
                    // instead of a credential, on any connection (§4.10.1).
                    "finish" if req.params.contains_key("code") => {
                        self.finish_passkey_code_locked(c, req, &action, &now)
                    }
                    "finish" if !self.passkeys_offered(&c.origin) => Err(passkey_origin_refusal(
                        &c.origin,
                        self.passkey_page_origin(c).is_some(),
                    )),
                    "finish" => self.finish_passkey_ceremony(c, req, &action, &w, &now),
                    _ => Err(invalid_params("Passkey step must be begin or finish")),
                }
            }
            _ => Err(invalid_params("Unknown passkey action")),
        }
    }

    fn begin_passkey(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        action: &str,
        w: &WebAuthn,
        now: &Time,
    ) -> Result<Json, RpcError> {
        // Starting any new ceremony replaces the previous pending one. The
        // replacement happens before policy and library errors so a stale
        // pending challenge can never be resumed after a new begin was
        // attempted.
        *self.ceremony_slot(c) = None;

        // The passkey page serves a client that cannot use the RP ID
        // (§4.10.1): its URL comes with the ceremony, or alone where the
        // client has none, as apron-server-cloudflare's begin.
        let external = self.passkey_external_locked(c, req, action)?;
        let in_client = self.passkeys_offered(&c.origin)
            && (action == "login" || self.client_user(c).is_some());
        if let (false, Some(external)) = (in_client, &external) {
            let result: Json = obj! {"external" => external.clone()}.into();
            c.send_result(req, result.clone());
            return Ok(result);
        }

        let mut identity_id = String::new();
        let mut handle = Vec::new();
        let mut candidate_id = String::new();
        let mut name = String::new();
        let (public_key, mut data) = if action == "register" {
            let Some(user_id) = self.client_user(c) else {
                return Err(denied("Sign in as a guest before adding a passkey"));
            };
            let u = &self.users[&user_id];
            // A passkey would make the bot an account (bots.rs).
            if u.bot() {
                return Err(denied(BOT_SIGNS_IN_WITH_TOKEN));
            }
            if user_id == super::admin::ADMIN_USER_ID && u.invited {
                return Err(denied(super::admin::ADMIN_SIGNS_IN_WITH_TOKEN));
            }
            if u.account() {
                self.ensure_passkey_handle_locked(&user_id);
            }
            let u = &self.users[&user_id];
            identity_id = user_id.clone();
            // A guest is no account: its registration makes one under a new
            // user_id, as apron-server-cloudflare's does (docs/DEVIATIONS.md).
            if !u.account() {
                name = normalize_name(&parse_string(&req.params, "name", false)?);
                candidate_id = candidate_user_id(&name, |id| self.user_id_taken_locked(id));
                if name.is_empty() {
                    name = u.name.clone();
                }
            }
            let fresh;
            let passkey = match &u.passkey {
                Some(passkey) => passkey,
                None => {
                    fresh = PasskeyUser {
                        handle: rand::text().into_bytes(),
                        ..PasskeyUser::default()
                    };
                    &fresh
                }
            };
            if passkey.credentials.len() >= MAX_PASSKEYS {
                return Err(denied(&format!(
                    "Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins"
                )));
            }
            let exclusions = passkey
                .credentials
                .iter()
                .map(Credential::descriptor)
                .collect();
            let registering = if candidate_id.is_empty() {
                PasskeyView {
                    user_id: &u.id,
                    handle: &passkey.handle,
                    credentials: &passkey.credentials,
                    user_name: passkey_name(&u.name, &u.id),
                    label: passkey_name(&u.name, &u.id),
                }
            } else {
                PasskeyView {
                    user_id: &candidate_id,
                    handle: &passkey.handle,
                    credentials: &passkey.credentials,
                    user_name: candidate_id.clone(),
                    label: passkey_name(&name, &candidate_id),
                }
            };
            let (mut creation, data) = w
                .begin_registration(
                    &registering,
                    [
                        webauthn::with_registration_origin(c.origin.clone()),
                        webauthn::with_resident_key_requirement(ResidentKeyRequirement::REQUIRED),
                        webauthn::with_authenticator_selection(AuthenticatorSelection {
                            resident_key: ResidentKeyRequirement::REQUIRED,
                            user_verification: UserVerificationRequirement::REQUIRED,
                            ..AuthenticatorSelection::default()
                        }),
                        webauthn::with_exclusions(exclusions),
                    ],
                )
                .map_err(|_| denied("Unable to begin passkey registration"))?;
            handle = passkey.handle.clone();
            creation.response.timeout = PASSKEY_LIFETIME.milliseconds();
            (encode_value(&creation.response)?, data)
        } else {
            let (mut assertion, data) = w
                .begin_discoverable_login([
                    webauthn::with_login_origin(c.origin.clone()),
                    webauthn::with_user_verification(UserVerificationRequirement::REQUIRED),
                ])
                .map_err(|_| denied("Unable to begin passkey sign-in"))?;
            assertion.response.timeout = PASSKEY_LIFETIME.milliseconds();
            (encode_value(&assertion.response)?, data)
        };

        data.expires = now.add(PASSKEY_LIFETIME);
        let challenge_id = rand::text();
        *self.ceremony_slot(c) = Some(PasskeyCeremony {
            challenge_id: challenge_id.clone(),
            action: action.to_owned(),
            identity_id,
            rp_id: w.config.rpid.clone(),
            origin: c.origin.clone(),
            handle,
            candidate_id,
            name,
            expires: data.expires.clone(),
            data,
        });
        let mut result = obj! {"challenge_id" => challenge_id, "public_key" => public_key};
        if let Some(external) = external {
            result.insert("external".into(), external);
        }
        let result: Json = result.into();
        c.send_result(req, result.clone());
        Ok(result)
    }

    fn finish_passkey_ceremony(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        action: &str,
        w: &WebAuthn,
        now: &Time,
    ) -> Result<Json, RpcError> {
        let challenge_id = parse_string(&req.params, "challenge_id", true)?;
        if challenge_id.is_empty() {
            return Err(invalid_params("challenge_id must be a non-empty string"));
        }
        // An ID from another connection or a superseded begin does not
        // identify the current ceremony and therefore must not consume the
        // current one. A finish carrying the current ID consumes it before
        // parsing or verifying the proof, including malformed proofs and
        // policy failures.
        let slot = self.ceremony_slot(c);
        if slot
            .as_ref()
            .is_none_or(|ceremony| ceremony.challenge_id != challenge_id)
        {
            return Err(missing_challenge());
        }
        let ceremony = slot.take().expect("checked above");
        if ceremony.action != action {
            return Err(missing_challenge());
        }
        // Cloudflare reads the credential's shape before its finish looks
        // at the ceremony's expiry, binding and identity (index.ts, then
        // auth.ts `finish`), so a malformed one is `invalid_params` first.
        let raw = parse_passkey_credential(&req.params, &ceremony.action)?;
        if ceremony.rp_id != w.config.rpid
            || ceremony.origin != c.origin
            || !now.before(&ceremony.expires)
        {
            return Err(missing_challenge());
        }
        let current = self.client_user(c);
        if ceremony.action == "register" && current.as_deref() != Some(&ceremony.identity_id) {
            return Err(denied("Passkey registration identity changed"));
        }
        let mut replaced: Option<(Object, Vec<String>)> = None;
        let user_id = if ceremony.action == "register" {
            let new_account = !ceremony.candidate_id.is_empty();
            let user_id = if new_account {
                ceremony.candidate_id.clone()
            } else {
                ceremony.identity_id.clone()
            };
            let parsed = wa::parse_credential_creation_response_bytes(&raw)
                .map_err(|_| verification_failed())?;
            let registering = PasskeyView {
                user_id: &user_id,
                handle: &ceremony.handle,
                credentials: &[],
                user_name: String::new(),
                label: String::new(),
            };
            let credential = w
                .create_credential(&registering, &ceremony.data, parsed)
                .map_err(|_| verification_failed())?;
            let u = &self.users[&ceremony.identity_id];
            // An addition whose account lost the user handle it began under
            // (`/invite-reset` clears it), as Cloudflare's registerCredential
            // refuses it, then one whose account became a bot, as its store's
            // addCredential does, before either looks at the credential.
            if !new_account {
                if u.passkey
                    .as_ref()
                    .is_none_or(|user| user.handle != ceremony.handle)
                {
                    return Err(denied("Your account changed; reconnect and try again"));
                }
                if !u.account() {
                    return Err(denied("Only a registered user can add a passkey"));
                }
            }
            // A guest that became an account under its own user_id since
            // begin, as an email address makes it (email.rs). Cloudflare has
            // no email sign-in, so no such case or text.
            if new_account && u.account() {
                return Err(denied("Registration changed; try again"));
            }
            if self.credentials.contains_key(&credential.id.0) {
                return Err(denied("This passkey is already registered"));
            }
            // Another registration may have taken the last place since
            // begin; Cloudflare's store refuses it with the cap's own text.
            if u.passkey
                .as_ref()
                .is_some_and(|user| user.credentials.len() >= MAX_PASSKEYS)
            {
                return Err(denied(&format!(
                    "Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins"
                )));
            }
            let credential_id = credential.id.0.clone();
            let ms = time::now().unix_milli();
            let times = PasskeyTimes {
                added: ms,
                used: ms,
            };
            self.charge_registration_locked(c, new_account)?;
            if new_account {
                // Cloudflare's finish fails the same way when another
                // registration took the user_id since begin.
                if !self.claim_user_id_locked(&user_id) {
                    return Err(invalid_params("This account already exists"));
                }
                replaced = Some(self.guest_handover_locked(&ceremony.identity_id));
                let mut account = self.new_user_locked(&user_id, &ceremony.name);
                account.passkey = Some(PasskeyUser {
                    handle: ceremony.handle.clone(),
                    credentials: vec![credential],
                    handles: BTreeMap::new(),
                    times: BTreeMap::from([(credential_id.clone(), times)]),
                });
                self.users.insert(user_id.clone(), account);
                self.grant_roles_locked(&user_id);
            } else {
                let passkey = self
                    .users
                    .get_mut(&user_id)
                    .expect("the connection's user")
                    .passkey
                    .get_or_insert_with(|| PasskeyUser {
                        handle: ceremony.handle.clone(),
                        ..PasskeyUser::default()
                    });
                passkey.credentials.push(credential);
                passkey.times.insert(credential_id.clone(), times);
                // An unexpected passkey can be spotted and removed with
                // /logins.
                self.send_to_others_locked(
                    &user_id,
                    c,
                    "A passkey was added to your account from another connection. If it wasn't you, remove it with `/logins`.",
                );
            }
            self.touch_user(&user_id);
            self.credentials.insert(credential_id, user_id.clone());
            user_id
        } else {
            let parsed = wa::parse_credential_request_response_bytes(&raw)
                .map_err(|_| verification_failed())?;
            let users = &self.users;
            let credentials = &self.credentials;
            let (verified, credential) = w
                .validate_passkey_login(
                    |id: &[u8], handle: &[u8]| {
                        let passkey = credentials
                            .get(id)
                            .and_then(|user_id| users.get(user_id))
                            .and_then(|u| Some((u, u.passkey.as_ref()?)))
                            .filter(|(_, passkey)| {
                                passkey.handles.get(id).unwrap_or(&passkey.handle) == handle
                            });
                        match passkey {
                            Some((u, passkey)) => Ok(PasskeyView {
                                user_id: &u.id,
                                handle: passkey.handles.get(id).unwrap_or(&passkey.handle),
                                credentials: &passkey.credentials,
                                user_name: passkey_name(&u.name, &u.id),
                                label: passkey_name(&u.name, &u.id),
                            }),
                            None => Err("unknown credential"),
                        }
                    },
                    &ceremony.data,
                    &parsed,
                )
                .map_err(|_| verification_failed())?;
            if credential.authenticator.clone_warning {
                return Err(verification_failed());
            }
            let user_id = verified.user_id.to_owned();
            let passkey = self
                .users
                .get_mut(&user_id)
                .and_then(|u| u.passkey.as_mut())
                .expect("the verified user has a passkey");
            for stored in &mut passkey.credentials {
                if stored.id == credential.id {
                    *stored = credential.clone();
                }
            }
            passkey
                .times
                .entry(credential.id.0.clone())
                .or_default()
                .used = time::now().unix_milli();
            self.touch_user(&user_id);
            user_id
        };
        let origin = c.origin.clone();
        self.complete_passkey_sign_in_locked(
            c,
            req,
            &user_id,
            now,
            current.as_deref(),
            replaced,
            Some(&origin),
        )
    }

    /// What a new account takes over from the guest it retires: the guest's
    /// `from`, and its rooms in the order they were created.
    pub(super) fn guest_handover_locked(&self, guest_id: &str) -> (Object, Vec<String>) {
        let guest = &self.users[guest_id];
        let mut rooms: Vec<(i64, String)> = guest
            .joined
            .iter()
            .filter_map(|id| self.rooms.get(id).map(|r| (r.created_id, id.clone())))
            .collect();
        rooms.sort();
        (guest.from(), rooms.into_iter().map(|(_, id)| id).collect())
    }

    /// The connection's sign-in after a passkey (or a page's code) proved
    /// `user_id`, with a token bound to `origin`, or to none.
    /// `replaced` is the guest a new account retires, with its rooms.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn complete_passkey_sign_in_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        user_id: &str,
        now: &Time,
        current: Option<&str>,
        replaced: Option<(Object, Vec<String>)>,
        origin: Option<&str>,
    ) -> Result<Json, RpcError> {
        // A passkey added to the signed-in connection's account, and a
        // login as the user the connection is signed in as, change no user:
        // neither is a sign-in (§4.5).
        let sign_in = current != Some(user_id);
        let Some((guest, rooms)) = replaced else {
            // A passkey added keeps what signed the connection in, as
            // Cloudflare's completePasskeySignIn answers an addition without
            // becomeRegistered (`/users online`).
            let kept = (!sign_in)
                .then(|| self.clients.get(&c.id).map(|conn| conn.sign_in.clone()))
                .flatten();
            let result = self.sign_in_as_locked(c, req, user_id, now, sign_in, false, origin)?;
            if let (Some(kept), Some(conn)) = (kept, self.clients.get_mut(&c.id)) {
                conn.sign_in = kept;
            }
            return Ok(result);
        };
        // The guest is retired as the connection leaves it. The new account
        // takes its rooms, each a logged join the connection gets as
        // room_update memberships, as Cloudflare sends it, since it has the
        // rooms already; then those who share one learn it is the same
        // person (§3.3.3), and the connection gets what follows a sign-in.
        let user_id = user_id.to_owned();
        let result = self.sign_in_as_locked(c, req, &user_id, now, false, false, origin)?;
        for room_id in rooms {
            if let Some(membership) = self.add_member_locked(&user_id, &room_id) {
                self.send_to_user(
                    &user_id,
                    &room_update("memberships", vec![membership.into()]),
                );
            }
        }
        self.notify_user_id_change_locked(&user_id, guest);
        self.send_after_auth_locked(c);
        Ok(result)
    }

    /// Makes an account the connection's identity after an email sign-in,
    /// with a new bearer token for later
    /// connections in the result (§3.2). The connection's previous token is
    /// forgotten. `sign_in` is whether the auth signed the connection in as
    /// a user it was not signed in as, rather than adding a passkey to it or
    /// authenticating it again as the same user, which alone sends what
    /// follows a sign-in (§4.5). `join_default` joins a new account to the
    /// default room.
    pub fn sign_in_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        user_id: &str,
        now: &Time,
        sign_in: bool,
        join_default: bool,
    ) -> Result<Json, RpcError> {
        let origin = c.origin.clone();
        // An email link signs in whichever scheme presents it, so the
        // connection says `via email`, not the session it is given.
        let how = Some(TokenKind::Email);
        self.sign_in_with_locked(
            c,
            req,
            user_id,
            now,
            (sign_in, join_default),
            Some(&origin),
            how,
        )
    }

    /// `sign_in_locked` with the session bound to `origin`, or to none.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_in_as_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        user_id: &str,
        now: &Time,
        sign_in: bool,
        join_default: bool,
        origin: Option<&str>,
    ) -> Result<Json, RpcError> {
        let how = Some(TokenKind::Session);
        self.sign_in_with_locked(c, req, user_id, now, (sign_in, join_default), origin, how)
    }

    /// `sign_in_as_locked`, with `how` naming what authenticated the
    /// connection for `/users online`.
    #[allow(clippy::too_many_arguments)]
    fn sign_in_with_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        user_id: &str,
        now: &Time,
        (sign_in, join_default): (bool, bool),
        origin: Option<&str>,
        how: Option<TokenKind>,
    ) -> Result<Json, RpcError> {
        let previous = self.conn_token(c);
        self.sessions.remove(&previous);
        self.touch_session(previous);
        let (token, key) = self.new_session_locked(user_id, origin, now);
        self.set_conn_token(c, key);
        Ok(self
            .switch_user_locked(
                c,
                req,
                user_id,
                obj! {"token" => token},
                sign_in,
                join_default,
                how,
            )?
            .into())
    }

    /// Issues a bearer token that resumes the account from the origin, or
    /// from any origin for `None`, for SESSION_LIFETIME, renewed by a use
    /// past half of it (§3.2). Only its SHA-256 is kept, as the session's
    /// key. Past MAX_SESSIONS_PER_USER, the account's sessions that expire
    /// soonest are forgotten.
    pub fn new_session_locked(
        &mut self,
        user_id: &str,
        origin: Option<&str>,
        now: &Time,
    ) -> (String, [u8; 32]) {
        let mut secret = [0u8; 32];
        rand::read(&mut secret);
        let prefix = if origin.is_some() {
            ""
        } else {
            UNBOUND_SESSION_PREFIX
        };
        let token = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(secret));
        let key = sha256::sum256(token.as_bytes());
        self.sessions.insert(
            key,
            Session {
                user: user_id.to_owned(),
                origin: origin.unwrap_or_default().to_owned(),
                any_origin: origin.is_none(),
                expires: now.add(SESSION_LIFETIME),
            },
        );
        self.touch_session(key);
        for forgotten in self.sessions.cap(user_id, &key) {
            self.touch_session(forgotten);
        }
        (token, key)
    }

    /// Forgets expired sessions. Go ranges over every session; the expiry
    /// index visits only the expired ones.
    pub fn prune_sessions_locked(&mut self, now: &Time) {
        for key in self.sessions.expired(now) {
            self.sessions.remove(&key);
            self.touch_session(key);
        }
    }

    /// Resumes a passkey or email sign-in through the protocol's token
    /// scheme (§3.2). Keeping this outside the WebAuthn action space
    /// preserves §4.10's register/login action grammar while retaining the
    /// example server's bearer token policy.
    pub fn authenticate_token(&mut self, c: &Arc<Client>, req: &Request) -> Result<Json, RpcError> {
        let now = time::now();
        // A pending ceremony stays, as Cloudflare keeps it across a
        // sign-in: a registration's finish then says the identity changed.
        let token = parse_string(&req.params, "token", true)?;
        if token.is_empty() {
            return Err(invalid_params("token must be a non-empty string"));
        }
        if self.is_admin_token(&token) {
            return self.authenticate_admin_locked(c, req);
        }
        if token.starts_with(DEVICE_TOKEN_PREFIX)
            || (token.starts_with(super::invites::INVITE_TOKEN_PREFIX)
                && self
                    .devices
                    .get(&sha256::sum256(token.as_bytes()))
                    .is_some())
        {
            return self.authenticate_device_locked(c, req, &token);
        }
        if token.starts_with(super::invites::JOIN_TOKEN_PREFIX) {
            return self.authenticate_join_locked(c, req, &token);
        }
        if token.starts_with(super::invites::INVITE_TOKEN_PREFIX) {
            return self.authenticate_invite_locked(c, req, &token);
        }
        if token.starts_with(BOT_TOKEN_PREFIX) {
            return self.authenticate_bot_locked(c, req, &token);
        }
        if token.starts_with(super::webhook::TOKEN_PREFIX) {
            return self.authenticate_webhook_token_locked(c, req, &token);
        }
        self.prune_sessions_locked(&now);
        let key = sha256::sum256(token.as_bytes());
        let Some((user_id, expires)) = self
            .sessions
            .get(&key)
            .filter(|session| {
                (session.any_origin || session.origin == c.origin) && now.before(&session.expires)
            })
            .map(|session| (session.user.clone(), session.expires.clone()))
        else {
            // A temporary token approves its proposal with this scheme too,
            // as a client presents the token of a link that isn't its own
            // (§4.11.2).
            if self.config.email_sender.is_some() && self.may_approve_locked(c, &token) {
                return self.approve_locked(c, req);
            }
            return Err(denied("Session expired; sign in again"));
        };
        // A resume once half the lifetime has passed renews the session for
        // a full one, as Cloudflare's does, so an active user is never
        // forced back through a ceremony. The token itself is not rotated,
        // since several tabs may share one persisted token: the result
        // carries the presented token, which clients keep as the latest.
        if expires.sub(&now) < SESSION_LIFETIME / 2 {
            self.sessions.renew(&key, now.add(SESSION_LIFETIME));
            self.touch_session(key);
        }
        self.set_conn_token(c, key);
        // Resuming the user the connection is signed in as is no sign-in
        // (§4.5), and sends nothing after its result.
        let sign_in = self.client_user(c).as_deref() != Some(&user_id);
        Ok(self
            .switch_user_locked(
                c,
                req,
                &user_id,
                obj! {"token" => token},
                sign_in,
                false,
                Some(TokenKind::Session),
            )?
            .into())
    }

    fn conn_token(&self, c: &Client) -> [u8; 32] {
        self.clients.get(&c.id).map_or([0; 32], |conn| conn.token)
    }

    pub(super) fn set_conn_token(&mut self, c: &Client, key: [u8; 32]) {
        if let Some(conn) = self.clients.get_mut(&c.id) {
            conn.token = key;
        }
    }
}

fn encode_value<T: rust_stdlib::encoding::json::v2::MarshalTo>(
    value: &T,
) -> Result<Json, RpcError> {
    let encoded = encode_json(value)
        .ok_or_else(|| RpcError::new(CODE_INTERNAL_ERROR, "Unable to encode passkey options"))?;
    decode_non_null::<Json>(&encoded)
        .ok_or_else(|| RpcError::new(CODE_INTERNAL_ERROR, "Unable to encode passkey options"))
}

fn null_or_absent(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.0.trim_ascii() == b"null")
}

fn non_empty_string(value: Option<&Value>) -> bool {
    value
        .and_then(|v| decode_non_null::<String>(&v.0))
        .is_some_and(|text| !text.is_empty())
}

/// Performs only wire-shape validation, as Cloudflare's
/// passkeyCredentialParam does, in its order and words (its objectParam
/// names a field without the `credential.` before it). A syntactically
/// shaped credential with invalid base64, authenticator data, origin, RP,
/// UV, or signature remains a failed proof and is reported as denied by
/// the caller.
pub(super) fn parse_passkey_credential(params: &Params, action: &str) -> Result<Vec<u8>, RpcError> {
    let Some(mut credential) = params
        .get("credential")
        .and_then(|raw| decode_non_null::<BTreeMap<String, Value>>(&raw.0))
    else {
        return Err(invalid_params("credential must be an object"));
    };
    let required = |value: Option<&Value>, name: &str| {
        value
            .and_then(|v| decode_non_null::<String>(&v.0))
            .filter(|text| !text.is_empty())
            .ok_or_else(|| invalid_params(format!("credential.{name} must be a non-empty string")))
    };
    let id = required(credential.get("id"), "id")?;
    let raw_id = required(credential.get("rawId"), "rawId")?;
    let base64url = |text: &str| {
        (1..=1024).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !base64url(&id) || raw_id != id {
        return Err(invalid_params("credential.id must be unpadded base64url"));
    }
    if credential
        .get("type")
        .and_then(|t| decode_non_null::<String>(&t.0))
        .is_none_or(|t| t != "public-key")
    {
        return Err(invalid_params("credential.type must be public-key"));
    }
    let Some(mut response) = credential
        .get("response")
        .and_then(|raw| decode_non_null::<BTreeMap<String, Value>>(&raw.0))
    else {
        return Err(invalid_params("response must be an object"));
    };
    let fields: &[&str] = if action == "register" {
        &["clientDataJSON", "attestationObject"]
    } else {
        &["clientDataJSON", "authenticatorData", "signature"]
    };
    for name in fields {
        required(response.get(*name), &format!("response.{name}"))?;
    }
    // A login's, when present (null included, as Cloudflare's `!==
    // undefined` has it); neither server reads a registration's.
    if action != "register" && response.contains_key("userHandle") {
        required(response.get("userHandle"), "response.userHandle")?;
    }
    // Some password managers (1Password in Chrome on macOS) leave the
    // extension results out or send null; Cloudflare counts either as `{}`.
    if null_or_absent(credential.get("clientExtensionResults")) {
        credential.insert("clientExtensionResults".into(), Value(b"{}".to_vec()));
    } else if decode_non_null::<BTreeMap<String, Value>>(&credential["clientExtensionResults"].0)
        .is_none()
    {
        return Err(invalid_params("clientExtensionResults must be an object"));
    }
    // Cloudflare checks neither, and verification never reads them; the
    // library's typed decode would refuse a malformed one, so it is left
    // out instead.
    if !non_empty_string(credential.get("authenticatorAttachment")) {
        credential.remove("authenticatorAttachment");
    }
    if response
        .get("transports")
        .is_some_and(|t| decode_non_null::<Vec<String>>(&t.0).is_none())
    {
        response.remove("transports");
    }
    let response = encode_json(&response).ok_or_else(|| invalid_params("credential is invalid"))?;
    credential.insert("response".into(), Value(response));
    encode_json(&credential).ok_or_else(|| invalid_params("credential is invalid"))
}
