//! The passkey page (§4.10.1, §4.12.3): apron-server-cloudflare's
//! "Sign-in pages" for the passkey page. `GET /passkey` shows it for a valid
//! authorization request; the page's script begins a ceremony on the
//! server's own origin (`POST /passkey/begin`), runs it, and finishes it
//! (`POST /passkey/finish`), which issues a code and sends the browser back
//! to the client. The client redeems the code with `webauthn` finish on any
//! connection (webauthn.rs). Codes, ceremonies and request handles are
//! sign_ins.rs's.

use std::collections::BTreeMap;
use std::sync::Arc;

use rust_stdlib::encoding::base64::URL_SAFE_NO_PAD;
use rust_stdlib::encoding::json::jsontext::Value;
use rust_stdlib::encoding::json::Bytes;
use rust_stdlib::net::http::{self, Request as HttpRequest, ResponseWriter};
use rust_stdlib::net::url;
use rust_stdlib::time::{self, Time};
use rust_stdlib_crypto::{rand, sha256};

use super::admin::ADMIN_USER_ID;
use super::client::Client;
use super::config::UNTRUSTED_ADDRESS;
use super::email::web_socket_url;
use super::limits::IpKey;
use super::oauth::{
    client_label, origin_of_endpoint, page_origin_serves, parse_passkey_page_request,
    recognised_client, redirect_target, redirect_with, AuthorizationRequest, PasskeyAction,
    CODE_TTL, PAGE_BEGIN_PATH, PAGE_CHALLENGE_TTL, PAGE_FINISH_PATH, PAGE_PREPARED_FRESH,
    PASSKEY_PAGE_PATH, REQUEST_HANDLE_TTL,
};
use super::protocol::*;
use super::server::{Server, State};
use super::sign_in_page::{page_headers, render_error_page, render_sign_in_page, PageView, Start};
use super::sign_ins::{
    sign_in_key, FinishedAnswer, SignInKind, StoredPageCeremony, StoredRegistration, StoredRequest,
    StoredRequestHandle, StoredSignInCode,
};
use super::user_ids::{candidate_user_id, normalize_name};
use super::webauthn::{
    parse_passkey_credential, passkey_name, PasskeyTimes, PasskeyView, MAX_PASSKEYS,
    PASSKEY_LIFETIME,
};
use crate::obj;
use crate::webauthn::protocol::{
    self as wa, AuthenticatorSelection, ResidentKeyRequirement, UserVerificationRequirement,
};
use crate::webauthn::{self, credential_parameters_default, Credential, SessionData, WebAuthn};

/// The most a page `POST` may carry: a passkey's answer is far smaller.
const MAX_PAGE_BODY_BYTES: i64 = 32 * 1024;
/// The longest query the page's begin takes back.
const MAX_PAGE_QUERY_BYTES: usize = 8_192;
/// The longest code a redemption reads: Cloudflare's MAX_SESSION_TOKEN_CHARS.
const MAX_CODE_CHARS: usize = 256;
/// A new account named nowhere, as Cloudflare names it.
const MEMBER_NAME: &str = "Member";

const NOT_UNDERSTOOD: &str = "The request was not understood.";
const PASSKEY_FAILED: &str = "That passkey didn't work here. Try again, or use another passkey.";
const SOMETHING_WENT_WRONG: &str = "Something went wrong. Try again.";
const HANDLE_EXPIRED: &str = "This link to add a passkey has expired. Start again from the app.";

/// The page's own JSON answer: a status and its body.
type Answer = (u16, Object);

fn error_answer(status: u16, message: &str) -> Answer {
    (status, obj! {"error" => message})
}

/// An answer for a refusal by the server's limits or policy, as
/// Cloudflare's signInFetch maps its errors.
fn refusal_answer(e: &RpcError) -> Answer {
    match e.code {
        CODE_RETRY_AFTER => error_answer(
            http::STATUS_TOO_MANY_REQUESTS,
            "Too many attempts. Wait a minute, then try again.",
        ),
        CODE_DENIED => error_answer(http::STATUS_BAD_REQUEST, &e.message),
        CODE_INVALID_PARAMS | CODE_TOO_LARGE => {
            error_answer(http::STATUS_BAD_REQUEST, SOMETHING_WENT_WRONG)
        }
        _ => error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG),
    }
}

/// A string parameter that must be there and not empty, as Cloudflare's
/// requiredString: anything else is `invalid_params`, before a code is
/// taken.
fn required_string(params: &Params, name: &str) -> Result<String, RpcError> {
    let value = parse_string(params, name, false)
        .ok()
        .filter(|v| params.contains_key(name) && !v.is_empty());
    value.ok_or_else(|| invalid_params(format!("{name} must be a non-empty string")))
}

fn random_b64(n: usize) -> String {
    let mut raw = vec![0u8; n];
    rand::read(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

fn stored_request(r: &AuthorizationRequest) -> StoredRequest {
    StoredRequest {
        client_id: r.client_id.clone(),
        redirect_uri: r.redirect_uri.clone(),
        code_challenge: r.code_challenge.clone(),
        state: r.state.clone(),
        resource: r.resource.clone(),
    }
}

/// The server's origin from its base URL (`--public-url`, or the scheme and
/// host a request reached), as clients work it out from the WebSocket
/// address (§4.12.1).
pub fn server_origin(base_url: &str) -> Option<String> {
    origin_of_endpoint(&web_socket_url(base_url))
}

impl State {
    /// The server's origin for a base URL where the passkey page serves it:
    /// the page is on and the origin's host is the RP ID or under it.
    pub fn page_origin_for(&self, base_url: &str) -> Option<String> {
        if !self.config.passkey_page {
            return None;
        }
        let rp_id = &self.config.web_authn.as_ref()?.config.rpid;
        server_origin(base_url).filter(|origin| page_origin_serves(origin, rp_id))
    }

    /// The passkey page's origin for a connection, where it is offered.
    pub fn passkey_page_origin(&self, client: &Client) -> Option<String> {
        self.page_origin_for(&client.base_url)
    }

    /// The relying party of a ceremony on the page: the server's, with the
    /// page's origin as its only origin, so the global origins that also
    /// feed `/.well-known/webauthn` are untouched.
    fn page_web_authn(&self, origin: &str) -> Option<WebAuthn> {
        let w = self.config.web_authn.as_ref()?;
        Some(WebAuthn {
            config: webauthn::Config {
                rp_origins: vec![origin.to_owned()],
                ..w.config.clone()
            },
        })
    }

    /// The page's brand line: the server's title and the origin's host.
    fn page_brand(&self, origin: &str) -> (String, String) {
        let title = if self.server_meta.title.is_empty() {
            self.config.server.title.clone()
        } else {
            self.server_meta.title.clone()
        };
        let title = if title.is_empty() {
            "Apron".to_owned()
        } else {
            title
        };
        let host = url::parse(origin).map(|u| u.host).unwrap_or_default();
        (title, host)
    }

    /// Whether `user_id` may take a passkey on the page: an account that is
    /// not a bot, nor the token-only `admin`.
    fn may_add_passkey(&self, user_id: &str) -> bool {
        self.users
            .get(user_id)
            .is_some_and(|u| u.account() && !u.bot() && !(user_id == ADMIN_USER_ID && u.invited))
    }

    /// The account's WebAuthn user handle, made now if it has none yet (an
    /// invited or email account), so that additions begun at once share
    /// it, as Cloudflare's `credentials.ensureHandle`.
    pub(super) fn ensure_passkey_handle_locked(&mut self, user_id: &str) {
        let u = self.users.get_mut(user_id).expect("the connection's user");
        if u.passkey.is_none() {
            u.passkey = Some(super::webauthn::PasskeyUser {
                handle: rand::text().into_bytes(),
                ..Default::default()
            });
            self.touch_user(user_id);
        }
    }

    /// An addition's `request` handle (§4.10.1): unguessable, bound to the
    /// account and its user handle then, and expiring. None at the cap.
    pub fn create_request_handle_locked(&mut self, user_id: &str, now_ms: i64) -> Option<String> {
        if !self.sign_in_room_locked(SignInKind::Request, now_ms) {
            return None;
        }
        let handle = format!("rq_{}", random_b64(32));
        let key = sign_in_key(&handle);
        let user_handle = self.users[user_id]
            .passkey
            .as_ref()
            .map(|p| p.handle.clone())
            .unwrap_or_default();
        self.sign_ins.requests.insert(
            key,
            StoredRequestHandle {
                user_id: user_id.to_owned(),
                handle: Bytes(user_handle),
                expires_ms: now_ms + REQUEST_HANDLE_TTL.milliseconds(),
            },
        );
        self.touch_sign_in(SignInKind::Request, key);
        Some(handle)
    }

    /// An addition's handle, still good, whose account may still take a
    /// passkey under the user handle it had then (`/invite-reset` changes
    /// it); else None.
    fn read_request_handle(&self, handle: &str, now_ms: i64) -> Option<StoredRequestHandle> {
        let record = self.sign_ins.requests.get(&sign_in_key(handle))?;
        if record.expires_ms <= now_ms || !self.may_add_passkey(&record.user_id) {
            return None;
        }
        let current = self.users[&record.user_id]
            .passkey
            .as_ref()
            .map_or(&[][..], |p| p.handle.as_slice());
        (current == record.handle.0.as_slice()).then(|| record.clone())
    }

    /// `GET /passkey`: the page for a valid request, else its error on the
    /// page itself, never sent to an unchecked return address.
    fn passkey_page_locked(&self, raw_query: &str, origin: &str, nonce: &str) -> (u16, String) {
        let (title, host) = self.page_brand(origin);
        let refuse = |heading: &str, message: &str| {
            (
                http::STATUS_BAD_REQUEST,
                render_error_page(heading, message, nonce, Some((&title, &host))),
            )
        };
        let (query, _) = url::parse_query(raw_query);
        let parsed = match parse_passkey_page_request(&query, origin) {
            Ok(parsed) => parsed,
            Err(message) => return refuse("This sign-in link doesn't work", &message),
        };
        let mut account = None;
        if let Some(handle) = &parsed.request {
            let Some(record) = self.read_request_handle(handle, time::now().unix_milli()) else {
                return refuse("This link has expired", HANDLE_EXPIRED);
            };
            let u = &self.users[&record.user_id];
            account = Some((u.id.clone(), passkey_name(&u.name, &u.id)));
        }
        let redirect = redirect_target(&parsed.client.redirect_uri).expect("parsed");
        let (who, client) = client_label(&redirect);
        let first_party = self
            .config
            .web_authn
            .as_ref()
            .map(|w| w.config.rp_origins.clone())
            .unwrap_or_default();
        let deny = redirect_with(
            &parsed.client.redirect_uri,
            &[
                ("error", "access_denied"),
                ("state", &parsed.client.state),
                ("iss", origin),
            ],
        );
        let start = match (account.is_some(), parsed.action) {
            (true, _) => Start::Add,
            (false, PasskeyAction::Login) => Start::Login,
            (false, PasskeyAction::Register) => Start::Register,
        };
        let view = PageView {
            start,
            title: &title,
            host: &host,
            who: &who,
            client: &client,
            recognised: recognised_client(&redirect, &first_party),
            account: account
                .as_ref()
                .map(|(id, name)| (id.as_str(), name.as_str())),
            query: raw_query,
            deny: &deny,
        };
        (http::STATUS_OK, render_sign_in_page(&view, nonce))
    }

    /// `POST /passkey/begin`: the page's request checked again, then a
    /// ceremony on the server's own origin, kept until finish with the
    /// request it is for. Charged as an `auth` attempt.
    fn page_begin_locked(&mut self, body: &Params, origin: &str, ip: &IpKey) -> Answer {
        let page = body
            .get("page")
            .and_then(|v| decode_non_null::<String>(&v.0));
        let query = body
            .get("query")
            .and_then(|v| decode_non_null::<String>(&v.0));
        let (Some(query), true) = (query, page.as_deref() == Some("passkey")) else {
            return error_answer(http::STATUS_BAD_REQUEST, NOT_UNDERSTOOD);
        };
        if query.len() > MAX_PAGE_QUERY_BYTES {
            return error_answer(http::STATUS_BAD_REQUEST, NOT_UNDERSTOOD);
        }
        let parsed = match parse_passkey_page_request(&url::parse_query(&query).0, origin) {
            Ok(parsed) => parsed,
            Err(message) => return error_answer(http::STATUS_BAD_REQUEST, &message),
        };
        let name = match &parsed.name {
            Some(name) => {
                let name = normalize_name(name);
                if name.is_empty() {
                    return error_answer(
                        http::STATUS_BAD_REQUEST,
                        "The name for the new account is not valid.",
                    );
                }
                Some(name)
            }
            None => None,
        };
        let now_ms = time::now().unix_milli();
        if let Err(e) = self.charge_auth_ip_locked(ip) {
            return refusal_answer(&e);
        }
        let adds = match &parsed.request {
            Some(handle) => {
                let Some(record) = self.read_request_handle(handle, now_ms) else {
                    return error_answer(http::STATUS_BAD_REQUEST, HANDLE_EXPIRED);
                };
                let held = self.users[&record.user_id]
                    .passkey
                    .as_ref()
                    .map_or(0, |p| p.credentials.len());
                if held >= MAX_PASSKEYS {
                    return error_answer(
                        http::STATUS_BAD_REQUEST,
                        &format!(
                            "Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins."
                        ),
                    );
                }
                Some(record)
            }
            None => None,
        };
        if !self.sign_in_room_locked(SignInKind::Ceremony, now_ms) {
            return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
        }
        let Some(w) = self.page_web_authn(origin) else {
            return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
        };
        let (public_key, challenge, handle, user_id, stored_name) = match parsed.action {
            PasskeyAction::Login => {
                let Ok((mut assertion, data)) = w.begin_discoverable_login([
                    webauthn::with_login_origin(origin.to_owned()),
                    webauthn::with_user_verification(UserVerificationRequirement::REQUIRED),
                ]) else {
                    return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
                };
                assertion.response.timeout = PASSKEY_LIFETIME.milliseconds();
                (
                    encode_json(&assertion.response),
                    data.challenge,
                    Vec::new(),
                    String::new(),
                    String::new(),
                )
            }
            PasskeyAction::Register => {
                let (user_id, label, user_name, handle, existing) = match &adds {
                    Some(record) => {
                        let u = &self.users[&record.user_id];
                        let handle = if record.handle.0.is_empty() {
                            rand::text().into_bytes()
                        } else {
                            record.handle.0.clone()
                        };
                        let existing = u
                            .passkey
                            .as_ref()
                            .map(|p| p.credentials.clone())
                            .unwrap_or_default();
                        let label = passkey_name(&u.name, &u.id);
                        (u.id.clone(), label.clone(), label, handle, existing)
                    }
                    None => {
                        let name = name.clone().unwrap_or_else(|| MEMBER_NAME.to_owned());
                        let candidate =
                            candidate_user_id(&name, |id| self.user_id_taken_locked(id));
                        (
                            candidate.clone(),
                            name,
                            candidate,
                            rand::text().into_bytes(),
                            Vec::new(),
                        )
                    }
                };
                let view = PasskeyView {
                    user_id: &user_id,
                    handle: &handle,
                    credentials: &existing,
                    user_name,
                    label: label.clone(),
                };
                let exclusions = existing.iter().map(Credential::descriptor).collect();
                let Ok((mut creation, data)) = w.begin_registration(
                    &view,
                    [
                        webauthn::with_registration_origin(origin.to_owned()),
                        webauthn::with_resident_key_requirement(ResidentKeyRequirement::REQUIRED),
                        webauthn::with_authenticator_selection(AuthenticatorSelection {
                            resident_key: ResidentKeyRequirement::REQUIRED,
                            user_verification: UserVerificationRequirement::REQUIRED,
                            ..AuthenticatorSelection::default()
                        }),
                        webauthn::with_exclusions(exclusions),
                    ],
                ) else {
                    return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
                };
                creation.response.timeout = PASSKEY_LIFETIME.milliseconds();
                (
                    encode_json(&creation.response),
                    data.challenge,
                    handle,
                    user_id,
                    label,
                )
            }
        };
        let Some(public_key) = public_key.and_then(|raw| decode_non_null::<Json>(&raw)) else {
            return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
        };
        // From before the tap (PAGE_CHALLENGE_TTL), and always long enough
        // for the browser's whole timeout after the page last uses one it
        // holds.
        let lifetime = PAGE_CHALLENGE_TTL
            .milliseconds()
            .max(PAGE_PREPARED_FRESH.milliseconds() + PASSKEY_LIFETIME.milliseconds() + 60_000);
        let challenge_id = random_b64(18);
        let key = sign_in_key(&challenge_id);
        self.sign_ins.ceremonies.insert(
            key,
            StoredPageCeremony {
                action: parsed.action.as_str().to_owned(),
                challenge,
                origin: origin.to_owned(),
                handle: Bytes(handle),
                user_id,
                name: stored_name,
                adds: adds.is_some(),
                request: stored_request(&parsed.client),
                expires_ms: now_ms + lifetime,
            },
        );
        self.touch_sign_in(SignInKind::Ceremony, key);
        (
            http::STATUS_OK,
            obj! {"challenge_id" => challenge_id, "public_key" => public_key},
        )
    }

    /// `POST /passkey/finish`: the ceremony is used up, verified on the
    /// server's origin (no frame, user verification), and a code issued for
    /// its request, which the page sends straight back to the client. A new
    /// account's passkey, or an addition's, is kept with the code and
    /// written when the code is redeemed. The same finish again, whose
    /// answer was lost on the way, gets that answer again.
    fn page_finish_locked(&mut self, body: &Params, origin: &str, ip: &IpKey) -> Answer {
        let challenge_id = body
            .get("challenge_id")
            .and_then(|v| decode_non_null::<String>(&v.0))
            .filter(|id| {
                (1..=64).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        let Some(challenge_id) = challenge_id else {
            return error_answer(http::STATUS_BAD_REQUEST, NOT_UNDERSTOOD);
        };
        let now_ms = time::now().unix_milli();
        let key = sign_in_key(&challenge_id);
        let sent = body
            .get("credential")
            .map_or(&b"null"[..], |v| v.0.as_slice());
        let check = sha256::sum256(sent);
        // Before the attempt is charged, so a retry is never refused for the
        // first one.
        if let Some(earlier) = self.sign_ins.finished.get(&key) {
            if earlier.expires_ms > now_ms && earlier.origin == origin && earlier.check == check {
                return (
                    http::STATUS_OK,
                    obj! {"redirect" => earlier.redirect.clone()},
                );
            }
        }
        if let Err(e) = self.charge_auth_ip_locked(ip) {
            return refusal_answer(&e);
        }
        let ceremony = self.sign_ins.ceremonies.remove(&key);
        if ceremony.is_some() {
            self.touch_sign_in(SignInKind::Ceremony, key);
        }
        let Some(ceremony) =
            ceremony.filter(|c| c.expires_ms > now_ms && c.request.resource == origin)
        else {
            return error_answer(
                http::STATUS_BAD_REQUEST,
                "This passkey request expired. Try again.",
            );
        };
        let answer = self.finish_page_ceremony_locked(&ceremony, body, origin, now_ms);
        if let (http::STATUS_OK, Some(redirect)) =
            (answer.0, answer.1.get("redirect").and_then(Json::as_str))
        {
            self.sign_ins.finished.insert(
                key,
                FinishedAnswer {
                    origin: origin.to_owned(),
                    check,
                    redirect: redirect.to_owned(),
                    expires_ms: now_ms + CODE_TTL.milliseconds(),
                },
            );
        }
        answer
    }

    fn finish_page_ceremony_locked(
        &mut self,
        ceremony: &StoredPageCeremony,
        body: &Params,
        origin: &str,
        now_ms: i64,
    ) -> Answer {
        let Ok(raw) = parse_passkey_credential(body, &ceremony.action) else {
            return error_answer(
                http::STATUS_BAD_REQUEST,
                "The passkey's answer was not understood. Try again.",
            );
        };
        let Some(w) = self.page_web_authn(&ceremony.origin) else {
            return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
        };
        let register = ceremony.action == "register";
        let session = SessionData {
            challenge: ceremony.challenge.clone(),
            relying_party_id: w.config.rpid.clone(),
            origin: ceremony.origin.clone(),
            user_id: if register {
                ceremony.handle.0.clone()
            } else {
                Vec::new()
            },
            allowed_credential_ids: Vec::new(),
            expires: Time::default(),
            user_verification: UserVerificationRequirement::REQUIRED,
            cred_params: if register {
                credential_parameters_default()
            } else {
                Vec::new()
            },
        };
        let failed = || error_answer(http::STATUS_BAD_REQUEST, PASSKEY_FAILED);
        let mut code = StoredSignInCode {
            action: ceremony.action.clone(),
            request: ceremony.request.clone(),
            user_id: ceremony.user_id.clone(),
            adds: ceremony.adds,
            expires_ms: now_ms + CODE_TTL.milliseconds(),
            ..StoredSignInCode::default()
        };
        if register {
            // `crossOrigin` and `topOrigin` are refused here, as every frame
            // on another site sets one (WebAuthn Level 3 §13.4.9): no top
            // origins are configured, and cross-origin ceremonies are off.
            let Ok(parsed) = wa::parse_credential_creation_response_bytes(&raw) else {
                return failed();
            };
            let view = PasskeyView {
                user_id: &ceremony.user_id,
                handle: &ceremony.handle.0,
                credentials: &[],
                user_name: String::new(),
                label: String::new(),
            };
            let Ok(credential) = w.create_credential(&view, &session, parsed) else {
                return failed();
            };
            if self.credentials.contains_key(&credential.id.0) {
                return failed();
            }
            code.register = Some(StoredRegistration {
                name: ceremony.name.clone(),
                handle: ceremony.handle.clone(),
                credential,
            });
        } else {
            let Ok(parsed) = wa::parse_credential_request_response_bytes(&raw) else {
                return failed();
            };
            let users = &self.users;
            let credentials = &self.credentials;
            let verified = w.validate_passkey_login(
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
                &session,
                &parsed,
            );
            let Ok((verified, credential)) = verified else {
                return failed();
            };
            if credential.authenticator.clone_warning {
                return failed();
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
                .used = now_ms;
            self.touch_user(&user_id);
            code.user_id = user_id;
            code.credential_id = credential.id.clone();
        }
        if !self.sign_in_room_locked(SignInKind::Code, now_ms) {
            return error_answer(http::STATUS_SERVICE_UNAVAILABLE, SOMETHING_WENT_WRONG);
        }
        let secret = random_b64(32);
        let key = sign_in_key(&secret);
        let redirect = redirect_with(
            &code.request.redirect_uri,
            &[
                ("code", &secret),
                ("state", &code.request.state),
                ("iss", origin),
            ],
        );
        self.sign_ins.codes.insert(key, code);
        self.touch_sign_in(SignInKind::Code, key);
        (http::STATUS_OK, obj! {"redirect" => redirect})
    }

    /// Redeems a code as `webauthn` finish sends it (`code`, `code_verifier`,
    /// `redirect_uri`, `client_id`): single use, unexpired, for this server's
    /// `origin` (its `resource`), with the same client and return address,
    /// and a verifier that answers its PKCE challenge. Anything else is
    /// `denied`, and a code that was tried is gone either way, except one
    /// that `fits` refuses: a valid code on a connection that cannot take it
    /// is kept for one that can.
    pub fn take_sign_in_code_locked(
        &mut self,
        params: &Params,
        origin: &str,
        fits: impl FnOnce(&StoredSignInCode) -> Result<(), RpcError>,
    ) -> Result<StoredSignInCode, RpcError> {
        let code = required_string(params, "code")?;
        let verifier = required_string(params, "code_verifier")?;
        let redirect_uri = required_string(params, "redirect_uri")?;
        let client_id = required_string(params, "client_id")?;
        let invalid = || RpcError::new(CODE_DENIED, "Sign-in code is invalid or expired");
        if code.encode_utf16().count() > MAX_CODE_CHARS {
            return Err(invalid());
        }
        let key = sign_in_key(&code);
        let Some(record) = self.sign_ins.codes.get(&key) else {
            return Err(invalid());
        };
        let r = &record.request;
        let valid = record.expires_ms > time::now().unix_milli()
            && r.resource == origin
            && r.client_id == client_id
            && r.redirect_uri == redirect_uri
            && super::oauth::pkce_matches(&verifier, &r.code_challenge);
        if valid {
            fits(record)?;
        }
        let record = self.sign_ins.codes.remove(&key).expect("read above");
        self.touch_sign_in(SignInKind::Code, key);
        if !valid {
            return Err(invalid());
        }
        Ok(record)
    }

    /// Adds an addition code's passkey to its account, now: the account
    /// must still take one under the user handle the page used.
    pub fn redeem_addition_locked(
        &mut self,
        c: &Arc<Client>,
        code: &StoredSignInCode,
    ) -> Result<(), RpcError> {
        let changed =
            || RpcError::new(CODE_DENIED, "Your account changed; reconnect and try again");
        let Some(created) = &code.register else {
            return Err(RpcError::new(
                CODE_DENIED,
                "Sign-in code is invalid or expired",
            ));
        };
        if !self.may_add_passkey(&code.user_id) {
            return Err(changed());
        }
        let u = &self.users[&code.user_id];
        // `/invite-reset` clears the handle the page used.
        if u.passkey
            .as_ref()
            .is_none_or(|p| p.handle != created.handle.0)
        {
            return Err(changed());
        }
        // The duplicate first, then the cap, as Cloudflare's addCredential.
        if self.credentials.contains_key(&created.credential.id.0) {
            return Err(RpcError::new(
                CODE_DENIED,
                "This passkey is already registered",
            ));
        }
        if u.passkey
            .as_ref()
            .is_some_and(|p| p.credentials.len() >= MAX_PASSKEYS)
        {
            return Err(RpcError::new(
                CODE_DENIED,
                format!("Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins"),
            ));
        }
        self.charge_registration_locked(c, false)?;
        let ms = time::now().unix_milli();
        let credential_id = created.credential.id.0.clone();
        let passkey = self
            .users
            .get_mut(&code.user_id)
            .expect("checked above")
            .passkey
            .get_or_insert_with(|| super::webauthn::PasskeyUser {
                handle: created.handle.0.clone(),
                ..Default::default()
            });
        passkey.credentials.push(created.credential.clone());
        passkey.times.insert(
            credential_id.clone(),
            PasskeyTimes {
                added: ms,
                used: ms,
            },
        );
        self.credentials.insert(credential_id, code.user_id.clone());
        self.touch_user(&code.user_id);
        self.send_to_others_locked(
            &code.user_id,
            c,
            "A passkey was added to your account from another connection. If it wasn't you, remove it with `/logins`.",
        );
        Ok(())
    }
}

impl State {
    /// A `webauthn` begin's `external` (§4.10.1) where the passkey page
    /// serves this connection: the page's URL with the action, a new
    /// account's name, or, for an account adding a passkey, a `request`
    /// handle bound to it. None where the page is not offered.
    pub(super) fn passkey_external_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        action: &str,
    ) -> Result<Option<Json>, RpcError> {
        let Some(origin) = self.passkey_page_origin(c) else {
            return Ok(None);
        };
        let user = self.client_user(c);
        let adding =
            action == "register" && user.as_ref().is_some_and(|id| self.users[id].account());
        let mut query: Vec<(&str, String)> = vec![("action", action.to_owned())];
        if adding {
            let user_id = user.expect("adding");
            let u = &self.users[&user_id];
            if u.bot() {
                return Err(RpcError::new(
                    CODE_DENIED,
                    super::bots::BOT_SIGNS_IN_WITH_TOKEN,
                ));
            }
            if user_id == ADMIN_USER_ID && u.invited {
                return Err(RpcError::new(
                    CODE_DENIED,
                    super::admin::ADMIN_SIGNS_IN_WITH_TOKEN,
                ));
            }
            if u.passkey
                .as_ref()
                .is_some_and(|p| p.credentials.len() >= MAX_PASSKEYS)
            {
                return Err(RpcError::new(
                    CODE_DENIED,
                    format!("Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins"),
                ));
            }
            self.ensure_passkey_handle_locked(&user_id);
            let Some(handle) =
                self.create_request_handle_locked(&user_id, time::now().unix_milli())
            else {
                return Err(super::limits::refused(
                    "Too many sign-ins in progress",
                    60,
                    None,
                ));
            };
            query.push(("request", handle));
        } else if action == "register" {
            let name = normalize_name(&parse_string(&req.params, "name", false)?);
            if !name.is_empty() {
                query.push(("name", name));
            }
        }
        let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        Ok(Some(
            obj! {"url" => super::oauth::page_url(&origin, &pairs)}.into(),
        ))
    }

    /// `webauthn` finish with a code from the passkey page (§4.10.1), on any
    /// connection: a sign-in, a new account, or a passkey added to the
    /// connection's own account. A code's token is bound to no Origin, as
    /// the client that redeems it may send none, or one the page never saw.
    pub(super) fn finish_passkey_code_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
        action: &str,
        now: &Time,
    ) -> Result<Json, RpcError> {
        let invalid = || RpcError::new(CODE_DENIED, "Sign-in code is invalid or expired");
        let Some(origin) = self.passkey_page_origin(c) else {
            return Err(invalid());
        };
        let current = self.client_user(c);
        let adding = current.as_ref().is_some_and(|id| self.users[id].account());
        // An addition's code works only on a connection of its account; any
        // other code signs in or starts an account, which a signed-in
        // connection cannot switch to. Such a code is refused before it is
        // used up, so it still reaches a connection that can take it; one
        // for another action is used up, as any other mismatch is.
        let code = self.take_sign_in_code_locked(&req.params, &origin, |record| {
            let refuse = if record.adds {
                current.as_deref() != Some(record.user_id.as_str()) || !adding
            } else {
                adding
            };
            if record.action == action && refuse {
                return Err(RpcError::new(
                    CODE_DENIED,
                    if record.adds {
                        "That passkey is for another account"
                    } else {
                        "You are already signed in, reconnect to switch accounts"
                    },
                ));
            }
            Ok(())
        })?;
        if code.action != action {
            return Err(invalid());
        }
        if code.adds {
            self.redeem_addition_locked(c, &code)?;
            let result: Json = obj! {"you" => self.you_locked(&self.users[&code.user_id])}.into();
            c.send_result(req, result.clone());
            return Ok(result);
        }
        if code.action == "login" {
            if self.credentials.get(&code.credential_id.0) != Some(&code.user_id) {
                return Err(RpcError::new(
                    CODE_DENIED,
                    "This passkey is no longer on the account",
                ));
            }
            return self.complete_passkey_sign_in_locked(
                c,
                req,
                &code.user_id,
                now,
                current.as_deref(),
                None,
                None,
            );
        }
        let Some(created) = &code.register else {
            return Err(invalid());
        };
        if self.credentials.contains_key(&created.credential.id.0) {
            return Err(RpcError::new(
                CODE_DENIED,
                "This passkey is already registered",
            ));
        }
        self.charge_registration_locked(c, true)?;
        let name = if created.name.is_empty() {
            MEMBER_NAME
        } else {
            created.name.as_str()
        };
        // Under its user_id from the page, or a new one if that was taken
        // since, as Cloudflare's redeemPasskeyCode.
        let user_id = if self.claim_user_id_locked(&code.user_id) {
            code.user_id.clone()
        } else {
            let fresh = candidate_user_id(name, |id| self.user_id_taken_locked(id));
            if !self.claim_user_id_locked(&fresh) {
                return Err(invalid_params("This account already exists"));
            }
            fresh
        };
        let replaced = current
            .as_deref()
            .filter(|id| !self.users[*id].account())
            .map(|guest| self.guest_handover_locked(guest));
        let credential_id = created.credential.id.0.clone();
        let ms = time::now().unix_milli();
        let mut account = self.new_user_locked(&user_id, name);
        account.passkey = Some(super::webauthn::PasskeyUser {
            handle: created.handle.0.clone(),
            credentials: vec![created.credential.clone()],
            handles: BTreeMap::new(),
            times: BTreeMap::from([(
                credential_id.clone(),
                PasskeyTimes {
                    added: ms,
                    used: ms,
                },
            )]),
        });
        self.users.insert(user_id.clone(), account);
        self.grant_roles_locked(&user_id);
        self.touch_user(&user_id);
        self.credentials.insert(credential_id, user_id.clone());
        if replaced.is_some() {
            return self.complete_passkey_sign_in_locked(
                c,
                req,
                &user_id,
                now,
                current.as_deref(),
                replaced,
                None,
            );
        }
        // A connection not signed in joins the default room, as a new account
        // from an email link does.
        self.sign_in_as_locked(c, req, &user_id, now, true, true, None)
    }
}

impl Server {
    /// The passkey page's routes, on an origin the page serves: `GET
    /// /passkey`, and the page's own `POST /passkey/begin` and `POST
    /// /passkey/finish`. Elsewhere, or with the page off, they are unknown.
    pub(crate) fn handle_passkey_page(
        self: &Arc<Self>,
        w: &mut dyn ResponseWriter,
        r: &mut HttpRequest,
    ) {
        let route = r.url.path.clone();
        let base_url = self.base_url(r);
        let Some(origin) = self.lock().page_origin_for(&base_url) else {
            return http::not_found(w, r);
        };
        let method = if route == PASSKEY_PAGE_PATH {
            http::METHOD_GET
        } else {
            http::METHOD_POST
        };
        if r.method != method {
            return page_json(
                w,
                http::STATUS_METHOD_NOT_ALLOWED,
                &obj! {"error" => "Method not allowed"},
            );
        }
        let mut body = Vec::new();
        if method == http::METHOD_POST {
            if r.content_length > MAX_PAGE_BODY_BYTES {
                return page_json(
                    w,
                    http::STATUS_REQUEST_ENTITY_TOO_LARGE,
                    &obj! {"error" => "Request too large"},
                );
            }
            if let Some(reader) = r.body.take() {
                let mut limited = http::max_bytes_reader(None, reader, MAX_PAGE_BODY_BYTES);
                if std::io::Read::read_to_end(&mut limited, &mut body).is_err() {
                    return page_json(
                        w,
                        http::STATUS_REQUEST_ENTITY_TOO_LARGE,
                        &obj! {"error" => "Request too large"},
                    );
                }
            }
        }
        let Some(ip) = self.client_ip(r) else {
            return page_json(
                w,
                http::STATUS_FORBIDDEN,
                &obj! {"error" => UNTRUSTED_ADDRESS},
            );
        };
        let mut st = self.lock();
        if let Err(e) = st.charge_admission_locked(&ip) {
            let retry = e
                .data
                .as_ref()
                .and_then(Json::as_object)
                .and_then(|d| d.get("retry_after"))
                .and_then(|v| match v {
                    Json::Number(n) => Some(*n as i64),
                    _ => None,
                })
                .unwrap_or(60);
            w.header().set("Retry-After", &retry.to_string());
            return page_json(
                w,
                http::STATUS_TOO_MANY_REQUESTS,
                &obj! {"error" => e.message},
            );
        }
        if route == PASSKEY_PAGE_PATH {
            let nonce = random_b64(16);
            let (status, html) = st.passkey_page_locked(&r.url.raw_query, &origin, &nonce);
            drop(st);
            for (name, value) in page_headers(&nonce, status == http::STATUS_OK) {
                w.header().set(name, &value);
            }
            w.write_header(status);
            let _ = std::io::Write::write_all(w, html.as_bytes());
            return;
        }
        // The page's own requests come from the page: same origin, JSON.
        if r.header.get("Origin") != Some(origin.as_str()) {
            drop(st);
            return page_json(
                w,
                http::STATUS_FORBIDDEN,
                &obj! {"error" => "This request must come from the sign-in page."},
            );
        }
        let Some(params) = decode_non_null::<BTreeMap<String, Value>>(&body) else {
            drop(st);
            return page_json(
                w,
                http::STATUS_BAD_REQUEST,
                &obj! {"error" => NOT_UNDERSTOOD},
            );
        };
        let (status, answer) = if route == PAGE_BEGIN_PATH {
            st.page_begin_locked(&params, &origin, &ip)
        } else if route == PAGE_FINISH_PATH {
            st.page_finish_locked(&params, &origin, &ip)
        } else {
            error_answer(http::STATUS_NOT_FOUND, "Not found")
        };
        drop(st);
        page_json(w, status, &answer);
    }
}

/// A JSON answer to the page's script, never cached.
fn page_json(w: &mut dyn ResponseWriter, status: u16, body: &Object) {
    let header = w.header();
    header.set("Content-Type", "application/json; charset=utf-8");
    header.set("Cache-Control", "no-store");
    header.set("X-Content-Type-Options", "nosniff");
    w.write_header(status);
    let _ = std::io::Write::write_all(w, &encode_json(body).unwrap_or_default());
}
