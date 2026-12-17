//! Push kind `webhook` (§4.9.4), as apron-server-cloudflare offers it: a
//! bot registers a public https URL with `push_register`; the server
//! verifies it with Standard Webhooks' endpoint verification, then POSTs it
//! one signed `webhook` call for the records that match its triggers,
//! whatever connections the bot has open, with a short-lived token, and runs
//! the frames its 2xx answer holds. Registrations live in `Hooks.map`, keyed
//! as webpush registrations are (`push_key`), so a user has one
//! registration a url of either kind (§4.9.1).

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::thread;

use rust_stdlib::context::Context;
use rust_stdlib::net::http::client::{CheckRedirect, Client as HttpClient};
use rust_stdlib::net::http::header::{BoxError, ERR_USE_LAST_RESPONSE};
use rust_stdlib::net::http::Request as HttpRequest;
use rust_stdlib::time::{self, Duration, Time, Timer};

use super::client::Client as Connection;
use super::host_list::HostList;
use super::outbound;
use super::persist::{DirtySet, StoredPush};
use super::protocol::*;
use super::push::{
    check_push_url, push_key, Trigger, MAX_PUSH_URL_BYTES, MAX_TRIGGERS, MAX_TRIGGER_CHARS,
};
use super::remap::{Fate, Remap};
use super::server::{Server, State};
use super::users::UserState;
use super::webhook::{self, limits, Outcome, SigningKey};
use crate::obj;

/// The triggers this server supports for webhooks, in the order
/// `server.push.webhook.triggers` advertises them: not `records`, which
/// Cloudflare offers only to ext:remote's links.
pub const WEBHOOK_TRIGGER_NAMES: [(&str, Trigger); 5] = [
    ("mentions", Trigger::MENTIONS),
    ("replies", Trigger::REPLIES),
    ("private", Trigger::PRIVATE),
    ("joined", Trigger::JOINED),
    ("reactions", Trigger::REACTIONS),
];

/// A webhook's triggers without `triggers` (§4.9.2).
pub const DEFAULT_WEBHOOK_TRIGGERS: Trigger = Trigger(1 | 2 | 4);

/// The modes this server offers for webhook calls (§4.9.4).
pub const WEBHOOK_MODES: [&str; 2] = ["full", "thin"];

/// A webhook's triggers by name, in WEBHOOK_TRIGGER_NAMES' order.
pub fn webhook_trigger_names(triggers: Trigger) -> Vec<String> {
    WEBHOOK_TRIGGER_NAMES
        .iter()
        .filter(|(_, t)| !(triggers & *t).is_empty())
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

fn parse_webhook_triggers(names: &[String]) -> Trigger {
    let mut triggers = Trigger::NONE;
    for name in names {
        for (known, trigger) in WEBHOOK_TRIGGER_NAMES {
            if known == name {
                triggers |= trigger;
            }
        }
    }
    triggers
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    Thin,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::Thin => "thin",
        }
    }

    /// A stored mode: `knock`, the mode's name before protocol v11's final
    /// revision, is `thin`.
    pub fn parse(text: &str) -> Mode {
        match text {
            "thin" | "knock" => Mode::Thin,
            _ => Mode::Full,
        }
    }
}

/// A webhook's state as stored (§4.9.1, §4.9.4); `Paused` while its bot's
/// owner paused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookState {
    Verifying,
    On,
    Failing,
    Paused,
}

impl HookState {
    pub fn name(self) -> &'static str {
        match self {
            HookState::Verifying => "verifying",
            HookState::On => "on",
            HookState::Failing => "failing",
            HookState::Paused => "paused",
        }
    }

    pub fn parse(text: &str) -> HookState {
        match text {
            "verifying" => HookState::Verifying,
            "on" => HookState::On,
            "paused" => HookState::Paused,
            _ => HookState::Failing,
        }
    }
}

/// The filters of a webhook's trigger `reactions` (ext:push_filters).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReactionFilters {
    pub emojis: Option<Vec<String>>,
    pub emojis_on_mine: Option<Vec<String>>,
    pub all_public_rooms: bool,
}

impl ReactionFilters {
    /// As `ext.push_filters.reactions` writes them.
    pub fn to_object(&self) -> Object {
        let mut reactions = Object::new();
        if let Some(emojis) = &self.emojis {
            reactions.insert("emojis".into(), emojis.clone().into());
        }
        if let Some(emojis) = &self.emojis_on_mine {
            reactions.insert("emojis_on_mine".into(), emojis.clone().into());
        }
        if self.all_public_rooms {
            reactions.insert("all_public_rooms".into(), true.into());
        }
        reactions
    }
}

/// One webhook registration (§4.9.4).
#[derive(Clone, Debug)]
pub struct Webhook {
    pub user_id: String,
    /// As normalize_push_url spells it.
    pub url: String,
    /// The endpoint ID its signatures carry: unique, with no `.`, kept
    /// while the registration is.
    pub endpoint_id: String,
    /// The server address the registering connection reached (§1), as each
    /// call's `server`.
    pub server: String,
    pub triggers: Trigger,
    pub mode: Mode,
    pub state: HookState,
    /// Why its latest verification or delivery failed, as
    /// `<subject>: <reason>` (§4.9.1).
    pub reason: Option<String>,
    /// Calls given up in a row since the last that succeeded.
    pub failures: u32,
    pub filters: Option<ReactionFilters>,
    pub created: Time,
}

/// The longest `reason` kept, in bytes.
const MAX_REASON_BYTES: usize = 200;

impl Webhook {
    /// Whether it is stopped after limits::FAILING_AFTER calls in a row were
    /// given up: stored `failing` with that count, reported `paused`, until
    /// registered again.
    pub fn stopped(&self) -> bool {
        self.state == HookState::Failing && self.failures >= limits::FAILING_AFTER
    }

    /// Its state as the protocol reports it (§4.9.1).
    pub fn reported_state(&self) -> HookState {
        if self.stopped() {
            HookState::Paused
        } else {
            self.state
        }
    }

    /// Why it failed, where §4.9.1 reports it: while verifying or failing,
    /// a stop for failures included, never for its owner's pause.
    pub fn reported_reason(&self) -> Option<&str> {
        match self.state {
            HookState::Verifying | HookState::Failing => self.reason.as_deref(),
            _ => None,
        }
    }

    /// Whether it is called: `on`, or `failing` from fewer than
    /// limits::FAILING_AFTER calls given up in a row; not one failing its
    /// verification (no failures counted), nor one paused.
    pub fn callable(&self) -> bool {
        self.state == HookState::On
            || (self.state == HookState::Failing
                && self.failures > 0
                && self.failures < limits::FAILING_AFTER)
    }

    /// The push_register result (§4.9.1, §4.9.4).
    pub fn result(&self) -> Object {
        let mut result = obj! {
            "endpoint_id" => self.endpoint_id.as_str(),
            "state" => self.reported_state().name(),
        };
        if let Some(reason) = self.reported_reason() {
            result.insert("reason".into(), reason.into());
        }
        result
    }

    fn set_reason(&mut self, reason: Option<String>) {
        self.reason = reason.map(|mut text| {
            while text.len() > MAX_REASON_BYTES {
                text.pop();
            }
            text
        });
    }
}

/// Whether an account may hold a webhook: a bot, an owner's
/// (`/invite-bot`) or a user with the role `bot`.
pub fn webhook_account(u: &UserState) -> bool {
    u.persists() && u.bot()
}

/// The account a call or verification is for, as `you` (§4.9.4).
pub fn webhook_you(u: &UserState) -> Object {
    let mut you =
        obj! {"user_id" => u.id.as_str(), "name" => u.name.as_str(), "roles" => u.roles.clone()};
    if !u.avatar.is_empty() {
        you.insert("avatar".into(), u.avatar.as_str().into());
    }
    you
}

/// A running verification of one endpoint: the newest replaces older ones
/// (§4.9.4), which stop at their next step.
#[derive(Default)]
pub struct Verification {
    pub generation: u64,
    pub timer: Option<Timer>,
}

/// The day's calls, for limits::CALLS_PER_DAY and CALLS_PER_USER_DAY.
#[derive(Default)]
pub struct CallCounter {
    day: String,
    server: i64,
    users: BTreeMap<String, i64>,
}

impl CallCounter {
    /// Charges one call to the server and the user, as it is made,
    /// delivered or not: whether it may go.
    pub fn charge(&mut self, user_id: &str, now: &Time) -> bool {
        if self.spent(user_id, now) {
            return false;
        }
        self.server += 1;
        *self.users.entry(user_id.to_owned()).or_default() += 1;
        true
    }

    /// Whether the server's or the user's allowance is spent today.
    pub fn spent(&mut self, user_id: &str, now: &Time) -> bool {
        let day = now.utc().format("2006-01-02");
        if day != self.day {
            *self = CallCounter {
                day,
                ..CallCounter::default()
            };
        }
        self.server >= limits::CALLS_PER_DAY
            || self.users.get(user_id).copied().unwrap_or(0) >= limits::CALLS_PER_USER_DAY
    }

    /// Spends a user's allowance, for the tests.
    #[cfg(test)]
    pub fn spend(&mut self, user_id: &str, now: &Time) {
        self.spent(user_id, now);
        self.users
            .insert(user_id.to_owned(), limits::CALLS_PER_USER_DAY);
    }
}

/// Everything the server keeps for webhooks.
#[derive(Default)]
pub struct Hooks {
    /// The keys that sign calls, the newest first; `keys_stored` reports
    /// that the one is the store's, rather than Config's.
    pub keys: Vec<SigningKey>,
    pub keys_stored: bool,
    /// Every registration, by push_key.
    pub map: BTreeMap<String, Webhook>,
    /// Each endpoint's calls in memory (calls.rs's Queue).
    pub queues: BTreeMap<String, super::webhook_calls::Queue>,
    pub verifications: BTreeMap<String, Verification>,
    pub next_verification: u64,
    pub calls: CallCounter,
    pub client: Option<Arc<HttpClient>>,
}

impl Hooks {
    /// The registration of an endpoint.
    pub fn by_endpoint(&self, endpoint_id: &str) -> Option<(&String, &Webhook)> {
        self.map.iter().find(|(_, h)| h.endpoint_id == endpoint_id)
    }

    pub fn of_user(&self, user_id: &str) -> Vec<&Webhook> {
        self.map.values().filter(|h| h.user_id == user_id).collect()
    }
}

impl State {
    /// Whether webhooks are offered: push is on and there is a key.
    pub fn webhooks_on(&self) -> bool {
        !self.config.disable_push && !self.hooks.keys.is_empty()
    }

    /// `server.push.webhook` (§4.9.4).
    pub fn webhook_config(&self) -> Object {
        let keys: Vec<String> = self
            .hooks
            .keys
            .iter()
            .map(|k| k.public_text.clone())
            .collect();
        let triggers: Vec<String> = WEBHOOK_TRIGGER_NAMES
            .iter()
            .map(|(n, _)| (*n).to_owned())
            .collect();
        obj! {"signature_keys" => keys, "triggers" => triggers, "modes" => WEBHOOK_MODES.iter().map(|m| (*m).to_owned()).collect::<Vec<String>>()}
    }

    pub fn touch_webhook(&mut self, key: &str) {
        self.dirty.pushes.insert(key.to_owned());
    }

    fn mut_endpoint(&mut self, endpoint_id: &str) -> Option<&mut Webhook> {
        self.hooks
            .map
            .values_mut()
            .find(|h| h.endpoint_id == endpoint_id)
    }

    /// Changes an endpoint's registration with `change`, only while it is
    /// in one of `from` (compare-and-set: work that ends long after it
    /// began changes nothing that a pause, removal or newer verification
    /// decided meanwhile). The registration as it is after, None where it
    /// is gone or in another state.
    pub fn update_webhook_locked(
        &mut self,
        endpoint_id: &str,
        from: &[HookState],
        change: impl FnOnce(&mut Webhook),
    ) -> Option<Webhook> {
        let hook = self.mut_endpoint(endpoint_id)?;
        if !from.is_empty() && !from.contains(&hook.state) {
            return None;
        }
        let before = (hook.state, hook.reason.clone(), hook.failures);
        change(hook);
        let hook = hook.clone();
        if before != (hook.state, hook.reason.clone(), hook.failures) {
            self.touch_webhook(&push_key(&hook.user_id, &hook.url));
        }
        Some(hook)
    }

    /// Removes a user's webhook of a url; whether one went. Its calls in
    /// memory go, and the connections its calls' tokens signed in close
    /// once the bot has no webhook that is called.
    pub fn remove_webhook_locked(&mut self, key: &str) -> bool {
        self.remove_webhook_closing_locked(key, "Webhook removed")
    }

    /// remove_webhook_locked, closing the connections its tokens signed in
    /// with `reason`.
    fn remove_webhook_closing_locked(&mut self, key: &str, reason: &str) -> bool {
        let Some(hook) = self.hooks.map.remove(key) else {
            return false;
        };
        self.touch_webhook(key);
        self.drop_webhook_queue_locked(&hook.endpoint_id);
        if let Some(v) = self.hooks.verifications.remove(&hook.endpoint_id) {
            if let Some(timer) = v.timer {
                timer.stop();
            }
        }
        self.close_webhook_tokens_locked(&hook.user_id, reason);
        true
    }

    /// Removes all of a user's webhooks, as /purge, a sign-out of the
    /// account and its owner's `/webhook remove` do; `reason` closes the
    /// connections their tokens signed in.
    pub fn remove_webhooks_of_locked(&mut self, user_id: &str, reason: &str) {
        let keys: Vec<String> = self
            .hooks
            .map
            .iter()
            .filter(|(_, h)| h.user_id == user_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            self.remove_webhook_closing_locked(&key, reason);
        }
    }

    /// Registers a webhook for `user_id`, a bot, from push_register's
    /// params or `/webhook add`: checks `url`, `triggers` and `mode`,
    /// stores it, and removes the user's webpush registration of the same
    /// url (§4.9.1). A url registered again keeps its `endpoint_id` and
    /// state, and takes the new triggers, mode, server and filters; one
    /// `verifying` or `failing` is verified again (`verify`), one stopped
    /// for failures is no longer stopped, and one its owner paused stays
    /// paused. A new one starts `verifying`, within limits::PER_USER and
    /// PER_SERVER. Call start_webhook_locked once the result that carries
    /// its `endpoint_id` is sent.
    pub fn register_webhook_locked(
        &mut self,
        user_id: &str,
        params: &Params,
        server: &str,
    ) -> Result<(Webhook, bool), RpcError> {
        let sent = parse_string(params, "url", true)?;
        let triggers = match params.get("triggers") {
            None => DEFAULT_WEBHOOK_TRIGGERS,
            Some(raw) => {
                let names = parse_trigger_list(raw)?;
                parse_webhook_triggers(&names)
            }
        };
        if triggers.is_empty() {
            return Err(invalid_params(
                "triggers does not select a trigger that this server supports for webhooks",
            ));
        }
        let filters = super::webhook_filters::push_filters_param(params, true)?;
        let roles = self
            .users
            .get(user_id)
            .map(|u| u.roles.clone())
            .unwrap_or_default();
        super::webhook_filters::check_filters(filters.as_ref(), triggers, &roles)?;
        let mode = parse_string(params, "mode", false)?;
        let mode = match mode.as_str() {
            "" if !params.contains_key("mode") => Mode::Full,
            "full" => Mode::Full,
            "thin" => Mode::Thin,
            _ => {
                return Err(invalid_params(format!(
                    "mode must be one of {}",
                    WEBHOOK_MODES.join(", ")
                )))
            }
        };
        let too_large = || {
            RpcError::new(
                CODE_TOO_LARGE,
                format!("url is at most {MAX_PUSH_URL_BYTES} bytes"),
            )
        };
        if sent.len() > MAX_PUSH_URL_BYTES {
            return Err(too_large());
        }
        let url =
            check_webhook_url(&sent, self.config.allow_insecure_push).map_err(invalid_params)?;
        if url.len() > MAX_PUSH_URL_BYTES {
            return Err(too_large());
        }
        let key = push_key(user_id, &url);
        let now = time::now();
        let registered = match self.hooks.map.get_mut(&key) {
            Some(held) => {
                if held.stopped() {
                    held.failures = 0;
                }
                held.triggers = triggers;
                held.mode = mode;
                held.server = server.to_owned();
                held.filters = super::webhook_filters::kept_filters(filters);
                let verify = matches!(held.state, HookState::Verifying | HookState::Failing);
                (held.clone(), verify)
            }
            None => {
                let held = self.hooks.of_user(user_id).len();
                if held >= limits::PER_USER {
                    return Err(denied(format!(
                        "Accounts hold at most {} webhooks; unregister one first",
                        limits::PER_USER
                    )));
                }
                if self.hooks.map.len() >= limits::PER_SERVER {
                    return Err(denied("This server holds as many webhooks as it can"));
                }
                let hook = Webhook {
                    user_id: user_id.to_owned(),
                    url: url.clone(),
                    endpoint_id: webhook::new_webhook_id("wh_"),
                    server: server.to_owned(),
                    triggers,
                    mode,
                    state: HookState::Verifying,
                    reason: None,
                    failures: 0,
                    filters: super::webhook_filters::kept_filters(filters),
                    created: now,
                };
                self.hooks.map.insert(key.clone(), hook.clone());
                (hook, true)
            }
        };
        self.touch_webhook(&key);
        // One registration a user and url (§4.9.1): a webpush one of the
        // same url gives way.
        self.remove_push_locked(&key);
        Ok(registered)
    }

    /// After a registration's result: verifies it if register_webhook said
    /// to, and retries at once a call that waits for a retry.
    pub fn start_webhook_locked(&mut self, hook: &Webhook, verify: bool) {
        if verify {
            self.verify_webhook_locked(&hook.endpoint_id);
        }
        self.retry_webhook_now_locked(&hook.endpoint_id);
    }

    /// Starts a verification of an endpoint, which replaces one still
    /// being retried (§4.9.4).
    pub fn verify_webhook_locked(&mut self, endpoint_id: &str) {
        self.hooks.next_verification += 1;
        let generation = self.hooks.next_verification;
        if let Some(old) = self.hooks.verifications.insert(
            endpoint_id.to_owned(),
            Verification {
                generation,
                timer: None,
            },
        ) {
            if let Some(timer) = old.timer {
                timer.stop();
            }
        }
        let Some(server) = self.server.upgrade() else {
            return;
        };
        let endpoint_id = endpoint_id.to_owned();
        thread::spawn(move || server.verify_webhook(&endpoint_id, generation, 0));
    }

    /// Verifies again each webhook still `verifying` after a restart.
    pub fn resume_webhook_verifications_locked(&mut self) {
        let stuck: Vec<String> = self
            .hooks
            .map
            .values()
            .filter(|h| h.state == HookState::Verifying)
            .map(|h| h.endpoint_id.clone())
            .collect();
        for endpoint_id in stuck {
            self.verify_webhook_locked(&endpoint_id);
        }
    }

    fn verification_current(&self, endpoint_id: &str, generation: u64) -> bool {
        self.hooks
            .verifications
            .get(endpoint_id)
            .is_some_and(|v| v.generation == generation)
    }

    /// Still this verification's to decide: not replaced, and the
    /// registration is there, verifying or failing.
    fn verification_pending(&self, endpoint_id: &str, generation: u64) -> bool {
        self.verification_current(endpoint_id, generation)
            && self
                .hooks
                .by_endpoint(endpoint_id)
                .is_some_and(|(_, h)| matches!(h.state, HookState::Verifying | HookState::Failing))
    }

    fn end_verification_locked(&mut self, endpoint_id: &str, generation: u64) {
        if self.verification_current(endpoint_id, generation) {
            self.hooks.verifications.remove(endpoint_id);
        }
    }

    /// The HTTP client webhooks are called with: no redirects followed, and
    /// only public addresses unless --push.allow-insecure.
    pub fn webhook_client(&mut self) -> Arc<HttpClient> {
        if let Some(client) = &self.hooks.client {
            return client.clone();
        }
        let check = if self.config.allow_insecure_push {
            outbound::any_address()
        } else {
            outbound::public_only()
        };
        let check_redirect: CheckRedirect =
            Arc::new(|_, _| Err(Box::new(ERR_USE_LAST_RESPONSE) as BoxError));
        let client = Arc::new(outbound::client(
            check,
            self.config.webhook_timeout,
            check_redirect,
            |_| {},
        ));
        self.hooks.client = Some(client.clone());
        client
    }
}

/// Reads a `triggers` list's names (§4.9.2): an array of strings, at most
/// MAX_TRIGGERS (else `denied`), each at most MAX_TRIGGER_CHARS (else
/// `too_large`).
pub fn parse_trigger_list(
    raw: &rust_stdlib::encoding::json::jsontext::Value,
) -> Result<Vec<String>, RpcError> {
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
    Ok(names)
}

fn denied(message: impl Into<String>) -> RpcError {
    RpcError::new(CODE_DENIED, message)
}

/// A webhook endpoint: checked as a push endpoint is, but on any public
/// host, since --push.hosts names push services.
pub fn check_webhook_url(endpoint: &str, allow_insecure: bool) -> Result<String, &'static str> {
    match check_push_url(endpoint, allow_insecure, &HostList::Any) {
        Err("url must name a public push service") => Err("url must name a public host"),
        other => other,
    }
}

/// The address a connection reached, as a call's `server`: its base URL
/// as a WebSocket URL.
pub fn server_address(base_url: &str) -> String {
    let ws = if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base_url.to_owned()
    };
    format!("{}/ws", ws.trim_end_matches('/'))
}

/// One POST of a call or a verification (with `challenge`): signed with
/// each key, no redirect followed, at most the client's timeout. A 2xx
/// call's body is read, up to limits::RESPONSE_BYTES.
pub struct Post<'a> {
    pub url: &'a str,
    pub endpoint_id: &'a str,
    pub msg_id: &'a str,
    pub body: &'a [u8],
    pub keys: &'a [SigningKey],
    pub challenge: Option<&'a str>,
    pub read_body: bool,
}

pub fn post_webhook(client: &HttpClient, timeout: Duration, post: Post) -> Outcome {
    let timestamp = time::now().unix();
    let signature = match webhook::sign(
        post.keys,
        post.endpoint_id,
        post.msg_id,
        timestamp,
        post.body,
    ) {
        Ok(signature) => signature,
        Err(e) => {
            return Outcome {
                error: e,
                ..Outcome::default()
            }
        }
    };
    let (ctx, cancel) = Context::background().with_timeout(timeout);
    let request = HttpRequest::new("POST", post.url)
        .map(|r| r.with_body(post.body.to_vec()).with_context(&ctx));
    let mut request = match request {
        Ok(request) => request,
        Err(_) => {
            cancel();
            return Outcome {
                error: "could not connect to the URL".into(),
                ..Outcome::default()
            };
        }
    };
    request.header.set("Content-Type", "application/json");
    request.header.set("webhook-id", post.msg_id);
    request
        .header
        .set("webhook-timestamp", &timestamp.to_string());
    request.header.set("webhook-signature", &signature);
    if let Some(challenge) = post.challenge {
        request.header.set("webhook-challenge", challenge);
    }
    let outcome = match client.do_request(request) {
        Ok(response) => {
            let mut outcome = Outcome {
                status: response.status_code,
                challenge_response: response
                    .header
                    .get("webhook-challenge-response")
                    .map(str::to_owned),
                retry_after: response
                    .header
                    .get("Retry-After")
                    .and_then(webhook::parse_retry_after),
                ..Outcome::default()
            };
            if let Some(body) = &response.body {
                if post.read_body && outcome.ok() {
                    let mut read = Vec::new();
                    let _ = body
                        .clone()
                        .take(limits::RESPONSE_BYTES as u64 + 1)
                        .read_to_end(&mut read);
                    outcome.body = webhook::bounded_body(read);
                }
                let _ = body.close();
            }
            outcome
        }
        Err(_) => Outcome {
            error: if ctx.err().is_some() {
                format!(
                    "no answer within {} seconds",
                    timeout.as_nanos() / time::SECOND.as_nanos()
                )
            } else {
                "could not connect to the URL".into()
            },
            ..Outcome::default()
        },
    };
    cancel();
    outcome
}

impl Server {
    /// One try of a verification (Standard Webhooks endpoint verification):
    /// a signed POST of a `webhook` notification with only `server` and
    /// `you` (§4.9.4), with a fresh `webhook-challenge`; it passes on a 2xx
    /// whose `webhook-challenge-response` answers it for one of the keys
    /// and the endpoint_id, and the registration is `on`. A wrong answer, a
    /// timeout, a failed connection, 429 or 5xx is tried again on the retry
    /// schedule, with why in `reason`; then it is `failing`. A 410 removes
    /// the registration. Each try is charged to the day's call allowances
    /// as a call is.
    pub(crate) fn verify_webhook(
        self: &Arc<Self>,
        endpoint_id: &str,
        generation: u64,
        retry: usize,
    ) {
        let (client, post_url, body, keys, challenge) = {
            let mut st = self.lock();
            if st.closed || !st.verification_pending(endpoint_id, generation) {
                return;
            }
            let (_, hook) = st.hooks.by_endpoint(endpoint_id).expect("pending");
            let hook = hook.clone();
            let Some(you) = st.users.get(&hook.user_id).map(webhook_you) else {
                return;
            };
            if !st.hooks.calls.charge(&hook.user_id, &time::now()) {
                let reason = "verification: the day's webhook calls are spent".to_owned();
                st.update_webhook_locked(
                    endpoint_id,
                    &[HookState::Verifying, HookState::Failing],
                    |h| {
                        h.state = HookState::Failing;
                        h.failures = 0;
                        h.set_reason(Some(reason));
                    },
                );
                st.end_verification_locked(endpoint_id, generation);
                return;
            }
            let body = encode_json(&obj! {"method" => "webhook", "params" => obj! {"server" => hook.server.as_str(), "you" => you}})
                .unwrap_or_default();
            (
                st.webhook_client(),
                hook.url,
                body,
                st.hooks.keys.clone(),
                webhook::new_challenge(),
            )
        };
        let msg_id = webhook::new_webhook_id("msg_");
        let outcome = post_webhook(
            &client,
            self.config.webhook_timeout,
            Post {
                url: &post_url,
                endpoint_id,
                msg_id: &msg_id,
                body: &body,
                keys: &keys,
                challenge: Some(&challenge),
                read_body: false,
            },
        );
        let mut st = self.lock();
        if st.closed || !st.verification_pending(endpoint_id, generation) {
            return;
        }
        let answered = outcome.ok();
        if answered
            && webhook::check_verification_response(
                &keys,
                endpoint_id,
                &challenge,
                outcome.challenge_response.as_deref(),
            )
        {
            st.end_verification_locked(endpoint_id, generation);
            st.update_webhook_locked(
                endpoint_id,
                &[HookState::Verifying, HookState::Failing],
                |h| {
                    h.state = HookState::On;
                    h.failures = 0;
                    h.reason = None;
                },
            );
            st.retry_webhook_now_locked(endpoint_id);
            return;
        }
        if outcome.status == 410 {
            st.end_verification_locked(endpoint_id, generation);
            if let Some((key, _)) = st.hooks.by_endpoint(endpoint_id) {
                let key = key.clone();
                st.remove_webhook_locked(&key);
            }
            return;
        }
        // A wrong answer is tried again too: the first challenge can come
        // before the account has kept the endpoint_id from the result.
        let reason = if answered {
            "verification: webhook-challenge-response does not answer the challenge for this endpoint_id".to_owned()
        } else {
            outcome.describe("verification")
        };
        let delay = if answered || outcome.retryable() {
            webhook::retry_delay(&outcome, retry, &self.config.webhook_retry_delays)
        } else {
            None
        };
        let Some(delay) = delay else {
            st.end_verification_locked(endpoint_id, generation);
            st.update_webhook_locked(
                endpoint_id,
                &[HookState::Verifying, HookState::Failing],
                |h| {
                    h.state = HookState::Failing;
                    h.failures = 0;
                    h.set_reason(Some(reason));
                },
            );
            return;
        };
        st.update_webhook_locked(
            endpoint_id,
            &[HookState::Verifying, HookState::Failing],
            |h| {
                h.set_reason(Some(reason));
            },
        );
        let server = Arc::downgrade(self);
        let id = endpoint_id.to_owned();
        let timer = time::after_func(delay, move || {
            let Some(server) = server.upgrade() else {
                return;
            };
            let id = id.clone();
            thread::spawn(move || server.verify_webhook(&id, generation, retry + 1));
        });
        if let Some(v) = st.hooks.verifications.get_mut(endpoint_id) {
            v.timer = Some(timer);
        }
    }

    /// push_register kind `webhook` from a bot; anyone else's is `denied`.
    pub(crate) fn register_webhook(
        self: &Arc<Self>,
        st: &mut State,
        c: &Arc<Connection>,
        user_id: &str,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        if !st.users.get(user_id).is_some_and(webhook_account) {
            return Err(denied("Only bots may register a webhook here"));
        }
        let (hook, verify) =
            st.register_webhook_locked(user_id, &req.params, &server_address(&c.base_url))?;
        c.send_result(req, Json::Object(hook.result()));
        st.start_webhook_locked(&hook, verify);
        Ok((Json::Object(hook.result()), true))
    }
}

/// A registration as the store keeps it, under the `push` entry kind and
/// its push_key.
pub fn stored_webhook_of(h: &Webhook) -> StoredPush {
    let filters = h.filters.clone().unwrap_or_default();
    StoredPush {
        user: h.user_id.clone(),
        kind: "webhook".into(),
        url: h.url.clone(),
        triggers: webhook_trigger_names(h.triggers),
        renewed: h.created.clone(),
        endpoint_id: h.endpoint_id.clone(),
        server: h.server.clone(),
        mode: h.mode.name().into(),
        state: h.state.name().into(),
        reason: h.reason.clone().unwrap_or_default(),
        failures: h.failures,
        emojis: filters.emojis.unwrap_or_default(),
        emojis_on_mine: filters.emojis_on_mine.unwrap_or_default(),
        all_public_rooms: filters.all_public_rooms,
        ..StoredPush::default()
    }
}

/// A stored registration, None where it is not one this server can call.
pub fn webhook_of(stored: &StoredPush) -> Option<Webhook> {
    let triggers = parse_webhook_triggers(&stored.triggers);
    if triggers.is_empty() || stored.endpoint_id.is_empty() || stored.url.is_empty() {
        return None;
    }
    let filters = ReactionFilters {
        emojis: (!stored.emojis.is_empty()).then(|| stored.emojis.clone()),
        emojis_on_mine: (!stored.emojis_on_mine.is_empty()).then(|| stored.emojis_on_mine.clone()),
        all_public_rooms: stored.all_public_rooms,
    };
    Some(Webhook {
        user_id: stored.user.clone(),
        url: stored.url.clone(),
        endpoint_id: stored.endpoint_id.clone(),
        server: stored.server.clone(),
        triggers,
        mode: Mode::parse(&stored.mode),
        state: HookState::parse(&stored.state),
        reason: (!stored.reason.is_empty()).then(|| stored.reason.clone()),
        failures: stored.failures,
        filters: super::webhook_filters::kept_filters(Some(filters)),
        created: stored.renewed.clone(),
    })
}

/// Moves a renamed user's webhooks to the new user_id, and drops a purged
/// user's, with their calls in memory.
pub(super) fn remap_hooks(hooks: &mut Hooks, dirty: &mut DirtySet, remap: &Remap) {
    // What waits for a call holds snapshots, reaction sets and profiles of
    // other users too: it is all dropped, and each next call has no
    // `since`, so its bot catches up from history.
    for q in hooks.queues.values_mut() {
        q.items.clear();
        q.gap = true;
    }
    let moved: Vec<String> = hooks
        .map
        .iter()
        .filter(|(_, h)| remap.fate(&h.user_id) != Fate::Keep)
        .map(|(key, _)| key.clone())
        .collect();
    for key in moved {
        let mut hook = hooks.map.remove(&key).expect("listed above");
        dirty.pushes.insert(key);
        // A merge whose target holds the same url keeps the target's, as
        // Cloudflare's UPDATE OR IGNORE does.
        let kept = match remap.fate(&hook.user_id) {
            Fate::Rename(to) if !hooks.map.contains_key(&push_key(to, &hook.url)) => Some(to),
            _ => None,
        };
        match kept {
            Some(to) => {
                hook.user_id = to.to_owned();
                let key = push_key(to, &hook.url);
                hooks.map.insert(key.clone(), hook);
                dirty.pushes.insert(key);
            }
            None => {
                // Fired rather than stopped, so the call waiting on it ends.
                if let Some(timer) = hooks
                    .queues
                    .remove(&hook.endpoint_id)
                    .and_then(|q| q.waiting)
                {
                    timer.reset(rust_stdlib::time::Duration::from_nanos(0));
                }
                if let Some(timer) = hooks
                    .verifications
                    .remove(&hook.endpoint_id)
                    .and_then(|v| v.timer)
                {
                    timer.stop();
                }
            }
        }
    }
}
