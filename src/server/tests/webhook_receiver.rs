//! A webhook endpoint for the tests: a real HTTP server that records each
//! request and answers verifications as a Standard Webhooks consumer would,
//! as apron-server-cloudflare's test `endpoint` does.

use std::collections::BTreeMap;
use std::sync::mpsc::{channel, Receiver as Held, Sender};
use std::sync::{Arc, Condvar, Mutex};

use rust_stdlib::net::http::{handler_func, httptest, Header, ResponseWriter};
use rust_stdlib::time::Duration;

use super::helpers::*;
use super::webhook_test::SECRET;
use crate::server::config::Config;
use crate::server::protocol::*;
use crate::server::webhook::{verification_response, verify_signature, SigningKey};

/// One request the endpoint received.
#[derive(Clone)]
pub(super) struct Hit {
    pub(super) path: String,
    pub(super) header: Header,
    pub(super) body: Vec<u8>,
}

impl Hit {
    pub(super) fn header(&self, name: &str) -> &str {
        self.header.get(name).unwrap_or("")
    }

    pub(super) fn json(&self) -> Object {
        decode_object(&self.body).unwrap_or_default()
    }

    pub(super) fn params(&self) -> Object {
        self.json()
            .get("params")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn is_verification(&self) -> bool {
        self.header.get("webhook-challenge").is_some()
    }

    /// A call, not a verification nor an error call.
    pub(super) fn is_call(&self) -> bool {
        !self.is_verification() && !self.params().contains_key("errors")
    }

    /// Whether its signature verifies with the test key for endpoint_id.
    pub(super) fn signed_for(&self, endpoint_id: &str) -> bool {
        let Ok(timestamp) = self.header("webhook-timestamp").parse::<i64>() else {
            return false;
        };
        verify_signature(
            &[test_key().public],
            endpoint_id,
            self.header("webhook-id"),
            timestamp,
            &self.body,
            self.header("webhook-signature"),
        )
    }
}

/// How the endpoint answers a verification.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    /// Right, once the test has told it the path's endpoint_id; until then
    /// with no answer, as a bot that has not kept it yet.
    Right,
    /// With the challenge itself, which answers nothing.
    Wrong,
    /// With this status and no answer.
    Status(u16),
}

/// The endpoint_ids the endpoint knows by path, and the paths whose
/// verifications wait until it does.
#[derive(Default)]
struct Endpoints {
    ids: BTreeMap<String, String>,
    expected: std::collections::BTreeSet<String>,
}

/// What the endpoint answers a call with: a status, headers and a body.
pub(super) type Respond = Box<dyn Fn(&Hit) -> (u16, Vec<(String, String)>, Vec<u8>) + Send>;

pub(super) struct Receiver {
    http: httptest::Server,
    pub(super) url: String,
    hits: Arc<Mutex<Vec<Hit>>>,
    endpoints: Arc<(Mutex<Endpoints>, Condvar)>,
    answer: Arc<Mutex<Answer>>,
    hold: Arc<Mutex<Option<Held<()>>>>,
    respond: Arc<Mutex<Respond>>,
}

pub(super) fn test_key() -> SigningKey {
    SigningKey::parse(SECRET).expect("test key")
}

/// A config whose webhooks the receiver can verify: the test key, a local
/// url allowed, and retries after milliseconds.
pub(super) fn webhook_config() -> Config {
    let mut config = default_config();
    config.allow_insecure_push = true;
    config.webhook_keys = vec![SECRET.to_owned()];
    config.webhook_retry_delays = vec![Duration::from_millis(20), Duration::from_millis(20)];
    config.webhook_timeout = Duration::from_secs(5);
    config.web_authn = Some(super::webauthn_test::test_web_authn());
    config
}

/// An account and its bot (/invite-bot), signed in with the bot's token.
pub(super) struct OwnedBot {
    pub(super) owner: TestClient,
    pub(super) bot: TestClient,
    pub(super) token: String,
}

pub(super) fn owner_bot(server: &TestServer) -> OwnedBot {
    let mut owner = account(server);
    let token = token_in(&private_reply(&mut owner, "/invite-bot"));
    let bot = bot_connection(server, &token);
    unlimit_push_registers(server, &bot.user_id);
    OwnedBot { owner, bot, token }
}

/// A new connection signed in with a bot's token.
pub(super) fn bot_connection(server: &TestServer, token: &str) -> TestClient {
    let (mut c, _) = dial_origin(server, "");
    let result = super::webauthn_test::passkey_result(&token_auth(&mut c, token));
    c.user_id = user_id_of(&result);
    c.drain();
    c
}

pub(super) fn new_receiver() -> Receiver {
    let hits: Arc<Mutex<Vec<Hit>>> = Arc::default();
    let endpoints: Arc<(Mutex<Endpoints>, Condvar)> = Arc::default();
    let hold: Arc<Mutex<Option<Held<()>>>> = Arc::default();
    let answer = Arc::new(Mutex::new(Answer::Right));
    let respond: Arc<Mutex<Respond>> = Arc::new(Mutex::new(Box::new(|_: &Hit| {
        (202, Vec::new(), Vec::new())
    })));
    let http = httptest::Server::new(handler_func({
        let (hits, endpoints, answer, respond, hold) = (
            hits.clone(),
            endpoints.clone(),
            answer.clone(),
            respond.clone(),
            hold.clone(),
        );
        move |w: &mut dyn ResponseWriter, r| {
            let body = r
                .body
                .as_ref()
                .map(|b| b.read_all().unwrap())
                .unwrap_or_default();
            let hit = Hit {
                path: r.url.path.clone(),
                header: r.header.clone(),
                body,
            };
            hits.lock().unwrap().push(hit.clone());
            if let Some(challenge) = hit.header.get("webhook-challenge") {
                let held = hold.lock().unwrap().take();
                if let Some(held) = held {
                    let _ = held.recv();
                }
                let status = match *answer.lock().unwrap() {
                    Answer::Right => {
                        // As a bot does, it answers a path it expects once it
                        // has the endpoint_id from push_register's result,
                        // which a busy test thread may learn only after the
                        // server's retries are spent.
                        let (known, kept) = &*endpoints;
                        let (known, _) = kept
                            .wait_timeout_while(
                                known.lock().unwrap(),
                                std::time::Duration::from_secs(5),
                                |e| {
                                    e.expected.contains(&hit.path) && !e.ids.contains_key(&hit.path)
                                },
                            )
                            .unwrap();
                        if let Some(id) = known.ids.get(&hit.path) {
                            let response = verification_response(&test_key().public, id, challenge);
                            w.header().set("webhook-challenge-response", &response);
                        }
                        204
                    }
                    Answer::Wrong => {
                        w.header().set("webhook-challenge-response", challenge);
                        204
                    }
                    Answer::Status(status) => status,
                };
                w.write_header(status);
                return;
            }
            let (status, headers, body) = (respond.lock().unwrap())(&hit);
            for (name, value) in headers {
                w.header().set(&name, &value);
            }
            w.write_header(status);
            let _ = w.write(&body);
        }
    }))
    .unwrap();
    let url = http.url.clone();
    Receiver {
        http,
        url,
        hits,
        endpoints,
        answer,
        hold,
        respond,
    }
}

impl Receiver {
    pub(super) fn at(&self, path: &str) -> String {
        format!("{}{path}", self.url)
    }

    /// Tells it the endpoint_id of the url at path, as a bot keeps it from
    /// the push_register result.
    pub(super) fn knows(&self, path: &str, endpoint_id: &str) {
        let (known, kept) = &*self.endpoints;
        known
            .lock()
            .unwrap()
            .ids
            .insert(path.to_owned(), endpoint_id.to_owned());
        kept.notify_all();
    }

    /// Has a verification of path wait for `knows` before it is answered,
    /// for a test about to register path and then tell its endpoint_id,
    /// which may be another account's than the one known now.
    pub(super) fn expects(&self, path: &str) {
        let mut known = self.endpoints.0.lock().unwrap();
        known.ids.remove(path);
        known.expected.insert(path.to_owned());
    }

    /// Holds the next verification unanswered until the sender sends or
    /// drops.
    pub(super) fn hold_verification(&self) -> Sender<()> {
        let (release, held) = channel();
        *self.hold.lock().unwrap() = Some(held);
        release
    }

    pub(super) fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    pub(super) fn respond(&self, respond: Respond) {
        *self.respond.lock().unwrap() = respond;
    }

    pub(super) fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }

    pub(super) fn verifications(&self, path: &str) -> Vec<Hit> {
        self.hits()
            .into_iter()
            .filter(|h| h.path == path && h.is_verification())
            .collect()
    }

    pub(super) fn calls(&self, path: &str) -> Vec<Hit> {
        self.hits()
            .into_iter()
            .filter(|h| h.path == path && h.is_call())
            .collect()
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.http.close();
    }
}

/// The stored state of a bot's webhook of url, with its reason.
pub(super) fn hook_state(
    server: &TestServer,
    user_id: &str,
    url: &str,
) -> Option<(String, Option<String>)> {
    let st = server.app.lock();
    let key = crate::server::push::push_key(user_id, url);
    st.hooks
        .map
        .get(&key)
        .map(|h| (h.state.name().to_owned(), h.reason.clone()))
}

/// Registers c's webhook of the receiver's path, tells the receiver its
/// endpoint_id, and waits until it is verified.
pub(super) fn registered(
    server: &TestServer,
    c: &mut TestClient,
    receiver: &Receiver,
    path: &str,
    params: Object,
) -> String {
    let mut params = params;
    params.insert("kind".into(), "webhook".into());
    params.insert("url".into(), receiver.at(path).into());
    receiver.expects(path);
    let id = c.next_id("register");
    let result = c.result("push_register", &id, params);
    assert_eq!(
        result.get("state"),
        Some(&Json::from("verifying")),
        "{result:?}"
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap().to_owned();
    receiver.knows(path, &endpoint_id);
    let url = receiver.at(path);
    wait_for(|| hook_state(server, &c.user_id, &url).is_some_and(|(state, _)| state == "on"));
    endpoint_id
}
