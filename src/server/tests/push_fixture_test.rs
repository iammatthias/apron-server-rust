//! The shared fixture `tests/fixtures/push.json` of the Apron protocol
//! repository, read at PUSH_FIXTURE_REV from the reference clone that
//! tools/reference/check.sh keeps (`$APRON_REFERENCE_DIR`, default
//! `~/.cache/apron-reference`).
//!
//! Payloads: each case is checked against the rules of PushPayload in
//! `schema/apron.schema.json` and the 2048-byte bound, so a valid case passes
//! and an invalid one breaks a rule. Each valid case with a message is what
//! `push_payload` makes of a snapshot of that message carrying log_id,
//! format, embeds, and ext, once its text is cut to this server's 200
//! characters (`long-text-that-fits` has more), and the invalid cases a server could be handed
//! (a log_id, a text too long) come out conforming.
//!
//! Registrations are sent to a server. Their keys are synthetic ("BOr"), so
//! a subscription's real keys take their place. The valid webpush case
//! registers; the valid cases of kinds this server does not offer are
//! refused as an unknown kind, and the invalid cases with invalid params.
//! Unregistrations are sent too, each from real registrations of both
//! kinds, and the server frame's `push` is checked against the rules the
//! invalid server cases break.
//!
//! Webhooks: each call body is checked against the rules of WebhookEvent,
//! so a valid case passes and an invalid one breaks the rule its why
//! states; this server's verifications, full and thin calls, and error
//! calls pass them too.

use super::helpers::*;
use super::push_test::subscription_keys;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::{
    parse_triggers, push_key, push_payload, valid_push_id, MAX_PUSH_PAYLOAD_BYTES,
    MAX_PUSH_TEXT_RUNES,
};
use crate::server::webhooks::webhook_trigger_names;

/// The revision of shazow/apron whose push fixture this port follows.
const PUSH_FIXTURE_REV: &str = "63b1bd84084f4c26e8876ab176ee256ac5478d8e";

fn fixture() -> Object {
    let cache = std::env::var("APRON_REFERENCE_DIR").unwrap_or_else(|_| {
        format!(
            "{}/.cache/apron-reference",
            std::env::var("HOME").unwrap_or_default()
        )
    });
    let dir = format!("{cache}/shazow_apron.git");
    let output = std::process::Command::new("git")
        .args(["-C", &dir, "show"])
        .arg(format!("{PUSH_FIXTURE_REV}:tests/fixtures/push.json"))
        .output()
        .unwrap_or_else(|e| panic!("git show in {dir}: {e}"));
    assert!(
        output.status.success(),
        "push.json at {PUSH_FIXTURE_REV} in {dir} (run tools/reference/check.sh): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let fixture = decode_object(&output.stdout).expect("push.json is an object");
    assert_eq!(fixture["kind"], Json::from("push"), "fixture kind");
    fixture
}

fn cases<'a>(fixture: &'a Object, key: &str) -> Vec<&'a Object> {
    let cases: Vec<&Object> = fixture[key]
        .as_list()
        .iter()
        .filter_map(Json::as_object)
        .collect();
    assert!(!cases.is_empty(), "no {key} in push.json");
    cases
}

/// The first rule of §4.9's PushPayload that payload breaks, if any.
fn payload_problem(payload: &Object) -> Option<&'static str> {
    if let Some(push_id) = payload.get("push_id") {
        if !push_id.as_str().is_some_and(valid_push_id) {
            return Some("push_id");
        }
    }
    if let Some(unread) = payload.get("unread") {
        match unread {
            Json::Number(n) if *n >= 0.0 && n.fract() == 0.0 => {}
            _ => return Some("unread"),
        }
    }
    if !payload.contains_key("message") && !payload.contains_key("unread") {
        return Some("unread without message");
    }
    if let Some(read) = payload.get("read") {
        let complete = read.as_object().is_some_and(|read| {
            ["room_id", "read_message_id"]
                .iter()
                .all(|key| read.get(*key).and_then(Json::as_str).is_some())
        });
        if !complete {
            return Some("read");
        }
    }
    if let Some(message) = payload.get("message") {
        let Some(message) = message.as_object() else {
            return Some("message");
        };
        if message.contains_key("log_id") {
            return Some("message.log_id");
        }
        for key in ["message_id", "room_id"] {
            if message.get(key).and_then(Json::as_str).is_none() {
                return Some("message required fields");
            }
        }
        let from = message.get("from").and_then(Json::as_object);
        if !from.is_some_and(|f| f.get("user_id").and_then(Json::as_str).is_some()) {
            return Some("message.from.user_id");
        }
    }
    if encode_json(payload).unwrap().len() > MAX_PUSH_PAYLOAD_BYTES {
        return Some("size");
    }
    None
}

/// A stored snapshot of the message a payload carries: the message with
/// log_id, a body format and embeds, and ext, which a payload never carries.
fn snapshot_of(message: &Object) -> Object {
    let mut snapshot = message.clone();
    snapshot.insert("log_id".into(), "1724803299999".into());
    snapshot.insert("ext".into(), obj! {"x" => 1i64}.into());
    if let Some(Json::Object(body)) = snapshot.get_mut("body") {
        body.insert("format".into(), "markdown".into());
        body.insert(
            "embeds".into(),
            Json::from(vec![Json::from(obj! {"kind" => "upload"})]),
        );
    }
    snapshot
}

/// What push_payload makes of the message of a fixture payload, with its
/// push_id and unread; without unread in the fixture, the count is left
/// out for comparison.
fn produced(payload: &Object) -> Object {
    let message = payload["message"].as_object().unwrap();
    let push_id = payload.get("push_id").and_then(Json::as_str).unwrap_or("");
    let unread = match payload.get("unread") {
        Some(Json::Number(n)) => *n as i64,
        _ => 0,
    };
    let mut got = decode_object(&push_payload(push_id, unread, &snapshot_of(message))).unwrap();
    if !payload.contains_key("unread") {
        got.remove("unread");
    }
    got
}

/// payload as this server sends it: a text longer than MAX_PUSH_TEXT_RUNES,
/// which fits the bound but not this server's choice, is truncated with an
/// ellipsis (push.go).
fn server_cut(payload: &Object) -> Object {
    let mut payload = payload.clone();
    if let Some(Json::Object(message)) = payload.get_mut("message") {
        if let Some(Json::Object(body)) = message.get_mut("body") {
            if let Some(Json::String(text)) = body.get_mut("text") {
                if text.chars().count() > MAX_PUSH_TEXT_RUNES {
                    *text = text
                        .chars()
                        .take(MAX_PUSH_TEXT_RUNES - 1)
                        .collect::<String>()
                        + "…";
                }
            }
        }
    }
    payload
}

#[test]
fn test_push_fixture_payloads() {
    let fixture = fixture();
    for case in cases(&fixture, "payloads") {
        let name = case["name"].as_str().unwrap();
        let payload = case["payload"].as_object().unwrap();
        let problem = payload_problem(payload);
        if case["valid"] == Json::from(true) {
            assert_eq!(problem, None, "{name}: valid, but breaks a rule");
            if payload.contains_key("message") {
                assert_eq!(
                    produced(payload),
                    server_cut(payload),
                    "{name}: push_payload"
                );
            }
        } else {
            assert!(
                problem.is_some(),
                "{name}: expected to break a rule ({:?}), but conforms",
                case.get("why")
            );
        }
    }
    // What the server is handed is cut to a conforming payload.
    for name in ["message-with-log-id", "over-2048-bytes"] {
        let case = cases(&fixture, "payloads")
            .into_iter()
            .find(|c| c["name"] == Json::from(name))
            .unwrap_or_else(|| panic!("no payload {name}"));
        let produced = produced(case["payload"].as_object().unwrap());
        assert_eq!(
            payload_problem(&produced),
            None,
            "{name}: push_payload made {produced:?}"
        );
    }
}

#[test]
fn test_push_fixture_registrations() {
    let fixture = fixture();
    let mut config = default_config();
    config.push_hosts = crate::server::host_list::HostList::Any;
    config.allow_insecure_push = true;
    let server = new_test_server(config);
    let mut c = dial_test_client(&server);
    // A bot, which may register both kinds (§4.9.4).
    make_bot(&server, &c.user_id);
    unlimit_push_registers(&server, &c.user_id);
    for case in cases(&fixture, "registrations") {
        let name = case["name"].as_str().unwrap();
        let mut params = case["params"].as_object().unwrap().clone();
        if params.contains_key("subscription_keys") {
            params.insert("subscription_keys".into(), subscription_keys().into());
        }
        let kind = params
            .get("kind")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let valid = case["valid"] == Json::from(true);
        if valid && kind == "webpush" {
            let result = c.result("push_register", name, params.clone());
            assert_eq!(result, obj! {"state" => "on"}, "{name}: result");
            let url = params["url"].as_str().unwrap();
            let st = server.app.lock();
            let p = st
                .pushes
                .get(&push_key(&c.user_id, url))
                .unwrap_or_else(|| panic!("{name}: not registered"));
            let triggers: Vec<String> = params
                .get("triggers")
                .map(|w| {
                    w.as_list()
                        .iter()
                        .filter_map(Json::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| vec!["mentions".into(), "replies".into()]);
            assert!(
                p.kind == kind
                    && p.push_id == params.get("push_id").and_then(Json::as_str).unwrap_or("")
                    && p.triggers == parse_triggers(&triggers),
                "{name}: registered {p:?}"
            );
            continue;
        }
        if valid && kind == "webhook" {
            let result = c.result("push_register", name, params.clone());
            let url = params["url"].as_str().unwrap();
            let st = server.app.lock();
            let hook = st
                .hooks
                .map
                .get(&push_key(&c.user_id, url))
                .unwrap_or_else(|| panic!("{name}: not registered"));
            // records is ext:remote's on Cloudflare, so not offered here.
            let triggers: Vec<String> = params
                .get("triggers")
                .map(|w| {
                    w.as_list()
                        .iter()
                        .filter_map(Json::as_str)
                        .filter(|t| *t != "records")
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| vec!["mentions".into(), "replies".into(), "private".into()]);
            assert_eq!(
                result.get("endpoint_id").and_then(Json::as_str),
                Some(hook.endpoint_id.as_str()),
                "{name}: {result:?}"
            );
            assert_eq!(webhook_trigger_names(hook.triggers), triggers, "{name}");
            assert_eq!(
                hook.mode.name(),
                params.get("mode").and_then(Json::as_str).unwrap_or("full"),
                "{name}"
            );
            continue;
        }
        let frame = c.call("push_register", name, params);
        let failure = frame["error"]
            .as_object()
            .unwrap_or_else(|| panic!("{name}: {frame:?}"));
        assert_eq!(
            failure["code"],
            Json::from(CODE_INVALID_PARAMS),
            "{name}: {frame:?}"
        );
        if valid {
            assert_eq!(
                failure["message"],
                Json::from("Unknown push kind; this server offers webpush and webhook"),
                "{name}"
            );
        }
    }
}

/// Each unregistration case starts from a webpush registration at the
/// case's URL, another webpush registration, and a webhook, so it shows what
/// it removes and what it leaves.
const OTHER_WEBPUSH_URL: &str = "https://push.example/s/other";
const WEBHOOK_URL: &str = "https://bot.example/apron";

#[test]
fn test_push_fixture_unregistrations() {
    let fixture = fixture();
    let mut all: Vec<(String, Object, bool)> = cases(&fixture, "unregistrations")
        .into_iter()
        .map(|case| {
            (
                case["name"].as_str().unwrap().to_owned(),
                case["params"].as_object().unwrap().clone(),
                case["valid"] == Json::from(true),
            )
        })
        .collect();
    // The fixture removes every one of webpush only, which here is every
    // registration in State::pushes; webhook's leaves the webpush ones.
    all.push(("every-webhook".into(), obj! {"kind" => "webhook"}, true));
    for (name, params, valid) in all {
        let name = name.as_str();
        let mut config = default_config();
        config.push_hosts = crate::server::host_list::HostList::Any;
        config.allow_insecure_push = true;
        let server = new_test_server(config);
        let mut c = dial_test_client(&server);
        // A bot, which may register both kinds (§4.9.4).
        make_bot(&server, &c.user_id);
        unlimit_push_registers(&server, &c.user_id);
        let fixture_url = params
            .get("url")
            .and_then(Json::as_str)
            .unwrap_or("https://push.example/s/abc");
        let registered = [
            ("webpush", fixture_url),
            ("webpush", OTHER_WEBPUSH_URL),
            ("webhook", WEBHOOK_URL),
        ];
        for (i, (kind, url)) in registered.iter().enumerate() {
            let mut params = obj! {"kind" => *kind, "url" => *url};
            if *kind == "webpush" {
                params.insert("subscription_keys".into(), subscription_keys().into());
            }
            c.result("push_register", &format!("{name}-{i}"), params);
        }
        let frame = c.call("push_unregister", name, params.clone());
        if valid {
            assert_eq!(
                frame["result"],
                Json::from(Object::new()),
                "{name}: {frame:?}"
            );
        } else {
            let code = frame["error"].as_object().map(|e| e["code"].clone());
            assert_eq!(
                code,
                Some(Json::from(CODE_INVALID_PARAMS)),
                "{name}: {frame:?}"
            );
        }
        // With url, that one registration goes whatever kind says; without,
        // every one of kind (§4.9.1).
        let removes = |kind: &str, url: &str| {
            valid
                && match params.get("url").and_then(Json::as_str) {
                    Some(gone) => gone == url,
                    None => params.get("kind").and_then(Json::as_str) == Some(kind),
                }
        };
        let st = server.app.lock();
        for (kind, url) in registered {
            let key = push_key(&c.user_id, url);
            let kept = if kind == "webhook" {
                st.hooks.map.contains_key(&key)
            } else {
                st.pushes.contains_key(&key)
            };
            assert_eq!(kept, !removes(kind, url), "{name}: {kind} {url} kept");
        }
    }
}

/// The first rule of §4.9 that a server frame's `push` breaks, if any.
fn push_config_problem(push: &Object) -> Option<&'static str> {
    if push.is_empty() {
        return Some("a kind");
    }
    for (kind, config) in push {
        let Some(config) = config.as_object() else {
            return Some("an object");
        };
        if config
            .get("triggers")
            .map(Json::as_list)
            .is_none_or(|t| t.is_empty())
        {
            return Some("triggers");
        }
        if kind == "webpush" && config.get("vapid_key").and_then(Json::as_str).is_none() {
            return Some("vapid_key");
        }
        if kind == "webhook" && config.get("signature_keys").is_none() {
            return Some("signature_keys");
        }
    }
    None
}

#[test]
fn test_push_fixture_servers() {
    let fixture = fixture();
    for case in cases(&fixture, "servers") {
        let name = case["name"].as_str().unwrap();
        let push = case["frame"].as_object().unwrap()["params"]
            .as_object()
            .unwrap()["push"]
            .as_object()
            .unwrap();
        assert_eq!(
            push_config_problem(push).is_none(),
            case["valid"] == Json::from(true),
            "{name}"
        );
    }
    let server = new_test_server(default_config());
    let (_, frame) = dial_raw(&server);
    let push = frame["params"].as_object().unwrap()["push"]
        .as_object()
        .expect("server.push");
    assert_eq!(
        push_config_problem(push),
        None,
        "this server's push: {push:?}"
    );
    assert!(
        push.get("webpush").and_then(Json::as_object).is_some(),
        "this server's push offers webpush: {push:?}"
    );
}

/// The first rule of the schema's WebhookEvent (§4.9.4) that the params of
/// a webhook call or verification break, if any.
fn webhook_call_problem(params: &Object) -> Option<&'static str> {
    if !params.get("server").is_some_and(|s| s.as_str().is_some()) {
        return Some("server is a string");
    }
    if !params
        .get("you")
        .and_then(Json::as_object)
        .is_some_and(|you| you.get("user_id").and_then(Json::as_str).is_some())
    {
        return Some("you is an own user");
    }
    if params.contains_key("token") && !params.contains_key("token_expires") {
        return Some("token_expires comes with token");
    }
    if params.contains_key("errors")
        && params
            .keys()
            .any(|k| !matches!(k.as_str(), "server" | "you" | "errors"))
    {
        return Some("an error call carries only server, you, and errors");
    }
    if params.contains_key("latest_log_id") {
        const FULL: [&str; 9] = [
            "first_log_id",
            "last_log_id",
            "matches",
            "messages",
            "reactions",
            "memberships",
            "joined",
            "left",
            "users",
        ];
        if params.keys().any(|k| FULL.contains(&k.as_str())) {
            return Some("a thin call carries only the fields that both modes share");
        }
        let rooms = params.get("rooms").map(Json::as_list).unwrap_or_default();
        let bare = |room: &Json| {
            room.as_object().is_some_and(|room| {
                room.contains_key("room_id")
                    && room.contains_key("latest_log_id")
                    && room
                        .keys()
                        .all(|k| matches!(k.as_str(), "room_id" | "latest_log_id"))
            })
        };
        if !rooms.iter().all(bare) {
            return Some("a thin call's rooms carry only room_id and latest_log_id");
        }
    }
    None
}

#[test]
fn test_push_fixture_webhooks() {
    use super::webhook_calls_test::mention;
    use super::webhook_receiver::*;

    let fixture = fixture();
    for case in cases(&fixture, "webhooks") {
        let name = case["name"].as_str().unwrap();
        let frame = case["frame"].as_object().unwrap();
        assert_eq!(frame["method"], Json::from("webhook"), "{name}");
        let problem = webhook_call_problem(frame["params"].as_object().unwrap());
        if case["valid"] == Json::from(true) {
            assert_eq!(problem, None, "{name}");
        } else {
            assert_eq!(problem, case["why"].as_str(), "{name}");
        }
    }

    // This server's verifications, full and thin calls, and error calls
    // keep the same rules.
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot {
        mut owner, mut bot, ..
    } = owner_bot(&server);
    registered(&server, &mut bot, &receiver, "/full", Object::new());
    registered(
        &server,
        &mut bot,
        &receiver,
        "/thin",
        obj! {"mode" => "thin"},
    );
    let bot_id = bot.user_id.clone();
    drop(bot);
    wait_for(|| server.app.lock().users[&bot_id].clients.is_empty());
    receiver.respond(Box::new(|hit| {
        if hit.params().contains_key("errors") {
            return (202, Vec::new(), Vec::new());
        }
        (200, Vec::new(), b"not a frame\n".to_vec())
    }));
    mention(&mut owner, &bot_id, "check");
    wait_for(|| {
        let hits = receiver.hits();
        let errors = hits.iter().filter(|h| h.params().contains_key("errors"));
        receiver.calls("/full").len() == 1
            && receiver.calls("/thin").len() == 1
            && errors.count() == 2
    });
    for hit in receiver.hits() {
        let body = hit.json();
        assert_eq!(body["method"], Json::from("webhook"));
        assert_eq!(
            webhook_call_problem(&hit.params()),
            None,
            "{}: {body:?}",
            hit.path
        );
    }
}
