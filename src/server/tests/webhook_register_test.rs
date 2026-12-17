//! push_register kind `webhook` (§4.9.4): who may register, the url,
//! triggers and mode, endpoint verification, and one registration a url,
//! from apron-server-cloudflare's test/webhook.integration.test.ts
//! ("webhook registration", "webhook state in memory").

use std::sync::Arc;

use rust_stdlib::time::Duration;

use super::helpers::*;
use super::persist_test::start_with;
use super::push_test::web_push_params;
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::push_key;
use crate::store::{self, Store};

const WRONG: &str =
    "verification: webhook-challenge-response does not answer the challenge for this endpoint_id";

fn error_of(frame: &Object) -> (i64, String) {
    let error = frame["error"]
        .as_object()
        .unwrap_or_else(|| panic!("want an error: {frame:?}"));
    (
        error_code(frame).unwrap(),
        error["message"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn takes_a_webhook_from_bots_only_with_a_public_https_url_supported_triggers_and_mode() {
    let mut config = webhook_config();
    // Refused as Cloudflare refuses them, without a WEBHOOK_DEV_URLS
    // prefix: --push.allow-insecure is the local development switch here.
    config.allow_insecure_push = false;
    let server = new_test_server(config);
    let OwnedBot {
        mut owner,
        mut bot,
        token,
    } = owner_bot(&server);
    // A person, the owner included, is denied.
    let frame = owner.call(
        "push_register",
        "person",
        obj! {"kind" => "webhook", "url" => "https://bot.example/apron"},
    );
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, "Only bots may register a webhook here".into())
    );
    let long = format!("https://bot.example/{}", "x".repeat(600));
    let cases: Vec<(&str, Object, i64, &str)> = vec![
        (
            "plain http",
            obj! {"url" => "http://bot.example/apron"},
            CODE_INVALID_PARAMS,
            "url must be an https URL",
        ),
        (
            "an IP literal",
            obj! {"url" => "https://10.0.0.1/apron"},
            CODE_INVALID_PARAMS,
            "url must name a public host",
        ),
        (
            "an internal host",
            obj! {"url" => "https://bot.internal/apron"},
            CODE_INVALID_PARAMS,
            "url must name a public host",
        ),
        (
            "loopback",
            obj! {"url" => "https://localhost/apron"},
            CODE_INVALID_PARAMS,
            "url must name a public host",
        ),
        (
            "a port",
            obj! {"url" => "https://bot.example:8443/apron"},
            CODE_INVALID_PARAMS,
            "url must not carry credentials or a port",
        ),
        (
            "empty triggers",
            obj! {"url" => "https://bot.example/apron", "triggers" => Vec::<String>::new()},
            CODE_INVALID_PARAMS,
            "triggers does not select a trigger that this server supports for webhooks",
        ),
        (
            "only unknown triggers",
            obj! {"url" => "https://bot.example/apron", "triggers" => vec!["records".to_owned(), "ext:x".to_owned()]},
            CODE_INVALID_PARAMS,
            "triggers does not select a trigger that this server supports for webhooks",
        ),
        (
            "only web push's unread",
            obj! {"url" => "https://bot.example/apron", "triggers" => vec!["unread".to_owned()]},
            CODE_INVALID_PARAMS,
            "triggers does not select a trigger that this server supports for webhooks",
        ),
        (
            "an unknown mode",
            obj! {"url" => "https://bot.example/apron", "mode" => "mail"},
            CODE_INVALID_PARAMS,
            "mode must be one of full, thin",
        ),
        (
            "a long url",
            obj! {"url" => long},
            CODE_TOO_LARGE,
            "url is at most 512 bytes",
        ),
    ];
    // Two bad requests a connection, below the repeated-violation close.
    for pair in cases.chunks(2) {
        let mut peer = bot_connection(&server, &token);
        for (label, params, code, message) in pair {
            let mut params = params.clone();
            params.insert("kind".into(), "webhook".into());
            let frame = peer.call("push_register", label, params);
            assert_eq!(error_of(&frame), (*code, (*message).to_owned()), "{label}");
        }
    }
    // Any public host: --push.hosts names push services, not bots.
    let result = bot.result(
        "push_register",
        "good",
        obj! {"kind" => "webhook", "url" => "https://bot.example/apron"},
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap();
    assert!(
        endpoint_id.len() == 19
            && endpoint_id.starts_with("wh_")
            && endpoint_id[3..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "{result:?}"
    );
    assert_eq!(result.get("state"), Some(&Json::from("verifying")));
    assert_eq!(result.len(), 2, "{result:?}");
    // Unregistering removes it; an unknown url is already gone.
    for id in ["unregister", "unregister-again"] {
        let result = bot.result(
            "push_unregister",
            id,
            obj! {"url" => "https://bot.example/apron"},
        );
        assert!(result.is_empty());
    }
    assert!(server.app.lock().hooks.map.is_empty());
}

#[test]
fn verifies_the_url_after_the_result_with_a_signed_challenge_keeping_the_endpoint_id() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let path = "/verify";
    let endpoint_id = registered(
        &server,
        &mut bot,
        &receiver,
        path,
        obj! {"triggers" => vec!["mentions".to_owned()]},
    );
    let verifications = receiver.verifications(path);
    let verification = verifications.last().unwrap();
    // Signed as calls are: v2a over endpoint_id.msg_id.timestamp.body.
    let id = verification.header("webhook-id");
    assert!(
        id.starts_with("msg_") && !id.contains('.'),
        "webhook-id {id}"
    );
    let timestamp: i64 = verification.header("webhook-timestamp").parse().unwrap();
    assert!((timestamp - rust_stdlib::time::now().unix()).abs() < 60);
    assert_eq!(
        crate::server::webhook::base64_decode(verification.header("webhook-challenge"))
            .map(|c| c.len()),
        Some(32)
    );
    assert!(verification.signed_for(&endpoint_id));
    assert!(!verification.signed_for("wh_another"));
    // A webhook notification with only server and you: no attempt, token
    // or records.
    let name = server.app.lock().users[&bot.user_id].name.clone();
    let server_url = ws_url(&server);
    assert_eq!(
        verification.json(),
        obj! {"method" => "webhook", "params" => obj! {
            "server" => server_url,
            "you" => obj! {"user_id" => bot.user_id.as_str(), "name" => name, "roles" => vec!["bot".to_owned()]},
        }}
    );
    // Registering again keeps the endpoint_id and returns the state,
    // verifying nothing again.
    let before = receiver.hits().len();
    let again = bot.result(
        "push_register",
        "again",
        obj! {"kind" => "webhook", "url" => receiver.at(path), "triggers" => vec!["mentions".to_owned()]},
    );
    assert_eq!(
        again,
        obj! {"endpoint_id" => endpoint_id.as_str(), "state" => "on"}
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(receiver.hits().len(), before);
}

#[test]
fn marks_a_url_that_answers_wrongly_failing_and_verifies_again_when_registered_again() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let path = "/wrong";
    let url = receiver.at(path);
    receiver.answer(Answer::Wrong);
    let result = bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap().to_owned();
    receiver.knows(path, &endpoint_id);
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "failing"));
    // `<subject>: <reason>`, with no time in it (§4.9.1); one try and the
    // two retries.
    assert_eq!(
        hook_state(&server, &bot.user_id, &url),
        Some(("failing".into(), Some(WRONG.into())))
    );
    assert_eq!(receiver.verifications(path).len(), 3);
    // While failing, registering again verifies again, and it stays
    // `failing` until a verification passes (§4.9.1).
    let failing = bot.result(
        "push_register",
        "failing",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let want =
        obj! {"endpoint_id" => endpoint_id.as_str(), "state" => "failing", "reason" => WRONG};
    assert_eq!(failing, want);
    wait_for(|| receiver.verifications(path).len() == 6);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(
        hook_state(&server, &bot.user_id, &url),
        Some(("failing".into(), Some(WRONG.into())))
    );
    receiver.answer(Answer::Right);
    let retried = bot.result(
        "push_register",
        "retry",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    assert_eq!(retried, want);
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "on"));
    // Passed: `on`, with no reason (§4.9.1).
    let kept = bot.result(
        "push_register",
        "kept",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    assert_eq!(
        kept,
        obj! {"endpoint_id" => endpoint_id.as_str(), "state" => "on"}
    );
    assert_eq!(
        hook_state(&server, &bot.user_id, &url),
        Some(("on".into(), None))
    );
}

#[test]
fn keeps_why_a_verification_failed_while_it_is_retried() {
    let mut config = webhook_config();
    config.webhook_retry_delays = vec![Duration::from_secs(60), Duration::from_secs(60)];
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let url = receiver.at("/slow");
    receiver.answer(Answer::Status(503));
    let result = bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let why = "verification: HTTP 503 from the URL";
    wait_for(|| {
        hook_state(&server, &bot.user_id, &url).is_some_and(|(_, r)| r.as_deref() == Some(why))
    });
    assert_eq!(
        hook_state(&server, &bot.user_id, &url).unwrap().0,
        "verifying"
    );
    let again = bot.result(
        "push_register",
        "again",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    assert_eq!(
        again,
        obj! {"endpoint_id" => result["endpoint_id"].clone(), "state" => "verifying", "reason" => why}
    );
}

#[test]
fn verifies_again_when_registered_again_while_still_verifying() {
    let mut config = webhook_config();
    // The first verification's retry is far off: the registration stays
    // `verifying` meanwhile.
    config.webhook_retry_delays = vec![Duration::from_secs(60), Duration::from_secs(60)];
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let path = "/reverify";
    let url = receiver.at(path);
    let result = bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap().to_owned();
    wait_for(|| receiver.verifications(path).len() == 1);
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(_, r)| r.is_some()));
    assert_eq!(
        hook_state(&server, &bot.user_id, &url).unwrap().0,
        "verifying"
    );
    // The bot has kept its endpoint_id now, and asks again: a new
    // verification passes.
    receiver.knows(path, &endpoint_id);
    let again = bot.result(
        "push_register",
        "again",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    assert_eq!(
        again,
        obj! {"endpoint_id" => endpoint_id.as_str(), "state" => "verifying", "reason" => WRONG}
    );
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "on"));
    assert_eq!(receiver.verifications(path).len(), 2);
}

#[test]
fn lets_a_newer_verification_replace_an_older_one_still_being_retried() {
    let mut config = webhook_config();
    config.webhook_retry_delays = vec![Duration::from_millis(300), Duration::from_millis(300)];
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let path = "/supersede";
    let url = receiver.at(path);
    receiver.answer(Answer::Wrong);
    let params = obj! {"kind" => "webhook", "url" => url.as_str()};
    bot.result("push_register", "first", params.clone());
    wait_for(|| receiver.verifications(path).len() == 1);
    bot.result("push_register", "second", params);
    // The second runs its three tries and decides; the first stops at its
    // next one. (Both running would be five or more.)
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "failing"));
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert_eq!(receiver.verifications(path).len(), 4);
}

#[test]
fn removes_a_webhook_whose_verification_is_answered_410() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let url = receiver.at("/gone");
    receiver.answer(Answer::Status(410));
    bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_none());
    assert_eq!(receiver.verifications("/gone").len(), 1);
}

#[test]
fn fails_a_verification_answered_4xx_at_once() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let url = receiver.at("/refused");
    receiver.answer(Answer::Status(404));
    bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "failing"));
    assert_eq!(
        hook_state(&server, &bot.user_id, &url)
            .unwrap()
            .1
            .as_deref(),
        Some("verification: HTTP 404 from the URL")
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(receiver.verifications("/refused").len(), 1);
}

#[test]
fn holds_two_webhooks_an_account_and_one_registration_a_url_of_either_kind() {
    let mut config = webhook_config();
    config.push_hosts = crate::server::host_list::HostList::Any;
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    for path in ["/one", "/two"] {
        registered(&server, &mut bot, &receiver, path, Object::new());
    }
    let frame = bot.call(
        "push_register",
        "third",
        obj! {"kind" => "webhook", "url" => receiver.at("/three")},
    );
    assert_eq!(
        error_of(&frame),
        (
            CODE_DENIED,
            "Accounts hold at most 2 webhooks; unregister one first".into()
        )
    );
    // A webpush registration of a webhook's url replaces it.
    let one = receiver.at("/one");
    let result = bot.result("push_register", "webpush", web_push_params(&one));
    assert_eq!(result, obj! {"state" => "on"});
    {
        let st = server.app.lock();
        let key = push_key(&bot.user_id, &one);
        assert!(st.pushes.contains_key(&key) && !st.hooks.map.contains_key(&key));
    }
    // And a webhook of a webpush registration's url replaces that.
    let endpoint_id = registered(&server, &mut bot, &receiver, "/one", Object::new());
    {
        let st = server.app.lock();
        let key = push_key(&bot.user_id, &one);
        assert!(!st.pushes.contains_key(&key));
        assert_eq!(st.hooks.map[&key].endpoint_id, endpoint_id);
    }
    // push_unregister by kind removes all the bot's webhooks and leaves its
    // webpush registration.
    let three = receiver.at("/three");
    bot.result("push_register", "webpush-3", web_push_params(&three));
    let result = bot.result("push_unregister", "by-kind", obj! {"kind" => "webhook"});
    assert!(result.is_empty());
    let st = server.app.lock();
    assert!(st.hooks.map.is_empty());
    assert!(st.pushes.contains_key(&push_key(&bot.user_id, &three)));
}

#[test]
fn keeps_webhooks_and_the_key_across_a_restart_and_resumes_verifying() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-webhook-");
    let receiver = new_receiver();
    let configure = |config: &mut crate::server::config::Config| {
        let webhook = webhook_config();
        config.allow_insecure_push = true;
        config.webhook_retry_delays = vec![Duration::from_secs(60), Duration::from_secs(60)];
        config.webhook_timeout = webhook.webhook_timeout;
    };
    let mut server = start_with(kept.clone(), &format!("{dir}/a"), configure);
    // No --push.webhook-key: one is generated and kept.
    let public = server.app.lock().hooks.keys[0].public_text.clone();
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let path = "/restart";
    let url = receiver.at(path);
    let result = bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => vec!["joined".to_owned(), "mentions".to_owned()], "mode" => "thin"},
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap().to_owned();
    wait_for(|| receiver.verifications(path).len() == 1);
    let bot_id = bot.user_id.clone();
    drop(bot);
    server.stop();
    let server = start_with(kept, &format!("{dir}/b"), configure);
    let st = server.app.lock();
    assert_eq!(st.hooks.keys[0].public_text, public);
    let hook = st.hooks.map[&push_key(&bot_id, &url)].clone();
    drop(st);
    assert!(
        hook.endpoint_id == endpoint_id
            && hook.mode.name() == "thin"
            && crate::server::webhooks::webhook_trigger_names(hook.triggers)
                == ["mentions", "joined"]
            && hook.state.name() == "verifying"
            && hook.reason.as_deref() == Some(WRONG),
        "{hook:?}"
    );
    // Still verifying: verified again at the start.
    wait_for(|| receiver.verifications(path).len() == 2);
}

/// A webhook of an http url, registered under --push.allow-insecure, is
/// dropped at a restart without it, as the url rules registration checks
/// would refuse it now.
#[test]
fn drops_an_insecure_webhook_at_a_restart_without_allow_insecure() {
    let dir = TempDir::new("apron-webhook-");
    let path = format!("{dir}/aprond.db");
    let open = || -> Arc<dyn Store> { Arc::new(store::SQLite::open(&path).unwrap()) };
    let receiver = new_receiver();
    let configure = |allow_insecure: bool| {
        move |config: &mut crate::server::config::Config| {
            config.allow_insecure_push = allow_insecure;
            config.webhook_timeout = webhook_config().webhook_timeout;
        }
    };
    let mut server = start_with(open(), &format!("{dir}/a"), configure(true));
    let OwnedBot { mut bot, .. } = owner_bot(&server);
    let url = receiver.at("/insecure");
    assert!(url.starts_with("http://"), "{url}");
    bot.result(
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let key = push_key(&bot.user_id, &url);
    assert!(server.app.lock().hooks.map.contains_key(&key));
    drop(bot);
    server.stop();

    let mut server = start_with(open(), &format!("{dir}/b"), configure(false));
    assert!(
        !server.app.lock().hooks.map.contains_key(&key),
        "an insecure webhook was loaded"
    );
    server.stop();
    let server = start_with(open(), &format!("{dir}/c"), configure(true));
    assert!(
        !server.app.lock().hooks.map.contains_key(&key),
        "an insecure webhook stayed in the store"
    );
}
