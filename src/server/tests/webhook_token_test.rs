//! A webhook call's token (§4.9.4 `token`): what a connection it signs in
//! may do and where, and when it closes, from apron-server-cloudflare's
//! test/webhook.integration.test.ts ("call tokens", "call token rooms",
//! "call token message rooms", "call token expiry", "webhook state in
//! memory", "stopped for failures").

use rust_stdlib::time::{self, Duration};

use super::helpers::*;
use super::webhook_calls_test::{mention, post, res, setup, setup_with, Setup};
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::webhook::limits;
use crate::server::webhooks::HookState;
use crate::ws;

const OUT_OF_SCOPE: &str =
    "a webhook token acts only in the bot's rooms and the rooms its call listed";

/// Reads until the connection ends, and returns its close code and reason.
fn closed(c: &TestClient) -> (u16, String) {
    loop {
        match c.read_raw(time::SECOND * 5) {
            Ok(_) => continue,
            Err(ws::Error::Closed { code, reason }) => return (code, reason),
            Err(e) => panic!("connection ended without a close frame: {e}"),
        }
    }
}

fn error_of(c: &mut TestClient, method: &str, params: Object) -> (i64, String) {
    let id = c.next_id(method);
    let frame = reply(c, method, &id, params);
    let error = frame
        .get("error")
        .and_then(Json::as_object)
        .unwrap_or_else(|| panic!("{method}: want an error, got {frame:?}"));
    (
        error_code(&frame).unwrap(),
        error["message"].as_str().unwrap().to_owned(),
    )
}

/// The token of the latest call.
pub(super) fn call_token(s: &Setup) -> String {
    let calls = s.calls();
    calls.last().unwrap().params()["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A connection signed in with a call's token, and the auth result.
pub(super) fn token_peer(s: &Setup, token: &str) -> (TestClient, Object) {
    let (mut c, _) = dial_origin(&s.server, "");
    let frame = token_auth(&mut c, token);
    let result = frame
        .get("result")
        .and_then(Json::as_object)
        .cloned()
        .unwrap_or_else(|| panic!("token auth: {frame:?}"));
    c.user_id = user_id_of(&result);
    c.drain();
    (c, result)
}

#[test]
fn signs_the_bot_in_to_post_react_type_and_read_history_in_its_rooms_only_replacing_no_token() {
    let mut s = setup("/token", Object::new());
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let token = call_token(&s);
    let (mut peer, result) = token_peer(&s, &token);
    let you = you_of(&result);
    assert!(you["user_id"] == Json::from(bot_id.as_str()) && you["roles"] == strings(&["bot"]));
    // No token of its own: the bot's long-lived token stays.
    assert!(!result.contains_key("token"), "{result:?}");
    res(
        &mut peer,
        "history",
        "history",
        obj! {"room_id" => "general", "limit" => 5i64},
    );
    res(
        &mut peer,
        "message",
        "post",
        obj! {"room_id" => "general", "body" => obj! {"text" => "via call token"}},
    );
    let rooms = res(&mut peer, "room_list", "rooms", obj! {"filter" => "joined"});
    assert!(rooms["joined"]
        .as_list()
        .iter()
        .any(|r| r.as_object().unwrap()["room_id"] == Json::from("general")));
    let me = res(&mut peer, "me", "me", Object::new());
    assert_eq!(you_of(&me)["user_id"], Json::from(bot_id.as_str()));
    // What only a webhook token is refused reads `<method>: <reason>`.
    assert_eq!(
        error_of(
            &mut peer,
            "room_set",
            obj! {"room_id" => "general", "title" => "x"}
        ),
        (
            CODE_DENIED,
            "room_set: not allowed with a webhook token".into()
        )
    );
    assert_eq!(
        error_of(
            &mut peer,
            "push_register",
            obj! {"kind" => "webhook", "url" => "https://bot.example/other"}
        ),
        (
            CODE_DENIED,
            "push_register: not allowed with a webhook token".into()
        )
    );
    let mut peer = {
        // Two violations a connection, below the repeated-violation close.
        drop(peer);
        token_peer(&s, &token).0
    };
    assert_eq!(
        error_of(
            &mut peer,
            "message",
            obj! {"room_id" => "nowhere", "body" => obj! {"text" => "x"}}
        ),
        (CODE_DENIED, format!("message: {OUT_OF_SCOPE}"))
    );
    assert_eq!(
        error_of(&mut peer, "room_leave", obj! {"room_id" => "nowhere"}),
        (CODE_DENIED, format!("room_leave: {OUT_OF_SCOPE}"))
    );
    drop(peer);
    // The long-lived token still signs in.
    let mut again = bot_connection(&s.server, &s.token);
    again.drain();
    // A forged or changed token is denied.
    let (mut forged, _) = dial_origin(&s.server, "");
    let changed = format!("{}AA", &token[..token.len() - 2]);
    assert_eq!(
        error_of(
            &mut forged,
            "auth",
            obj! {"scheme" => "token", "token" => changed}
        ),
        (
            CODE_DENIED,
            "auth: this webhook token is not valid or has expired".into()
        )
    );
}

#[test]
fn acts_in_the_rooms_of_the_calls_messages_such_as_a_thread_the_bot_never_joined_and_in_no_other() {
    let mut s = setup("/rooms", Object::new());
    let bot_id = s.bot_id.clone();
    let thread = res(
        &mut s.owner,
        "room_set",
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Webhook thread"},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = res(
        &mut s.owner,
        "room_set",
        "other",
        obj! {"parent_room_id" => "general", "title" => "Another thread"},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    post(
        &mut s.owner,
        &thread,
        obj! {"text" => format!("@{bot_id} here?"), "mentions" => vec![bot_id.clone()]},
    );
    let params = s.wait_calls(1)[0].params();
    let listed: Vec<Json> = params["rooms"]
        .as_list()
        .iter()
        .map(|r| r.as_object().unwrap()["room_id"].clone())
        .collect();
    assert_eq!(listed, vec![Json::from(thread.as_str())]);
    let (mut peer, _) = token_peer(&s, &call_token(&s));
    let page = res(
        &mut peer,
        "history",
        "read",
        obj! {"room_id" => thread.as_str()},
    );
    assert_eq!(page["messages"].as_list().len(), 1);
    res(
        &mut peer,
        "message",
        "answer",
        obj! {"room_id" => thread.as_str(), "body" => obj! {"text" => "yes"}},
    );
    assert_eq!(
        error_of(&mut peer, "history", obj! {"room_id" => other.as_str()}),
        (CODE_DENIED, format!("history: {OUT_OF_SCOPE}"))
    );
}

#[test]
fn refuses_a_reaction_naming_a_message_in_a_room_the_token_may_not_act_in_whatever_room_id_says() {
    let mut s = setup("/message-rooms", Object::new());
    let bot_id = s.bot_id.clone();
    let elsewhere = res(
        &mut s.owner,
        "room_set",
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Elsewhere"},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let theirs = post(&mut s.owner, &elsewhere, obj! {"text" => "not for the bot"});
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let (mut peer, _) = token_peer(&s, &call_token(&s));
    assert_eq!(
        error_of(
            &mut peer,
            "reactions",
            obj! {"message_id" => theirs.as_str(), "room_id" => "general", "emojis" => vec!["👍".to_owned()]}
        ),
        (CODE_DENIED, format!("reactions: {OUT_OF_SCOPE}"))
    );
    // A move from that room is refused too, though room_id names one in
    // scope.
    assert_eq!(
        error_of(
            &mut peer,
            "message",
            obj! {"message_id" => theirs.as_str(), "room_id" => "general", "body" => obj! {"text" => "moved"}}
        ),
        (CODE_DENIED, format!("message: {OUT_OF_SCOPE}"))
    );
}

#[test]
fn drops_a_webhooks_calls_when_it_is_removed_and_closes_the_connections_its_tokens_signed_in() {
    let mut s = setup("/pruned", Object::new());
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    assert!(s
        .server
        .app
        .lock()
        .hooks
        .queues
        .contains_key(&s.endpoint_id));
    let (tokened, _) = token_peer(&s, &call_token(&s));
    let mut back = bot_connection(&s.server, &s.token);
    res(
        &mut back,
        "push_unregister",
        "unregister",
        obj! {"url" => s.url.as_str()},
    );
    // The bot's own token's connection stays; the call token's is closed
    // with its webhook.
    assert_eq!(
        closed(&tokened),
        (ws::STATUS_POLICY_VIOLATION, "Webhook removed".into())
    );
    res(&mut back, "me", "still", Object::new());
    assert!(!s
        .server
        .app
        .lock()
        .hooks
        .queues
        .contains_key(&s.endpoint_id));
}

#[test]
fn closes_a_connection_signed_in_with_a_call_token_at_token_expires() {
    let mut s = setup_with("/expiring", Object::new(), |config| {
        config.webhook_token_ttl = Duration::from_millis(500);
    });
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let expires: i64 = s.calls()[0].params()["token_expires"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (tokened, _) = token_peer(&s, &call_token(&s));
    // By its own deadline, with no frame from it.
    assert_eq!(
        closed(&tokened),
        (
            ws::STATUS_POLICY_VIOLATION,
            "Webhook token expired; sign in again".into()
        )
    );
    assert!(time::now().unix_milli() >= expires);
    // And it signs in no more.
    let (mut late, _) = dial_origin(&s.server, "");
    assert_eq!(
        error_of(
            &mut late,
            "auth",
            obj! {"scheme" => "token", "token" => call_token(&s)}
        ),
        (
            CODE_DENIED,
            "auth: this webhook token is not valid or has expired".into()
        )
    );
}

#[test]
fn closes_token_connections_once_the_webhook_is_stopped_and_signs_in_no_more() {
    let mut s = setup("/stopped", Object::new());
    s.receiver
        .respond(Box::new(|_| (404, Vec::new(), Vec::new())));
    let bot_id = s.bot_id.clone();
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| {
            h.state = HookState::Failing;
            h.reason = Some("delivery: HTTP 404 from the URL".into());
            h.failures = limits::FAILING_AFTER - 2;
        });
    mention(&mut s.owner, &bot_id, "warm");
    wait_for(|| s.failures() == limits::FAILING_AFTER - 1);
    let token = call_token(&s);
    let (tokened, _) = token_peer(&s, &token);
    mention(&mut s.owner, &bot_id, "last-straw");
    assert_eq!(
        closed(&tokened),
        (
            ws::STATUS_POLICY_VIOLATION,
            "Webhook stopped after its calls failed".into()
        )
    );
    let (mut late, _) = dial_origin(&s.server, "");
    assert_eq!(
        error_of(
            &mut late,
            "auth",
            obj! {"scheme" => "token", "token" => token}
        ),
        (
            CODE_DENIED,
            "auth: this webhook token is not valid or has expired".into()
        )
    );
}

#[test]
fn closes_the_connections_call_tokens_signed_in_when_the_owner_mints_a_new_bot_token() {
    let mut s = setup("/reminted", Object::new());
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let (tokened, _) = token_peer(&s, &call_token(&s));
    private_reply(&mut s.owner, "/invite-bot");
    let error = loop {
        let frame = tokened.read();
        if let Some(error) = frame.get("error") {
            break error.clone();
        }
    };
    assert_eq!(
        error,
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => "Bot token replaced; sign in with the new one",
        })
    );
    // The error frame explains it, and the server drops the transport with
    // no close handshake: the read must end, not time out.
    match tokened.read_raw(time::SECOND * 5) {
        Err(ws::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("want the connection dropped, got {other:?}"),
    }
    wait_for(|| s.server.app.lock().users[&bot_id].clients.is_empty());
}

#[test]
fn closes_the_connections_call_tokens_signed_in_when_the_owner_removes_the_webhook() {
    let mut s = setup("/owner-removed", Object::new());
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let (tokened, _) = token_peer(&s, &call_token(&s));
    private_reply(&mut s.owner, "/webhook remove");
    assert_eq!(
        closed(&tokened),
        (
            ws::STATUS_POLICY_VIOLATION,
            "Webhook removed by the bot's owner".into()
        )
    );
}
