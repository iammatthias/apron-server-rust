//! Webhook calls (§4.9.4): what wakes a webhook, the call's shape in each
//! mode, `since` and `skipped`, retries, and the states calls lead to, from
//! apron-server-cloudflare's test/webhook.integration.test.ts ("webhook
//! calls", "retry when back", "membership calls", "stopped for failures",
//! "call allowances", "guest messages").

use std::sync::mpsc::{channel, Receiver as Channel};
use std::sync::{Arc, Mutex};

use rust_stdlib::time::Duration;

use super::helpers::*;
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::push_key;
use crate::server::webhook::limits;
use crate::server::webhooks::{CallCounter, HookState};

/// A request's result, after the notifications that come before it.
pub(super) fn res(c: &mut TestClient, method: &str, id: &str, params: Object) -> Object {
    c.request(method, id, params).1
}

pub(super) fn post(c: &mut TestClient, room_id: &str, body: Object) -> String {
    let id = c.next_id("post");
    let result = res(
        c,
        "message",
        &id,
        obj! {"room_id" => room_id, "body" => body},
    );
    result["message_id"].as_str().unwrap().to_owned()
}

pub(super) fn mention(c: &mut TestClient, bot_id: &str, text: &str) -> String {
    post(
        c,
        "general",
        obj! {"text" => format!("@{bot_id} {text}"), "mentions" => vec![bot_id.to_owned()]},
    )
}

fn strs(names: &[&str]) -> Json {
    strings(names)
}

/// A server, a receiver, and an owner's bot whose webhook of path, with
/// params, is verified; the bot's connection is closed, as a bot that is
/// away. Returns the endpoint_id too.
pub(super) struct Setup {
    pub(super) server: TestServer,
    pub(super) receiver: Receiver,
    pub(super) owner: TestClient,
    pub(super) bot_id: String,
    pub(super) token: String,
    pub(super) endpoint_id: String,
    pub(super) url: String,
}

pub(super) fn setup(path: &str, params: Object) -> Setup {
    setup_with(path, params, |_| {})
}

pub(super) fn setup_with(
    path: &str,
    params: Object,
    configure: impl FnOnce(&mut crate::server::config::Config),
) -> Setup {
    let mut config = webhook_config();
    // Texts large enough to fill a call.
    config.frame.max_bytes = 1 << 20;
    config.frame.max_text_bytes = 1 << 20;
    configure(&mut config);
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot {
        owner,
        mut bot,
        token,
    } = owner_bot(&server);
    let endpoint_id = registered(&server, &mut bot, &receiver, path, params);
    let bot_id = bot.user_id.clone();
    drop(bot);
    wait_for(|| server.app.lock().users[&bot_id].clients.is_empty());
    let url = receiver.at(path);
    Setup {
        server,
        receiver,
        owner,
        bot_id,
        token,
        endpoint_id,
        url,
    }
}

impl Setup {
    pub(super) fn calls(&self) -> Vec<Hit> {
        self.receiver.calls(&self.url[self.receiver.url.len()..])
    }

    #[track_caller]
    pub(super) fn wait_calls(&self, n: usize) -> Vec<Hit> {
        wait_for(|| self.calls().len() >= n);
        let calls = self.calls();
        assert_eq!(calls.len(), n, "calls");
        calls
    }

    pub(super) fn quiet(&self, n: usize) {
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(self.calls().len(), n, "no more calls");
    }

    pub(super) fn state(&self) -> (String, Option<String>) {
        hook_state(&self.server, &self.bot_id, &self.url).expect("registered")
    }

    pub(super) fn failures(&self) -> u32 {
        let st = self.server.app.lock();
        st.hooks.map[&push_key(&self.bot_id, &self.url)].failures
    }
}

#[test]
fn calls_on_a_mention_while_the_bot_is_away_with_the_call_shape_of_4_9_4() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot {
        mut owner, mut bot, ..
    } = owner_bot(&server);
    let path = "/call";
    let endpoint_id = registered(&server, &mut bot, &receiver, path, Object::new());
    let bot_id = bot.user_id.clone();
    let bot_post = post(&mut bot, "general", obj! {"text" => "Sunny today."});
    drop(bot);
    wait_for(|| server.app.lock().users[&bot_id].clients.is_empty());
    res(
        &mut owner,
        "me",
        "profile",
        obj! {"ext" => obj! {"tz" => "Europe/Oslo"}},
    );
    let message_id = mention(&mut owner, &bot_id, "hello");
    wait_for(|| receiver.calls(path).len() == 1);
    let call = &receiver.calls(path)[0];
    assert!(call.header("Content-Type").starts_with("application/json"));
    assert!(!call.header("webhook-id").contains('.'));
    assert!(call.signed_for(&endpoint_id) && !call.signed_for("wh_other"));
    let json = call.json();
    assert_eq!(json.keys().collect::<Vec<_>>(), ["method", "params"]);
    let params = call.params();
    let you = params["you"].as_object().unwrap();
    assert!(
        params["server"] == Json::from(ws_url(&server))
            && you["user_id"] == Json::from(bot_id.as_str())
            && you["roles"] == strs(&["bot"])
            && params["attempt"] == Json::from(1i64),
        "{params:?}"
    );
    let token = params["token"].as_str().unwrap();
    let expires: i64 = params["token_expires"].as_str().unwrap().parse().unwrap();
    assert!(token.starts_with("apron_webhook_"));
    assert!(expires - rust_stdlib::time::now().unix_milli() > 14 * 60_000);
    // Every trigger the message matches, joined too, which the bot did not
    // choose (§4.9.4).
    assert_eq!(
        params["matches"],
        Json::from(vec![Json::from(
            obj! {"message_id" => message_id.as_str(), "triggers" => strs(&["mentions", "joined"])}
        )])
    );
    let rooms = params["rooms"].as_list();
    assert!(rooms.len() == 1 && rooms[0].as_object().unwrap()["room_id"] == Json::from("general"));
    // Complete current objects, with roles and ext (§4.9.4).
    let users = params["users"].as_list();
    let owner_object = users[0].as_object().unwrap();
    assert!(
        users.len() == 1
            && owner_object["user_id"] == Json::from(owner.user_id.as_str())
            && owner_object["roles"] == strs(&[])
            && owner_object["ext"] == Json::from(obj! {"tz" => "Europe/Oslo"}),
        "{users:?}"
    );
    assert!(!params.contains_key("since") && !params.contains_key("skipped"));
    let messages = params["messages"].as_list();
    let message = messages[0].as_object().unwrap();
    // Its from as recorded, with no roles: those are in users.
    let from = message["from"].as_object().unwrap();
    assert!(
        messages.len() == 1
            && message["message_id"] == Json::from(message_id.as_str())
            && from["user_id"] == Json::from(owner.user_id.as_str())
            && !from.contains_key("roles"),
        "{message:?}"
    );
    assert_eq!(params["first_log_id"], message["log_id"]);
    assert_eq!(params["last_log_id"], message["log_id"]);

    // A message that does not concern the bot calls nothing, nor a reply
    // to someone else's message; the next call says where the last ended.
    post(&mut owner, "general", obj! {"text" => "nothing for bots"});
    let id = owner.next_id("reply");
    res(
        &mut owner,
        "message",
        &id,
        obj! {"room_id" => "general", "reply_to" => obj! {"message_id" => message_id.as_str()}, "body" => obj! {"text" => "and again"}},
    );
    let id = owner.next_id("reply");
    let answer = res(&mut owner,
        "message",
        &id,
        obj! {"room_id" => "general", "reply_to" => obj! {"message_id" => bot_post.as_str()}, "body" => obj! {"text" => "tomorrow?"}},
    )["message_id"]
        .clone();
    wait_for(|| receiver.calls(path).len() == 2);
    let second = receiver.calls(path)[1].params();
    assert_eq!(second["since"], params["last_log_id"]);
    assert_eq!(
        second["matches"],
        Json::from(vec![Json::from(
            obj! {"message_id" => answer, "triggers" => strs(&["replies", "joined"])}
        )])
    );
    // The replied-to message as a full snapshot, its from as recorded.
    let reply_to = second["messages"].as_list()[0].as_object().unwrap()["reply_to"]
        .as_object()
        .unwrap()
        .clone();
    assert!(
        reply_to["message_id"] == Json::from(bot_post.as_str())
            && reply_to.contains_key("log_id")
            && reply_to["body"].as_object().unwrap()["text"] == Json::from("Sunny today.")
            && !reply_to["from"].as_object().unwrap().contains_key("roles"),
        "{reply_to:?}"
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(receiver.calls(path).len(), 2);
}

#[test]
fn retries_a_503_with_the_same_webhook_id_removes_a_410_and_fails_4xx_at_once() {
    let mut s = setup("/retry", Object::new());
    let statuses = Arc::new(Mutex::new(vec![503u16, 200, 404, 410]));
    s.receiver.respond(Box::new(move |_| {
        let mut statuses = statuses.lock().unwrap();
        let status = if statuses.is_empty() {
            500
        } else {
            statuses.remove(0)
        };
        (status, vec![("Retry-After".into(), "0".into())], Vec::new())
    }));
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "one");
    let calls = s.wait_calls(2);
    let (first, retry) = (calls[0].params(), calls[1].params());
    assert_eq!(
        (first["attempt"].clone(), retry["attempt"].clone()),
        (Json::from(1i64), Json::from(2i64))
    );
    assert_eq!(calls[1].header("webhook-id"), calls[0].header("webhook-id"));
    // Each attempt carries its own token (§4.9.4).
    assert_ne!(retry["token"], first["token"]);
    wait_for(|| s.state() == ("on".into(), None));
    // A 404 is not retried, and is kept as why (§4.9.1); given up, it is
    // failing, and still called.
    mention(&mut s.owner, &bot_id, "two");
    s.wait_calls(3);
    let why = "delivery: HTTP 404 from the URL";
    wait_for(|| s.state() == ("failing".into(), Some(why.into())));
    s.quiet(3);
    // Registering again shows it, and verifies the url again: failing
    // until that passes.
    let mut back = bot_connection(&s.server, &s.token);
    let result = res(
        &mut back,
        "push_register",
        "state",
        obj! {"kind" => "webhook", "url" => s.url.as_str()},
    );
    assert_eq!(
        result,
        obj! {"endpoint_id" => s.endpoint_id.as_str(), "state" => "failing", "reason" => why}
    );
    wait_for(|| s.state() == ("on".into(), None));
    drop(back);
    // A 410 removes the registration.
    mention(&mut s.owner, &bot_id, "three");
    wait_for(|| hook_state(&s.server, &s.bot_id, &s.url).is_none());
}

#[test]
fn calls_with_only_a_thin_call_in_the_thin_mode_and_for_the_bots_room_changes() {
    let mut s = setup(
        "/thin",
        obj! {"mode" => "thin", "triggers" => vec!["mentions".to_owned()]},
    );
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    let params = s.wait_calls(1)[0].params();
    // No records, and none of the fields of full (§4.9.4).
    let keys: Vec<&String> = params.keys().collect();
    assert_eq!(
        keys,
        [
            "attempt",
            "latest_log_id",
            "rooms",
            "server",
            "token",
            "token_expires",
            "you"
        ]
    );
    let latest: i64 = params["latest_log_id"].as_str().unwrap().parse().unwrap();
    let room = params["rooms"].as_list()[0].as_object().unwrap().clone();
    assert_eq!(
        room.keys().collect::<Vec<_>>(),
        ["latest_log_id", "room_id"]
    );
    assert!(room["room_id"] == Json::from("general"));
    assert!(
        room["latest_log_id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            >= latest
    );
    // A room change calls it too: latest_log_id is the membership's.
    let room_id = res(&mut s.owner, "room_set", "room", obj! {"private" => true})["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    res(
        &mut s.owner,
        "room_join",
        "add",
        obj! {"room_id" => room_id.as_str(), "user_id" => bot_id.as_str()},
    );
    let change = s.wait_calls(2)[1].params();
    let keys: Vec<&String> = change.keys().collect();
    assert_eq!(
        keys,
        [
            "attempt",
            "latest_log_id",
            "rooms",
            "server",
            "since",
            "token",
            "token_expires",
            "you"
        ]
    );
    assert_eq!(change["since"], params["latest_log_id"]);
    assert_eq!(
        change["rooms"],
        Json::from(vec![Json::from(
            obj! {"room_id" => room_id.as_str(), "latest_log_id" => change["latest_log_id"].clone()}
        )])
    );
}

#[test]
fn tells_a_full_webhook_of_the_rooms_it_is_added_to_and_their_private_messages() {
    let mut s = setup("/rooms", Object::new());
    let bot_id = s.bot_id.clone();
    let room_id = res(&mut s.owner, "room_set", "room", obj! {"private" => true})["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    res(
        &mut s.owner,
        "room_join",
        "add",
        obj! {"room_id" => room_id.as_str(), "user_id" => bot_id.as_str()},
    );
    let join = s.wait_calls(1)[0].params();
    assert!(!join.contains_key("since") && !join.contains_key("messages"));
    assert_eq!(join["joined"].as_list().len(), 1);
    assert_eq!(
        join["joined"].as_list()[0].as_object().unwrap()["room_id"],
        Json::from(room_id.as_str())
    );
    let memberships = join["memberships"].as_list();
    let log_id = memberships[0].as_object().unwrap()["log_id"].clone();
    assert!(
        memberships.len() == 1 && join["first_log_id"] == log_id && join["last_log_id"] == log_id
    );
    // The call lists the record's room in rooms, a full call as a thin one.
    assert_eq!(
        join["rooms"].as_list()[0].as_object().unwrap()["room_id"],
        Json::from(room_id.as_str())
    );
    // A message in that private room calls it for private.
    let message_id = post(&mut s.owner, &room_id, obj! {"text" => "ops only"});
    let private = s.wait_calls(2)[1].params();
    assert_eq!(private["since"], join["last_log_id"]);
    assert_eq!(
        private["matches"],
        Json::from(vec![Json::from(
            obj! {"message_id" => message_id.as_str(), "triggers" => strs(&["private", "joined"])}
        )])
    );
    // Leaving calls it with left, and since moves on.
    res(
        &mut s.owner,
        "room_leave",
        "remove",
        obj! {"room_id" => room_id.as_str(), "user_id" => bot_id.as_str()},
    );
    let leave = s.wait_calls(3)[2].params();
    assert_eq!(leave["since"], private["last_log_id"]);
    assert_eq!(
        leave["left"],
        Json::from(vec![Json::from(obj! {"room_id" => room_id.as_str()})])
    );
    let membership = leave["memberships"].as_list()[0]
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(leave["last_log_id"], membership["log_id"]);
    // A message there now calls nothing: the bot cannot see it.
    post(&mut s.owner, &room_id, obj! {"text" => "after"});
    s.quiet(3);
    // A join while the bot is connected calls it too.
    let mut back = bot_connection(&s.server, &s.token);
    let other = res(&mut s.owner, "room_set", "room-2", obj! {"private" => true})["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    res(
        &mut s.owner,
        "room_join",
        "add-2",
        obj! {"room_id" => other.as_str(), "user_id" => bot_id.as_str()},
    );
    let connected = s.wait_calls(4)[3].params();
    assert_eq!(connected["since"], leave["last_log_id"]);
    assert_eq!(
        connected["joined"].as_list()[0].as_object().unwrap()["room_id"],
        Json::from(other.as_str())
    );
    back.drain();
}

#[test]
fn retries_a_call_waiting_for_a_retry_at_once_when_the_bot_registers_again() {
    let mut config = webhook_config();
    // Retries a minute apart: only the bot's return can bring one sooner.
    config.webhook_retry_delays = vec![Duration::from_secs(60), Duration::from_secs(60)];
    let server = new_test_server(config);
    let receiver = new_receiver();
    let OwnedBot {
        mut owner,
        mut bot,
        token,
    } = owner_bot(&server);
    // The first verification has no endpoint_id yet: a bot that answers at
    // once answers the challenge a retry brings, a minute on; so this one
    // knows its endpoint_id before it registers.
    let path = "/comeback";
    let url = receiver.at(path);
    let down = Arc::new(Mutex::new(true));
    let responding = down.clone();
    receiver.respond(Box::new(move |_| {
        (
            if *responding.lock().unwrap() {
                503
            } else {
                202
            },
            Vec::new(),
            Vec::new(),
        )
    }));
    receiver.answer(Answer::Status(503));
    let result = res(
        &mut bot,
        "push_register",
        "register",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    let endpoint_id = result["endpoint_id"].as_str().unwrap().to_owned();
    receiver.knows(path, &endpoint_id);
    receiver.answer(Answer::Right);
    res(
        &mut bot,
        "push_register",
        "verify",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    wait_for(|| hook_state(&server, &bot.user_id, &url).is_some_and(|(s, _)| s == "on"));
    let bot_id = bot.user_id.clone();
    drop(bot);
    mention(&mut owner, &bot_id, "one");
    wait_for(|| receiver.calls(path).len() == 1);
    *down.lock().unwrap() = false;
    // The bot restarts and registers again: the call is retried now.
    let mut back = bot_connection(&server, &token);
    let again = res(
        &mut back,
        "push_register",
        "again",
        obj! {"kind" => "webhook", "url" => url.as_str()},
    );
    assert_eq!(
        again,
        obj! {"endpoint_id" => endpoint_id.as_str(), "state" => "on"}
    );
    wait_for(|| receiver.calls(path).len() == 2);
    let calls = receiver.calls(path);
    assert_eq!(calls[1].header("webhook-id"), calls[0].header("webhook-id"));
    assert_eq!(calls[1].params()["attempt"], Json::from(2i64));
}

#[test]
fn reports_a_webhook_stopped_after_calls_given_up_in_a_row_as_paused_until_it_registers_again() {
    let mut s = setup("/stopped", Object::new());
    s.receiver
        .respond(Box::new(|_| (404, Vec::new(), Vec::new())));
    let bot_id = s.bot_id.clone();
    let why = "delivery: HTTP 404 from the URL";
    {
        // Two short of the calls given up in a row that stop it.
        let mut st = s.server.app.lock();
        st.update_webhook_locked(&s.endpoint_id, &[], |h| {
            h.state = HookState::Failing;
            h.reason = Some(why.into());
            h.failures = limits::FAILING_AFTER - 2;
        });
    }
    mention(&mut s.owner, &bot_id, "warm");
    wait_for(|| s.failures() == limits::FAILING_AFTER - 1);
    mention(&mut s.owner, &bot_id, "last-straw");
    wait_for(|| s.failures() == limits::FAILING_AFTER);
    let calls = s.calls().len();
    mention(&mut s.owner, &bot_id, "not-called");
    s.quiet(calls);
    // Paused while server policy stops the deliveries, with why (§4.9.1);
    // registering again ends it: verified again, failing until that passes.
    let mut back = bot_connection(&s.server, &s.token);
    let params = obj! {"kind" => "webhook", "url" => s.url.as_str()};
    {
        let st = s.server.app.lock();
        let hook = &st.hooks.map[&push_key(&bot_id, &s.url)];
        assert_eq!(
            hook.result(),
            obj! {"endpoint_id" => s.endpoint_id.as_str(), "state" => "paused", "reason" => why}
        );
    }
    let result = res(&mut back, "push_register", "again", params);
    assert_eq!(
        result,
        obj! {"endpoint_id" => s.endpoint_id.as_str(), "state" => "failing", "reason" => why}
    );
    wait_for(|| s.state() == ("on".into(), None) && s.failures() == 0);
}

#[test]
fn skips_calls_past_the_allowance_counts_them_in_skipped_and_charges_verifications() {
    let mut s = setup("/spend", Object::new());
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "first");
    s.wait_calls(1);
    s.server
        .app
        .lock()
        .hooks
        .calls
        .spend(&bot_id, &rust_stdlib::time::now());
    for id in ["refused", "skipped-1", "skipped-2"] {
        mention(&mut s.owner, &bot_id, id);
    }
    s.quiet(1);
    // A verification is charged as a call: past the allowance, none is
    // sent.
    let challenges = s
        .receiver
        .hits()
        .iter()
        .filter(|h| h.is_verification())
        .count();
    let mut back = bot_connection(&s.server, &s.token);
    let other = s.receiver.at("/spend-other");
    let result = res(
        &mut back,
        "push_register",
        "other",
        obj! {"kind" => "webhook", "url" => other.as_str()},
    );
    assert_eq!(result["state"], Json::from("verifying"));
    wait_for(|| {
        hook_state(&s.server, &bot_id, &other)
            == Some((
                "failing".into(),
                Some("verification: the day's webhook calls are spent".into()),
            ))
    });
    assert_eq!(
        s.receiver
            .hits()
            .iter()
            .filter(|h| h.is_verification())
            .count(),
        challenges
    );
    res(
        &mut back,
        "push_unregister",
        "drop",
        obj! {"url" => other.as_str()},
    );
    drop(back);
    // The next day: the three calls left out are counted, and since is
    // left out.
    s.server.app.lock().hooks.calls = CallCounter::default();
    mention(&mut s.owner, &bot_id, "next-day");
    let params = s.wait_calls(2)[1].params();
    assert_eq!(params["skipped"], Json::from(3i64));
    assert!(!params.contains_key("since"));
}

/// A response that waits for each release, and answers with its status.
fn held() -> (Respond, std::sync::mpsc::Sender<u16>) {
    let (tx, rx) = channel::<u16>();
    let rx: Mutex<Channel<u16>> = Mutex::new(rx);
    (
        Box::new(move |_| {
            (
                rx.lock().unwrap().recv().unwrap_or(202),
                Vec::new(),
                Vec::new(),
            )
        }),
        tx,
    )
}

#[test]
fn counts_in_skipped_the_calls_that_records_past_the_20_waiting_would_have_taken() {
    let mut s = setup("/flood", Object::new());
    let (respond, release) = held();
    s.receiver.respond(respond);
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "in-flight");
    s.wait_calls(1);
    // 20 wait for the next call; the 3 past them would have taken one
    // more.
    for i in 0..limits::MESSAGES_PER_CALL + 3 {
        mention(&mut s.owner, &bot_id, &format!("burst-{i}"));
    }
    release.send(202).unwrap();
    let params = s.wait_calls(2)[1].params();
    release.send(202).unwrap();
    assert_eq!(
        params["messages"].as_list().len(),
        limits::MESSAGES_PER_CALL
    );
    assert_eq!(params["skipped"], Json::from(1i64));
    assert!(!params.contains_key("since"));
}

#[test]
fn calls_a_webhook_for_a_guests_mention_and_since_chains_through() {
    let mut s = setup("/guest", Object::new());
    let bot_id = s.bot_id.clone();
    let mut guest = dial_test_client(&s.server);
    let first = mention(&mut guest, &bot_id, "from a guest");
    let call = s.wait_calls(1)[0].params();
    assert_eq!(
        call["messages"].as_list()[0].as_object().unwrap()["message_id"],
        Json::from(first.as_str())
    );
    mention(&mut s.owner, &bot_id, "then the owner");
    let next = s.wait_calls(2)[1].params();
    assert_eq!(next["since"], call["last_log_id"]);
}

#[test]
fn calls_none_for_the_bots_own_messages_nor_for_a_webhook_paused() {
    let mut s = setup("/own", Object::new());
    let bot_id = s.bot_id.clone();
    let mut back = bot_connection(&s.server, &s.token);
    mention(&mut back, &bot_id, "talking to myself");
    s.quiet(0);
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| h.state = HookState::Paused);
    mention(&mut s.owner, &bot_id, "while paused");
    s.quiet(0);
    // Resumed, the next call leaves since out: a record that matched was
    // not sent.
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| h.state = HookState::On);
    mention(&mut s.owner, &bot_id, "back");
    let params = s.wait_calls(1)[0].params();
    assert!(!params.contains_key("since"));
}

#[test]
fn keeps_each_call_within_its_size_reply_to_bare_first_then_the_records_split() {
    let mut s = setup("/large", Object::new());
    let bot_id = s.bot_id.clone();
    let (respond, release) = held();
    s.receiver.respond(respond);
    mention(&mut s.owner, &bot_id, "in-flight");
    s.wait_calls(1);
    // Messages large enough that 20 of them, each with its reply_to
    // snapshot, are past CALL_BYTES.
    let text = "x".repeat(limits::CALL_BYTES / 16);
    let target = post(&mut s.owner, "general", obj! {"text" => text.as_str()});
    for i in 0..limits::MESSAGES_PER_CALL {
        let id = s.owner.next_id("big");
        res(
            &mut s.owner,
            "message",
            &id,
            obj! {"room_id" => "general", "reply_to" => obj! {"message_id" => target.as_str()},
            "body" => obj! {"text" => format!("{i} {text}"), "mentions" => vec![bot_id.clone()]}},
        );
    }
    release.send(202).unwrap();
    let calls = s.wait_calls(2);
    release.send(202).unwrap();
    let calls = {
        let _ = calls;
        s.wait_calls(3)
    };
    release.send(202).unwrap();
    let (a, b) = (calls[1].params(), calls[2].params());
    assert!(calls[1].body.len() <= limits::CALL_BYTES && calls[2].body.len() <= limits::CALL_BYTES);
    let count = |p: &Object| p["messages"].as_list().len();
    assert_eq!(count(&a) + count(&b), limits::MESSAGES_PER_CALL);
    // reply_to is bare in a call that was past its size, before splitting.
    let reply_to = a["messages"].as_list()[0].as_object().unwrap()["reply_to"]
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(reply_to.keys().collect::<Vec<_>>(), ["message_id"]);
    assert_eq!(b["since"], a["last_log_id"]);
}

#[test]
fn drops_what_waits_for_a_call_when_a_user_is_purged() {
    let mut s = setup_with("/purged", Object::new(), |config| {
        config.admin_token = admin_config().admin_token;
    });
    let (respond, release) = held();
    s.receiver.respond(respond);
    let bot_id = s.bot_id.clone();
    let mut guest = account(&s.server);
    mention(&mut guest, &bot_id, "in-flight");
    s.wait_calls(1);
    // What waits behind the call holds the purged account's message.
    mention(&mut guest, &bot_id, "waiting");
    let waiting = |s: &Setup| s.server.app.lock().hooks.queues[&s.endpoint_id].items.len();
    assert_eq!(waiting(&s), 1);
    let guest_id = guest.user_id.clone();
    drop(guest);
    let mut admin = admin(&s.server);
    private_reply(&mut admin, &format!("/purge {guest_id}"));
    assert_eq!(waiting(&s), 0);
    release.send(202).unwrap();
    s.quiet(1);
    // The next call leaves since out, as records were dropped.
    mention(&mut s.owner, &bot_id, "after");
    release.send(202).unwrap();
    let params = s.wait_calls(2)[1].params();
    assert!(!params.contains_key("since"));
    assert!(!String::from_utf8_lossy(&s.calls()[1].body).contains(&guest_id));
}

#[test]
fn calls_with_left_when_retention_removes_a_thread_the_bot_could_see() {
    let retention = Duration::from_hours(1);
    let mut s = setup_with("/expired-thread", Object::new(), |config| {
        config.retention = Some(retention);
    });
    let thread = res(
        &mut s.owner,
        "room_set",
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Short-lived"},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    post(&mut s.owner, &thread, obj! {"text" => "soon gone"});
    let later = post(&mut s.owner, "general", obj! {"text" => "stays"});
    let cutoff: i64 = s.server.app.lock().messages[&later].log_id;
    s.server
        .app
        .lock()
        .expire_history_locked(&rust_stdlib::time::unix_milli(
            cutoff + retention.milliseconds(),
        ));
    assert!(!s.server.app.lock().rooms.contains_key(&thread));
    let params = s.wait_calls(1)[0].params();
    assert_eq!(
        params["left"],
        Json::from(vec![Json::from(obj! {"room_id" => thread.as_str()})])
    );
}

#[test]
fn calls_for_a_public_thread_of_a_private_room_as_private_and_only_for_its_members() {
    let mut s = setup(
        "/openthread",
        obj! {"triggers" => strs(&["mentions", "private"])},
    );
    let bot_id = s.bot_id.clone();
    let private = super::webhook_reactions_test::private_room(&mut s.owner, &[]);
    let thread = super::webhook_reactions_test::open_thread(&mut s.owner, &private, "Open thread");
    let hidden = post(
        &mut s.owner,
        &thread,
        obj! {"text" => format!("@{bot_id} members only"), "mentions" => vec![bot_id.clone()]},
    );
    let public = mention(&mut s.owner, &bot_id, "public");
    let call = s.wait_calls(1)[0].clone();
    s.quiet(1);
    let body = String::from_utf8_lossy(&call.body);
    assert!(
        body.contains(&public) && !body.contains(&hidden) && !body.contains(&thread),
        "{body}"
    );
    // Once in the room, a message in its thread calls it for private.
    res(
        &mut s.owner,
        "room_join",
        "add-bot",
        obj! {"room_id" => private.as_str(), "user_id" => bot_id.as_str()},
    );
    s.wait_calls(2);
    let message_id = post(&mut s.owner, &thread, obj! {"text" => "ops only"});
    let call = s.wait_calls(3)[2].params();
    assert_eq!(
        call["matches"],
        Json::from(vec![Json::from(
            obj! {"message_id" => message_id.as_str(), "triggers" => strs(&["private", "joined"])}
        )])
    );
}

/// A reply stored under the earlier rule, between two private rooms whose
/// members were the same, names a message the bot can no longer see once
/// it leaves that message's room: its call carries the reply bare, never
/// the target. A deleted target is bare too, as Cloudflare's
/// webhooks.message gives none.
#[test]
fn sends_bare_a_reply_whose_target_the_bot_cannot_see_or_that_is_deleted() {
    let mut s = setup("/hidden", obj! {"triggers" => strs(&["mentions"])});
    let mut room = |name: &str| {
        let id = s.owner.next_id(name);
        res(&mut s.owner, "room_set", &id, obj! {"private" => true})["room_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (p1, p2) = (room("p1"), room("p2"));
    {
        let mut st = s.server.app.lock();
        assert!(st.join_locked(&s.bot_id, &p1) && st.join_locked(&s.bot_id, &p2));
    }
    let secret = post(&mut s.owner, &p2, obj! {"text" => "secret"});
    let gone = post(&mut s.owner, &p1, obj! {"text" => "gone"});
    let id = s.owner.next_id("delete");
    res(
        &mut s.owner,
        "message",
        &id,
        obj! {"room_id" => p1.as_str(), "message_id" => gone.as_str(), "deleted" => true},
    );
    let mut seeded = Vec::new();
    for target in [&secret, &gone] {
        let reply = post(&mut s.owner, &p1, obj! {"text" => "re"});
        let mut st = s.server.app.lock();
        let last = *st.messages[&reply].records.last().unwrap();
        let bot_id = s.bot_id.clone();
        st.records.get_mut(&last).unwrap().rewrite(|v| {
            v.insert(
                "reply_to".into(),
                obj! {"message_id" => target.as_str()}.into(),
            );
            let body = v.get_mut("body").and_then(Json::as_object_mut).unwrap();
            body.insert("mentions".into(), vec![bot_id.clone()].into());
        });
        if target == &secret {
            assert!(st.leave_locked(&s.bot_id, &p2));
        }
        st.webhook_for_message_locked(&reply);
        seeded.push(reply);
    }
    wait_for(|| {
        let shown: Vec<String> = s
            .calls()
            .iter()
            .flat_map(|c| {
                c.params()
                    .get("messages")
                    .map(|m| m.as_list().to_vec())
                    .unwrap_or_default()
            })
            .filter_map(|m| {
                m.as_object()?
                    .get("message_id")?
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        seeded.iter().all(|id| shown.contains(id))
    });
    for call in s.calls() {
        let text = String::from_utf8_lossy(&call.body).into_owned();
        assert!(
            !text.contains("secret"),
            "the target reached the bot: {text}"
        );
        for m in call
            .params()
            .get("messages")
            .map(Json::as_list)
            .unwrap_or(&[])
        {
            let m = m.as_object().unwrap();
            let id = m["message_id"].as_str().unwrap();
            if let Some(i) = seeded.iter().position(|s| s == id) {
                let target = [&secret, &gone][i];
                assert_eq!(
                    m["reply_to"],
                    Json::from(obj! {"message_id" => target.as_str()}),
                    "{id}"
                );
            }
        }
    }
}
