//! More of apron-server-cloudflare's webhook tests, from
//! test/webhook.integration.test.ts ("webhook calls", "call token rooms",
//! "kill switch", "webhook state in memory", "membership while a call is
//! out") and test/webhook-reactions.integration.test.ts ("rooms the bot may
//! not see").

use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use rust_stdlib::time;
use rust_stdlib_crypto::sha256;

use super::helpers::*;
use super::webhook_calls_test::{mention, post, res, setup, setup_with, Setup};
use super::webhook_frames_test::{error_calls, held_answer, line, post_line, posts_of};
use super::webhook_reactions_test::{
    filtered, ids, private_room, react, reactions_only, sets, thread,
};
use super::webhook_receiver::*;
use super::webhook_token_test::{call_token, token_peer};
use crate::obj;
use crate::server::bots::BOT_ROLE;
use crate::server::dedup::DedupEntry;
use crate::server::protocol::*;
use crate::server::webhook::limits;
use crate::server::webhooks::HookState;

fn away(s: &Setup) {
    let bot_id = s.bot_id.clone();
    wait_for(|| s.server.app.lock().users[&bot_id].clients.is_empty());
}

fn texts(s: &Setup) -> Vec<String> {
    s.calls()
        .iter()
        .flat_map(|c| {
            c.params()
                .get("messages")
                .map(|m| m.as_list().to_vec())
                .unwrap_or_default()
        })
        .map(|m| {
            m.as_object().unwrap()["body"].as_object().unwrap()["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn set_bot_role(s: &Setup, on: bool) {
    let mut st = s.server.app.lock();
    let u = st.users.get_mut(&s.bot_id).expect("bot exists");
    u.roles.retain(|r| r != BOT_ROLE);
    if on {
        u.roles.push(BOT_ROLE.to_owned());
    }
}

/// An account given the role bot, with no owner, whose webhook of path is
/// verified; its connection is closed.
fn role_bot_setup(path: &str) -> Setup {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let owner = account(&server);
    let mut bot = account(&server);
    server
        .app
        .lock()
        .users
        .get_mut(&bot.user_id)
        .unwrap()
        .roles
        .push(BOT_ROLE.to_owned());
    unlimit_push_registers(&server, &bot.user_id);
    let endpoint_id = registered(&server, &mut bot, &receiver, path, Object::new());
    let bot_id = bot.user_id.clone();
    drop(bot);
    let url = receiver.at(path);
    let s = Setup {
        server,
        receiver,
        owner,
        bot_id,
        token: String::new(),
        endpoint_id,
        url,
    };
    away(&s);
    s
}

#[test]
fn calls_while_the_bot_has_a_connection_open_one_signed_in_with_the_call_token_too_and_since_chains(
) {
    let mut s = setup("/present", Object::new());
    let bot_id = s.bot_id.clone();
    // Connected with its own token: the call is made all the same.
    let bot = bot_connection(&s.server, &s.token);
    mention(&mut s.owner, &bot_id, "connected");
    s.wait_calls(1);
    drop(bot);
    away(&s);
    mention(&mut s.owner, &bot_id, "away-1");
    s.wait_calls(2);
    let (back, _) = token_peer(&s, &call_token(&s));
    mention(&mut s.owner, &bot_id, "while-back");
    s.wait_calls(3);
    drop(back);
    away(&s);
    mention(&mut s.owner, &bot_id, "away-2");
    let calls: Vec<Object> = s.wait_calls(4).iter().map(Hit::params).collect();
    assert_eq!(
        texts(&s),
        ["connected", "away-1", "while-back", "away-2"].map(|id| format!("@{bot_id} {id}"))
    );
    assert!(!calls[0].contains_key("since"));
    for pair in calls.windows(2) {
        assert_eq!(pair[1]["since"], pair[0]["last_log_id"]);
    }
}

#[test]
fn runs_a_reaction_and_a_reply_for_each_of_a_full_calls_20_messages_from_one_answer() {
    let mut s = setup("/pairs", Object::new());
    let bot_id = s.bot_id.clone();
    // A slow answer to the first call, so the mentions after it come
    // together in one call.
    let (gate, held) = channel::<()>();
    let held = Mutex::new(Some(held));
    s.receiver.respond(Box::new(move |hit| {
        if !hit.is_call() {
            return (202, Vec::new(), Vec::new());
        }
        if let Some(rx) = held.lock().unwrap().take() {
            let _ = rx.recv();
        }
        let lines: Vec<String> = hit.params()["messages"]
            .as_list()
            .iter()
            .flat_map(|m| {
                let id = m.as_object().unwrap()["message_id"].as_str().unwrap().to_owned();
                [
                    line(
                        &format!("eyes-{id}"),
                        "reactions",
                        obj! {"room_id" => "general", "message_id" => id.as_str(), "emojis" => strings(&["👀"])},
                    ),
                    line(
                        &format!("reply-{id}"),
                        "message",
                        obj! {"room_id" => "general", "reply_to" => obj! {"message_id" => id.as_str()}, "body" => obj! {"text" => format!("on it: {id}")}},
                    ),
                ]
            })
            .collect();
        (200, Vec::new(), lines.join("\n").into_bytes())
    }));
    mention(&mut s.owner, &bot_id, "first");
    s.wait_calls(1);
    let asked: Vec<String> = (0..20)
        .map(|i| mention(&mut s.owner, &bot_id, &i.to_string()))
        .collect();
    gate.send(()).unwrap();
    let calls = s.wait_calls(2);
    assert_eq!(ids(&calls[1].params()["messages"], "message_id"), asked);
    // All 40 frames run: every message gets its reaction and its reply.
    let reacted = |s: &Setup| {
        let st = s.server.app.lock();
        st.messages
            .values()
            .filter(|m| m.reactions.contains_key(&bot_id))
            .count()
    };
    wait_for(|| posts_of(&s) == 21 && reacted(&s) == 21);
    assert!(error_calls(&s).is_empty());
}

#[test]
fn keeps_a_private_room_the_bot_is_not_in_out_of_what_waits_so_a_mention_behind_it_is_not_left_out()
{
    let mut s = setup("/outsider", Object::new());
    let (respond, release) = held_answer();
    s.receiver.respond(respond);
    let bot_id = s.bot_id.clone();
    let mut insiders = [account(&s.server), account(&s.server)];
    let insider_ids: Vec<String> = insiders.iter().map(|c| c.user_id.clone()).collect();
    let room = private_room(&mut s.owner, &[&insider_ids[0], &insider_ids[1]]);
    mention(&mut s.owner, &bot_id, "first");
    s.wait_calls(1);
    // More than the places that wait for the next call, in a private room
    // the bot may not see.
    for i in 0..=limits::MESSAGES_PER_CALL {
        let poster = &mut insiders[i % 2];
        post(poster, &room, obj! {"text" => format!("private-{i}")});
    }
    let behind = mention(&mut insiders[0], &bot_id, "behind");
    release.send((202, String::new())).unwrap();
    let calls: Vec<Object> = s.wait_calls(2).iter().map(Hit::params).collect();
    release.send((202, String::new())).unwrap();
    assert_eq!(ids(&calls[1]["messages"], "message_id"), [behind]);
    assert_eq!(calls[1]["since"], calls[0]["last_log_id"]);
    assert!(!calls[1].contains_key("skipped"), "{:?}", calls[1]);
}

#[test]
fn leaves_out_a_snapshot_whose_room_is_past_the_20_rooms_a_calls_token_names() {
    let mut s = setup("/cap", reactions_only());
    let (respond, release) = held_answer();
    s.receiver.respond(respond);
    let mut reactor = account(&s.server);
    let first = post(&mut s.owner, "general", obj! {"text" => "Held call"});
    // 20 threads with a message each, and a 21st the last message moves to.
    let threads: Vec<String> = (0..=20)
        .map(|i| thread(&mut s.owner, &format!("Cap {i}")))
        .collect();
    let messages: Vec<String> = threads[..20]
        .iter()
        .enumerate()
        .map(|(i, t)| post(&mut s.owner, t, obj! {"text" => format!("Cap message {i}")}))
        .collect();
    react(&mut reactor, &first, &["👍"]);
    s.wait_calls(1);
    for m in &messages {
        react(&mut reactor, m, &["🐛"]);
    }
    res(
        &mut s.owner,
        "message",
        "move",
        obj! {"message_id" => messages[19].as_str(), "room_id" => threads[20].as_str(), "body" => obj! {"text" => "Cap message 19"}},
    );
    release.send((202, String::new())).unwrap();
    let call = s.wait_calls(2)[1].params();
    release.send((202, String::new())).unwrap();
    // Every set, in its 20 rooms; the moved message's snapshot would be a
    // 21st: left out.
    assert_eq!(ids(&call["reactions"], "message_id"), messages);
    let mut rooms = ids(&call["rooms"], "room_id");
    rooms.sort();
    let mut want = threads[..20].to_vec();
    want.sort();
    assert_eq!(rooms, want);
    assert_eq!(ids(&call["messages"], "message_id"), messages[..19]);
}

#[test]
fn calls_as_without_all_public_rooms_once_the_account_no_longer_holds_the_role_bot() {
    let mut s = setup(
        "/role",
        filtered(obj! {"emojis" => strings(&["🔥"]), "all_public_rooms" => true}),
    );
    let mut reactor = account(&s.server);
    // The bot leaves general and joins one of its threads: general is
    // public but not joined.
    let joined = thread(&mut s.owner, "Joined thread");
    let mut bot = bot_connection(&s.server, &s.token);
    res(
        &mut bot,
        "room_leave",
        "leave",
        obj! {"room_id" => "general"},
    );
    res(
        &mut bot,
        "room_join",
        "join",
        obj! {"room_id" => joined.as_str()},
    );
    drop(bot);
    away(&s);
    let message_ids = |s: &Setup| sets(s).into_iter().map(|(id, _)| id).collect::<Vec<_>>();
    // A bot: every public room's 🔥.
    let before = post(&mut s.owner, "general", obj! {"text" => "Before"});
    react(&mut reactor, &before, &["🔥"]);
    wait_for(|| message_ids(&s).len() == 1);
    // No longer holding the role (an owner's bot is still a bot here):
    // only the rooms it joined.
    set_bot_role(&s, false);
    let in_general = post(&mut s.owner, "general", obj! {"text" => "In general"});
    let in_thread = post(&mut s.owner, &joined, obj! {"text" => "In the thread"});
    react(&mut reactor, &in_general, &["🔥"]);
    react(&mut reactor, &in_thread, &["🔥"]);
    wait_for(|| message_ids(&s).len() >= 2);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(message_ids(&s), [before, in_thread]);
}

#[test]
fn does_not_write_back_a_count_of_calls_given_up_that_a_verification_reset_while_a_call_was_out() {
    let mut s = setup_with("/reset", Object::new(), |config| {
        config.webhook_retry_delays = Vec::new();
    });
    let (respond, release) = held_answer();
    s.receiver.respond(respond);
    let bot_id = s.bot_id.clone();
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| {
            h.state = HookState::Failing;
            h.reason = Some("delivery: HTTP 503 from the URL".into());
            h.failures = 3;
        });
    mention(&mut s.owner, &bot_id, "three");
    s.wait_calls(1);
    s.server.app.lock().verify_webhook_locked(&s.endpoint_id);
    wait_for(|| s.state().0 == "on");
    assert_eq!(s.failures(), 0);
    release.send((503, String::new())).unwrap();
    wait_for(|| s.state().0 == "failing");
    assert_eq!(
        (s.state().1, s.failures()),
        (Some("delivery: HTTP 503 from the URL".to_owned()), 1)
    );
}

#[test]
fn leaves_since_out_of_the_next_call_after_records_dropped_while_the_account_was_no_bot() {
    let mut s = role_bot_setup("/unbotted");
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "one");
    mention(&mut s.owner, &bot_id, "two");
    wait_for(|| texts(&s).len() == 2);
    set_bot_role(&s, false);
    mention(&mut s.owner, &bot_id, "dropped");
    std::thread::sleep(std::time::Duration::from_millis(200));
    let before = s.calls().len();
    set_bot_role(&s, true);
    mention(&mut s.owner, &bot_id, "after");
    let last = s.wait_calls(before + 1)[before].params();
    assert_eq!(ids(&last["messages"], "message_id").len(), 1);
    assert_eq!(texts(&s).last().unwrap(), &format!("@{bot_id} after"));
    assert!(!last.contains_key("since"), "{last:?}");
}

#[test]
fn an_answers_frames_act_in_the_rooms_of_the_calls_messages_such_as_a_thread_the_bot_never_joined()
{
    let mut s = setup("/thread", Object::new());
    let bot_id = s.bot_id.clone();
    let asked_in = thread(&mut s.owner, "Asked here");
    let elsewhere = thread(&mut s.owner, "Not in the call");
    assert!(!s.server.app.lock().users[&bot_id]
        .joined
        .contains(&asked_in));
    {
        let elsewhere = elsewhere.clone();
        s.receiver.respond(Box::new(move |hit| {
            if !hit.is_call() {
                return (202, Vec::new(), Vec::new());
            }
            let message = hit.params()["messages"].as_list()[0].as_object().unwrap().clone();
            let (id, room) = (
                message["message_id"].as_str().unwrap().to_owned(),
                message["room_id"].as_str().unwrap().to_owned(),
            );
            let lines = [
                line(
                    &format!("seen-{id}"),
                    "reactions",
                    obj! {"room_id" => room.as_str(), "message_id" => id.as_str(), "emojis" => strings(&["👀"])},
                ),
                line(
                    &format!("answer-{id}"),
                    "message",
                    obj! {"room_id" => room.as_str(), "reply_to" => obj! {"message_id" => id.as_str()}, "body" => obj! {"text" => "answered in the thread"}},
                ),
                line(
                    &format!("stray-{id}"),
                    "message",
                    obj! {"room_id" => elsewhere.as_str(), "body" => obj! {"text" => "stray"}},
                ),
            ];
            (200, Vec::new(), lines.join("\n").into_bytes())
        }));
    }
    let asked = post(
        &mut s.owner,
        &asked_in,
        obj! {"text" => format!("@{bot_id} help?"), "mentions" => vec![bot_id.clone()]},
    );
    s.wait_calls(1);
    wait_for(|| {
        let st = s.server.app.lock();
        let answered = st
            .messages
            .values()
            .any(|m| m.owner == bot_id && m.room_id == asked_in);
        answered && st.messages[&asked].reactions.contains_key(&bot_id)
    });
    // The room the call did not carry is refused, and reported.
    wait_for(|| error_calls(&s).len() == 1);
    let stray: Json = obj! {"id" => format!("stray-{asked}"), "error" => obj! {"code" => CODE_DENIED, "message" => "message: a webhook token acts only in the bot's rooms and the rooms its call listed"}}.into();
    assert_eq!(error_calls(&s)[0].params()["errors"].as_list(), [stray]);
    let st = s.server.app.lock();
    assert!(!st.messages.values().any(|m| m.room_id == elsewhere));
}

#[test]
fn runs_none_of_an_answers_frames_left_once_the_webhook_is_paused_while_they_run() {
    let s = setup("/midpause", Object::new());
    let first = post_line("first", "first");
    // A request of the bot's still in flight with the same id and params:
    // the answer's first line waits for it (§1.2), and the webhook is
    // paused meanwhile.
    let (req, _) = parse_request(first.as_bytes(), &s.server.app.config.frame);
    let entry = Arc::new(DedupEntry::new(sha256::sum256(
        request_fingerprint(&req).as_bytes(),
    )));
    s.server
        .app
        .lock()
        .users
        .get_mut(&s.bot_id)
        .unwrap()
        .dedup
        .put("first", entry.clone());
    let hook = s
        .server
        .app
        .lock()
        .hooks
        .by_endpoint(&s.endpoint_id)
        .unwrap()
        .1
        .clone();
    let server = s.server.app.clone();
    let lines = [first, post_line("second", "second")].join("\n");
    let running = std::thread::spawn(move || {
        let expires = time::now().unix_milli() + 60_000;
        server.run_webhook_frames(&hook, lines.as_bytes(), expires, &[], 1);
    });
    std::thread::sleep(std::time::Duration::from_millis(150));
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| {
            h.state = HookState::Paused;
        });
    entry.finish(Ok(obj! {"message_id" => "1"}.into()));
    running.join().unwrap();
    assert_eq!(posts_of(&s), 0);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(error_calls(&s).is_empty());
}
