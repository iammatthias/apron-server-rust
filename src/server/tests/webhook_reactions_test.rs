//! Trigger `reactions` and ext:push_filters (§4.9.4), from
//! apron-server-cloudflare's test/webhook-reactions.integration.test.ts.

use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use super::helpers::*;
use super::persist_test::start_with;
use super::webhook_calls_test::{post, res, setup, Setup};
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::push_key;
use crate::store::{self, Store};

pub(super) fn reactions_only() -> Object {
    obj! {"triggers" => strings(&["reactions"])}
}

pub(super) fn filtered(reactions: Object) -> Object {
    obj! {"triggers" => strings(&["reactions"]), "ext" => obj! {"push_filters" => obj! {"reactions" => reactions}}}
}

pub(super) fn react(c: &mut TestClient, message_id: &str, emojis: &[&str]) {
    let id = c.next_id("react");
    res(
        c,
        "reactions",
        &id,
        obj! {"message_id" => message_id, "emojis" => strings(emojis)},
    );
}

pub(super) fn thread(c: &mut TestClient, title: &str) -> String {
    let id = c.next_id("thread");
    res(
        c,
        "room_set",
        &id,
        obj! {"parent_room_id" => "general", "title" => title},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub(super) fn private_room(c: &mut TestClient, members: &[&str]) -> String {
    let id = c.next_id("private");
    let room_id = res(c, "room_set", &id, obj! {"private" => true})["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for member in members {
        let id = c.next_id("add");
        res(
            c,
            "room_join",
            &id,
            obj! {"room_id" => room_id.as_str(), "user_id" => *member},
        );
    }
    room_id
}

/// The reaction sets the calls carried, as (message_id, emojis).
pub(super) fn sets(s: &Setup) -> Vec<(String, Json)> {
    s.calls()
        .iter()
        .flat_map(|call| {
            call.params()
                .get("reactions")
                .map(|r| r.as_list().to_vec())
                .unwrap_or_default()
        })
        .map(|set| {
            let set = set.as_object().unwrap().clone();
            let emojis = set["reactions"].as_list()[0].as_object().unwrap()["emojis"].clone();
            (set["message_id"].as_str().unwrap().to_owned(), emojis)
        })
        .collect()
}

pub(super) fn ids(list: &Json, key: &str) -> Vec<String> {
    list.as_list()
        .iter()
        .map(|item| item.as_object().unwrap()[key].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn refuses_filters_it_does_not_apply_and_all_public_rooms_without_emojis() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let OwnedBot { token, bot, .. } = owner_bot(&server);
    let url = receiver.at("/filters");
    let cases: Vec<(&str, Object, i64)> = vec![
        (
            "an unknown trigger",
            obj! {"ext:x" => Object::new()},
            CODE_INVALID_PARAMS,
        ),
        (
            "a trigger with no filters here",
            obj! {"mentions" => obj! {"emojis" => strings(&["🐛"])}},
            CODE_INVALID_PARAMS,
        ),
        (
            "an unknown filter",
            obj! {"reactions" => obj! {"since" => "1"}},
            CODE_INVALID_PARAMS,
        ),
        (
            "emojis that is not a list",
            obj! {"reactions" => obj! {"emojis" => "🐛"}},
            CODE_INVALID_PARAMS,
        ),
        (
            "all_public_rooms that is not a boolean",
            obj! {"reactions" => obj! {"all_public_rooms" => 1i64}},
            CODE_INVALID_PARAMS,
        ),
        (
            "an empty emojis",
            obj! {"reactions" => obj! {"emojis" => strings(&[])}},
            CODE_INVALID_PARAMS,
        ),
        (
            "too many emojis",
            obj! {"reactions" => obj! {"emojis" => (0..17).map(|i| Json::from(format!(":e{i}:"))).collect::<Vec<_>>()}},
            CODE_DENIED,
        ),
    ];
    // Two bad requests a connection, below the repeated-violation close.
    for pair in cases.chunks(2) {
        let mut c = bot_connection(&server, &token);
        for (label, filters, code) in pair {
            let params = obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["reactions"]), "ext" => obj! {"push_filters" => filters.clone()}};
            let id = c.next_id("bad");
            let frame = reply(&mut c, "push_register", &id, params);
            assert_eq!(error_code(&frame), Some(*code), "{label}: {frame:?}");
        }
    }
    let mut c = bot_connection(&server, &token);
    let needs = "ext.push_filters.reactions needs the trigger reactions in triggers";
    for (label, params) in [
        (
            "listed",
            obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["mentions"]), "ext" => obj! {"push_filters" => obj! {"reactions" => obj! {"emojis" => strings(&["🐛"])}}}},
        ),
        // An empty filter of a trigger the registration lacks, by default.
        (
            "default",
            obj! {"kind" => "webhook", "url" => url.as_str(), "ext" => obj! {"push_filters" => obj! {"reactions" => Object::new()}}},
        ),
    ] {
        let id = c.next_id(label);
        let frame = reply(&mut c, "push_register", &id, params);
        assert_eq!(
            error_message(&frame),
            Some(needs.to_owned()),
            "{label}: {frame:?}"
        );
    }
    let mut c = bot_connection(&server, &token);
    let id = c.next_id("unfiltered");
    let frame = reply(
        &mut c,
        "push_register",
        &id,
        obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["reactions"]), "ext" => obj! {"push_filters" => obj! {"reactions" => obj! {"all_public_rooms" => true}}}},
    );
    assert_eq!(
        error_message(&frame),
        Some("ext.push_filters.reactions.all_public_rooms is allowed here only with ext.push_filters.reactions.emojis or emojis_on_mine".to_owned())
    );
    // Nothing was registered.
    assert!(hook_state(&server, &bot.user_id, &url).is_none());
    drop(c);
    // With the trigger, an empty reactions is no filter; an ext that is not
    // an object holds none.
    let mut c = bot_connection(&server, &token);
    for ext in [
        Json::from(obj! {"push_filters" => obj! {"reactions" => Object::new()}}),
        Json::from("push_filters"),
        Json::Null,
    ] {
        let id = c.next_id("ext");
        c.result(
            "push_register",
            &id,
            obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["reactions"]), "ext" => ext},
        );
        assert!(server.app.lock().hooks.map[&push_key(&bot.user_id, &url)]
            .filters
            .is_none());
    }
}

fn error_message(frame: &Object) -> Option<String> {
    frame
        .get("error")?
        .as_object()?
        .get("message")?
        .as_str()
        .map(str::to_owned)
}

#[test]
fn keeps_the_filters_through_a_restart_and_replaces_them_when_registered_again() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-webhook-filters-");
    let receiver = new_receiver();
    let configure = |config: &mut crate::server::config::Config| {
        let webhook = webhook_config();
        config.allow_insecure_push = true;
        config.webhook_keys = webhook.webhook_keys;
    };
    let mut server = start_with(kept.clone(), &format!("{dir}/a"), configure);
    let OwnedBot { mut bot, token, .. } = owner_bot(&server);
    let path = "/keep";
    let url = receiver.at(path);
    registered(
        &server,
        &mut bot,
        &receiver,
        path,
        filtered(
            obj! {"emojis" => strings(&["🐛", "❤"]), "emojis_on_mine" => strings(&["👍"]), "all_public_rooms" => true},
        ),
    );
    let bot_id = bot.user_id.clone();
    let filters = |server: &TestServer| {
        server.app.lock().hooks.map[&push_key(&bot_id, &url)]
            .filters
            .clone()
    };
    // Kept as a reaction set keeps an emoji: fully qualified.
    let want = filters(&server).expect("filters");
    assert_eq!(
        want.emojis.as_deref(),
        Some(["🐛".to_owned(), "❤️".to_owned()].as_slice())
    );
    drop(bot);
    server.stop();
    let server = start_with(kept, &format!("{dir}/b"), configure);
    assert_eq!(filters(&server), Some(want));
    let mut again = bot_connection(&server, &token);
    let result = again.result(
        "push_register",
        "replace",
        obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["reactions"]), "ext" => obj! {"push_filters" => obj! {"reactions" => obj! {"emojis" => strings(&["👍"])}}}},
    );
    assert!(result.contains_key("endpoint_id"));
    assert_eq!(
        filters(&server).and_then(|f| f.emojis),
        Some(vec!["👍".to_owned()])
    );
    again.result(
        "push_register",
        "clear",
        obj! {"kind" => "webhook", "url" => url.as_str(), "triggers" => strings(&["reactions"])},
    );
    assert!(filters(&server).is_none());
}

#[test]
fn calls_for_another_users_reaction_set_with_the_messages_current_snapshot_but_not_for_the_bots_own(
) {
    let mut s = setup("/reactions", reactions_only());
    let mut carol = account(&s.server);
    let owner_id = s.owner.user_id.clone();
    let bot_id = s.bot_id.clone();
    let message_id = post(
        &mut s.owner,
        "general",
        obj! {"text" => "The deploy button does nothing in Safari."},
    );
    // The bot's own reaction matches no trigger.
    let mut bot = bot_connection(&s.server, &s.token);
    react(&mut bot, &message_id, &["👀"]);
    drop(bot);
    wait_for(|| s.server.app.lock().users[&bot_id].clients.is_empty());
    // Edited before Carol reacts: the call carries it as it is now.
    res(
        &mut s.owner,
        "message",
        "edit",
        obj! {"message_id" => message_id.as_str(), "body" => obj! {"text" => "The deploy button does nothing in Safari 18."}},
    );
    react(&mut carol, &message_id, &["👍", "🐛"]);
    let call = s.wait_calls(1)[0].params();
    let set = call["reactions"].as_list()[0].as_object().unwrap().clone();
    assert_eq!(set["message_id"], Json::from(message_id.as_str()));
    assert_eq!(set["room_id"], Json::from("general"));
    let reaction = set["reactions"].as_list()[0].as_object().unwrap();
    assert_eq!(reaction["emojis"], strings(&["👍", "🐛"]));
    assert_eq!(
        reaction["from"].as_object().unwrap()["user_id"],
        Json::from(carol.user_id.as_str())
    );
    // Only the set called: it alone bounds the call, and no `matches`.
    assert_eq!(call["first_log_id"], set["log_id"]);
    assert_eq!(call["last_log_id"], set["log_id"]);
    assert!(!call.contains_key("matches"));
    let snapshot = call["messages"].as_list()[0].as_object().unwrap();
    assert_eq!(snapshot["message_id"], Json::from(message_id.as_str()));
    assert_eq!(
        snapshot["body"].as_object().unwrap()["text"],
        Json::from("The deploy button does nothing in Safari 18.")
    );
    let mut users = ids(&call["users"], "user_id");
    users.sort();
    let mut want = vec![carol.user_id.clone(), owner_id];
    want.sort();
    assert_eq!(users, want);
    assert!(!String::from_utf8_lossy(&s.calls()[0].body).contains("👀"));

    // A removal is a set too, and the next call says where this one ended.
    react(&mut carol, &message_id, &[]);
    let removal = s.wait_calls(2)[1].params();
    assert_eq!(removal["since"], set["log_id"]);
    assert_eq!(sets(&s)[1], (message_id, strings(&[])));
}

#[test]
fn calls_for_emojis_on_mine_only_on_the_bots_own_message_and_for_emojis_on_any() {
    let mut s = setup(
        "/mine",
        filtered(
            obj! {"emojis" => strings(&["📣"]), "emojis_on_mine" => strings(&["👍", "👎"]), "all_public_rooms" => true},
        ),
    );
    let mut carol = account(&s.server);
    let theirs = post(&mut s.owner, "general", obj! {"text" => "Ship it"});
    let mut bot = bot_connection(&s.server, &s.token);
    let mine = post(&mut bot, "general", obj! {"text" => "May I publish this?"});
    drop(bot);
    react(&mut carol, &theirs, &["👍"]);
    react(&mut carol, &mine, &["🎉"]);
    react(&mut carol, &theirs, &["👍", "📣"]);
    react(&mut carol, &mine, &["🎉", "👍"]);
    react(&mut carol, &mine, &["👎"]);
    wait_for(|| sets(&s).len() == 3);
    assert_eq!(
        sets(&s),
        [
            (theirs, strings(&["👍", "📣"])),
            (mine.clone(), strings(&["🎉", "👍"])),
            (mine, strings(&["👎"])),
        ]
    );
}

#[test]
fn calls_a_thin_webhook_with_only_the_room_of_the_reaction_set() {
    let mut params = reactions_only();
    params.insert("mode".into(), "thin".into());
    let mut s = setup("/thin-reactions", params);
    let mut reactor = account(&s.server);
    let message_id = post(&mut s.owner, "general", obj! {"text" => "Thin"});
    react(&mut reactor, &message_id, &["🎉"]);
    let call = s.wait_calls(1)[0].params();
    let keys: Vec<&String> = call.keys().collect();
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
    assert_eq!(ids(&call["rooms"], "room_id"), ["general"]);
}

#[test]
fn with_an_emojis_filter_calls_only_for_a_change_of_one_of_them_compared_without_fe0f() {
    let mut s = setup("/bugs", filtered(obj! {"emojis" => strings(&["🐛", "❤"])}));
    let mut reactor = account(&s.server);
    let m = post(&mut s.owner, "general", obj! {"text" => "Crash on save"});
    react(&mut reactor, &m, &["👍"]);
    react(&mut reactor, &m, &["👍", "🐛"]);
    wait_for(|| sets(&s).len() == 1);
    react(&mut reactor, &m, &["🐛"]);
    react(&mut reactor, &m, &["🐛", "👀"]);
    react(&mut reactor, &m, &["👀"]);
    wait_for(|| sets(&s).len() == 2);
    // ❤ with U+FE0F is the filter's ❤; without it again is no change.
    react(&mut reactor, &m, &["👀", "❤\u{FE0F}"]);
    wait_for(|| sets(&s).len() == 3);
    react(&mut reactor, &m, &["👀", "❤"]);
    react(&mut reactor, &m, &["❤"]);
    react(&mut reactor, &m, &[]);
    wait_for(|| sets(&s).len() == 4);
    let emojis: Vec<Json> = sets(&s).into_iter().map(|(_, e)| e).collect();
    assert_eq!(
        emojis,
        [
            strings(&["👍", "🐛"]),
            strings(&["👀"]),
            strings(&["👀", "❤️"]),
            strings(&[])
        ]
    );
    for call in s.calls() {
        assert_eq!(ids(&call.params()["messages"], "message_id"), [m.as_str()]);
    }
}

#[test]
fn calls_for_public_rooms_not_joined_only_with_all_public_rooms_and_never_for_a_private_room_it_is_not_in(
) {
    let mut joined = setup("/joined", reactions_only());
    let server = &joined.server;
    let OwnedBot {
        owner: other,
        bot: mut public_bot,
        ..
    } = owner_bot(server);
    let public_path = "/public";
    registered(
        server,
        &mut public_bot,
        &joined.receiver,
        public_path,
        filtered(obj! {"emojis" => strings(&["🔥", "🧵", "🔒", "✅"]), "all_public_rooms" => true}),
    );
    drop(other);
    let public_calls = |s: &Setup| s.receiver.calls(public_path);
    let public_sets = |s: &Setup| -> Vec<(String, String)> {
        public_calls(s)
            .iter()
            .flat_map(|c| {
                c.params()
                    .get("reactions")
                    .map(|r| r.as_list().to_vec())
                    .unwrap_or_default()
            })
            .map(|set| {
                let set = set.as_object().unwrap().clone();
                (
                    set["message_id"].as_str().unwrap().to_owned(),
                    set["room_id"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    // Both bots leave general.
    res(
        &mut public_bot,
        "room_leave",
        "leave",
        obj! {"room_id" => "general"},
    );
    drop(public_bot);
    let mut bot = bot_connection(server, &joined.token);
    res(
        &mut bot,
        "room_leave",
        "leave",
        obj! {"room_id" => "general"},
    );
    drop(bot);
    // Their own leaves called them.
    joined.wait_calls(1);
    wait_for(|| public_calls(&joined).len() == 1);
    let mut reactor = account(server);
    let reactor_id = reactor.user_id.clone();
    let message = post(&mut joined.owner, "general", obj! {"text" => "Public news"});
    let thread_id = thread(&mut joined.owner, "Public thread");
    let in_thread = post(
        &mut joined.owner,
        &thread_id,
        obj! {"text" => "In a thread"},
    );
    let private = private_room(&mut joined.owner, &[&reactor_id]);
    let hidden = post(&mut joined.owner, &private, obj! {"text" => "Private"});
    react(&mut reactor, &message, &["🔥"]);
    react(&mut reactor, &in_thread, &["🧵"]);
    react(&mut reactor, &hidden, &["🔒"]);
    wait_for(|| public_sets(&joined).len() == 2);
    assert_eq!(
        public_sets(&joined),
        [(message, "general".to_owned()), (in_thread, thread_id)]
    );
    // The other hears of none: its next call, for being added to the
    // private room, carries no set.
    let joined_id = joined.bot_id.clone();
    res(
        &mut joined.owner,
        "room_join",
        "add-bot",
        obj! {"room_id" => private.as_str(), "user_id" => joined_id.as_str()},
    );
    joined.wait_calls(2);
    assert!(sets(&joined).is_empty());
    // Now a member, it hears of the private room's sets.
    react(&mut reactor, &hidden, &["🔒", "✅"]);
    wait_for(|| sets(&joined).len() == 1);
    assert_eq!(sets(&joined)[0].0, hidden);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(public_sets(&joined)
        .iter()
        .all(|(_, room)| *room != private));
}

#[test]
fn lists_a_moved_messages_room_in_rooms_and_lets_the_token_act_there() {
    let mut s = setup("/moved", reactions_only());
    let mut carol = account(&s.server);
    let (gate, held) = channel::<()>();
    let held = Mutex::new(Some(held));
    let thread_id = Arc::new(Mutex::new(String::new()));
    let moved_id = Arc::new(Mutex::new(String::new()));
    {
        let (thread_id, moved_id) = (thread_id.clone(), moved_id.clone());
        s.receiver.respond(Box::new(move |hit| {
            if let Some(rx) = held.lock().unwrap().take() {
                let _ = rx.recv();
                return (202, Vec::new(), Vec::new());
            }
            let params = hit.params();
            let about_moved = params
                .get("reactions")
                .is_some_and(|r| r.as_list()[0].as_object().unwrap()["message_id"] == Json::from(moved_id.lock().unwrap().as_str()));
            if !about_moved {
                return (202, Vec::new(), Vec::new());
            }
            let frame = obj! {"id" => "seen", "method" => "message", "params" => obj! {"room_id" => thread_id.lock().unwrap().as_str(), "body" => obj! {"text" => "Seen in the thread"}}};
            (200, Vec::new(), encode_json(&frame).unwrap())
        }));
    }
    let first = post(&mut s.owner, "general", obj! {"text" => "Held call"});
    let moved = post(
        &mut s.owner,
        "general",
        obj! {"text" => "Moves to a thread"},
    );
    *moved_id.lock().unwrap() = moved.clone();
    let thread = thread(&mut s.owner, "Moved here");
    *thread_id.lock().unwrap() = thread.clone();
    react(&mut carol, &first, &["👍"]);
    s.wait_calls(1);
    react(&mut carol, &moved, &["🐛"]);
    // The message moves before that call: its snapshot is in the thread,
    // its set in general.
    res(
        &mut s.owner,
        "message",
        "move",
        obj! {"message_id" => moved.as_str(), "room_id" => thread.as_str(), "body" => obj! {"text" => "Moves to a thread"}},
    );
    gate.send(()).unwrap();
    let call = s.wait_calls(2)[1].params();
    let set = call["reactions"].as_list()[0].as_object().unwrap().clone();
    assert_eq!(
        (set["message_id"].clone(), set["room_id"].clone()),
        (Json::from(moved.as_str()), Json::from("general"))
    );
    let snapshot = call["messages"].as_list()[0].as_object().unwrap().clone();
    assert_eq!(snapshot["room_id"], Json::from(thread.as_str()));
    assert_eq!(snapshot["prev_room_id"], Json::from("general"));
    let mut rooms = ids(&call["rooms"], "room_id");
    rooms.sort();
    let mut want = vec!["general".to_owned(), thread.clone()];
    want.sort();
    assert_eq!(rooms, want);
    assert_eq!(call["first_log_id"], set["log_id"]);
    assert_eq!(call["last_log_id"], set["log_id"]);
    // The answer posted in the thread, which only the token named.
    wait_for(|| {
        let st = s.server.app.lock();
        st.messages
            .values()
            .any(|m| m.owner == s.bot_id && m.room_id == thread)
    });
}

#[test]
fn drops_a_set_that_waited_in_a_private_room_the_bot_was_removed_from_before_the_call() {
    let mut s = setup("/privleft", reactions_only());
    let mut carol = account(&s.server);
    let carol_id = carol.user_id.clone();
    let bot_id = s.bot_id.clone();
    let private = private_room(&mut s.owner, &[&carol_id, &bot_id]);
    // The bot's join calls it.
    s.wait_calls(1);
    let first = post(&mut s.owner, "general", obj! {"text" => "Held call"});
    let hidden = post(&mut s.owner, &private, obj! {"text" => "Private"});
    let (gate, held) = channel::<()>();
    let held = Mutex::new(Some(held));
    s.receiver.respond(Box::new(move |_| {
        if let Some(rx) = held.lock().unwrap().take() {
            let _ = rx.recv();
        }
        (202, Vec::new(), Vec::new())
    }));
    react(&mut carol, &first, &["👍"]);
    s.wait_calls(2);
    // Still a member: the set waits for the next call. Then the owner
    // removes the bot.
    react(&mut carol, &hidden, &["🔒"]);
    res(
        &mut s.owner,
        "room_leave",
        "remove-bot",
        obj! {"room_id" => private.as_str(), "user_id" => bot_id.as_str()},
    );
    gate.send(()).unwrap();
    let call = s.wait_calls(3)[2].params();
    assert!(!call.contains_key("reactions"), "{call:?}");
    assert!(!String::from_utf8_lossy(&s.calls()[2].body).contains(&hidden));
    assert_eq!(ids(&call["memberships"], "room_id"), [private.as_str()]);
}

#[test]
fn offers_the_trigger_reactions_to_webhooks_only_and_refuses_filters_for_webpush() {
    let server = super::push_test::push_test_server();
    let (c, server_frame) = dial_raw(&server);
    let push = server_frame["params"].as_object().unwrap()["push"]
        .as_object()
        .unwrap()
        .clone();
    let triggers = |kind: &str| push[kind].as_object().unwrap()["triggers"].clone();
    // No `records`, which is ext:remote's (docs/DEVIATIONS.md).
    assert_eq!(
        triggers("webhook"),
        strings(&["mentions", "replies", "private", "joined", "reactions"])
    );
    assert!(!triggers("webpush")
        .as_list()
        .contains(&Json::from("reactions")));
    drop(c);
    let mut person = super::push_test::push_client(&server);
    let url = |n: u32| format!("https://push.example.net/w/{n}");
    let mut params = super::push_test::web_push_params(&url(1));
    params.insert("triggers".into(), strings(&["reactions"]));
    let frame = reply(&mut person, "push_register", "only-reactions", params);
    assert_eq!(error_code(&frame), Some(CODE_INVALID_PARAMS), "{frame:?}");
    for (id, reactions) in [
        ("filtered", obj! {"emojis" => strings(&["🐛"])}),
        // Even with no filter in it.
        ("empty", Object::new()),
    ] {
        // A fresh connection each, below the repeated-violation close.
        drop(person);
        person = super::push_test::push_client(&server);
        let mut params = super::push_test::web_push_params(&url(2));
        params.insert("triggers".into(), strings(&["mentions"]));
        params.insert(
            "ext".into(),
            obj! {"push_filters" => obj! {"reactions" => reactions}}.into(),
        );
        let frame = reply(&mut person, "push_register", id, params);
        let error = frame["error"].as_object().unwrap();
        assert_eq!(
            error["message"],
            Json::from(
                "ext.push_filters.reactions is not a filter that this server applies to webpush"
            ),
            "{id}"
        );
    }
    // An `ext` that is not an object holds no filter: ignored.
    for (n, ext) in [
        Json::from("not an object"),
        strings(&["push_filters"]),
        Json::from(1i64),
        Json::Null,
    ]
    .into_iter()
    .enumerate()
    {
        let mut params = super::push_test::web_push_params(&url(10 + n as u32));
        params.insert("triggers".into(), strings(&["mentions"]));
        params.insert("ext".into(), ext);
        person.result("push_register", &format!("ext-{n}"), params);
    }
}

/// A thread of `parent` made with `private: false`: still seen only by the
/// parent's members.
pub(super) fn open_thread(c: &mut TestClient, parent: &str, title: &str) -> String {
    let id = c.next_id("thread");
    res(
        c,
        "room_set",
        &id,
        obj! {"parent_room_id" => parent, "title" => title, "private" => false},
    )["room_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn calls_for_a_public_thread_of_a_private_room_only_once_the_bot_is_in_the_room() {
    let mut s = setup(
        "/openthread",
        filtered(obj! {"emojis" => strings(&["👍"]), "all_public_rooms" => true}),
    );
    let mut carol = account(&s.server);
    let carol_id = carol.user_id.clone();
    let private = private_room(&mut s.owner, &[&carol_id]);
    let thread = open_thread(&mut s.owner, &private, "Open thread");
    let hidden = post(&mut s.owner, &thread, obj! {"text" => "Members only"});
    let public = post(&mut s.owner, "general", obj! {"text" => "Public"});
    react(&mut carol, &hidden, &["👍"]);
    react(&mut carol, &public, &["👍"]);
    wait_for(|| sets(&s).iter().any(|(m, _)| *m == public));
    s.quiet(s.calls().len());
    assert_eq!(
        sets(&s).iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>(),
        [public.as_str()]
    );
    for call in s.calls() {
        let body = String::from_utf8_lossy(&call.body);
        assert!(!body.contains(&hidden) && !body.contains(&thread), "{body}");
    }
    // A member of the room, it hears of the thread's sets.
    let n = s.calls().len();
    let bot_id = s.bot_id.clone();
    res(
        &mut s.owner,
        "room_join",
        "add-bot",
        obj! {"room_id" => private.as_str(), "user_id" => bot_id.as_str()},
    );
    s.wait_calls(n + 1);
    let seen = post(&mut s.owner, &thread, obj! {"text" => "Members again"});
    react(&mut carol, &seen, &["👍"]);
    wait_for(|| sets(&s).iter().any(|(m, _)| *m == seen));
    let call = s.calls().last().unwrap().params();
    assert!(ids(&call["rooms"], "room_id").contains(&thread), "{call:?}");
}
