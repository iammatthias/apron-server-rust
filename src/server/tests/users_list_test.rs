//! `/users dormant` and `/users online`, ported from apron-server-cloudflare's
//! tests of its #154 and #155 (test/admin.integration.test.ts,
//! test/idle-accounts.integration.test.ts and test/store/conformance/push.ts).

use std::collections::BTreeMap;
use std::sync::Arc;

use rust_stdlib::time;
use rust_stdlib_crypto::sha256;

use rust_stdlib::regexp::Regexp;

use super::email_test::{email_test_server, link_token, propose};
use super::helpers::*;
use super::passkeys_test::{begin_addition, finish_addition};
use super::persist_test::start_with_store;
use super::push_test::web_push_params;
use super::webauthn_test::{
    new_test_authenticator, passkey_result, register_test_passkey, TEST_PASSKEY_ORIGIN,
};
use super::webhook_calls_test::{mention, setup_with};
use super::webhook_token_test::{call_token, token_peer};
use crate::obj;
use crate::server::client::{Client, Conn};
use crate::server::config::Config;
use crate::server::host_list::HostList;
use crate::server::invites::InviteToken;
use crate::server::limits::IpKey;
use crate::server::protocol::*;
use crate::server::push::{push_key, PushRegistration, MAX_PUSHES_PER_USER, PUSH_EXPIRY};
use crate::server::users::{UserState, DORMANCY};
use crate::server::users_list::DormantMember;
use crate::server::webhooks::{HookState, Mode, Webhook};
use crate::store::{self, Store};

const DAY: i64 = 86_400_000;

fn now_ms() -> i64 {
    time::now().unix_milli()
}

/// Runs a command from room_id and returns its result and the text of every
/// ~private notice before it.
fn command_in(c: &mut TestClient, room_id: &str, text: &str) -> (Object, Vec<String>) {
    let id = c.next_id("command");
    let (before, result) = c.request(
        "command",
        &id,
        obj! {"room_id" => room_id, "body" => obj! {"text" => text}},
    );
    let notices = before
        .iter()
        .filter(|frame| frame.get("method") == Some(&Json::from("message")))
        .map(|frame| notification_params(frame, "message"))
        .filter(|notice| notice["from"].as_object().unwrap()["user_id"] == Json::from("~private"))
        .map(|notice| {
            notice["body"].as_object().unwrap()["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    (result, notices)
}

/// Marks user_id dormant `dormant_days` ago, last active `seen_days` ago,
/// with its memberships marked, as the hourly pass would have.
fn sleep(server: &TestServer, user_id: &str, dormant_days: i64, seen_days: i64) {
    let now = now_ms();
    let mut st = server.app.lock();
    let u = st.users.get_mut(user_id).unwrap();
    u.dormant_at = now - dormant_days * DAY;
    u.active = now - seen_days * DAY;
    u.seen = 0;
    u.dormant_rooms.clone_from(&u.joined);
}

fn new_room(admin: &mut TestClient, title: &str) -> String {
    let id = admin.next_id("room");
    save_room(
        admin,
        &id,
        obj! {"parent_room_id" => "general", "title" => title},
    )
    .0
}

#[test]
fn test_users_dormant_lists_the_rooms_dormant_members_for_admins() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut bob = account(&server);
    let mut long = account(&server);
    let short = account(&server);
    let mailer = account(&server);
    let awake = account(&server);
    let elsewhere = account(&server);
    admin.drain();
    let room = new_room(&mut admin, "Sleepers");
    // Long signs in with a passkey, a token and two device tokens.
    private_reply(&mut long, "/invite-device add laptop");
    private_reply(&mut long, "/invite-device add phone");
    let now = now_ms();
    {
        let mut st = server.app.lock();
        for c in [&bob, &long, &short, &mailer, &awake] {
            assert!(st.join_locked(&c.user_id, &room));
        }
        st.users.get_mut(&long.user_id).unwrap().name = "Name of long_one".into();
        st.invites.insert(
            sha256::sum256(b"long"),
            InviteToken {
                user: long.user_id.clone(),
                created: time::now(),
                expires_ms: None,
            },
        );
        // Short's name tries to add a line and a link; its reset token has
        // expired, so it signs in with its passkey alone.
        st.users.get_mut(&short.user_id).unwrap().name =
            "Evil\n\u{202e}- [x](https://e.example) *b*&NewLine;".into();
        st.invites.insert(
            sha256::sum256(b"short"),
            InviteToken {
                user: short.user_id.clone(),
                created: time::now(),
                expires_ms: Some(now - 1),
            },
        );
        // Mailer signs in by email alone.
        let u = st.users.get_mut(&mailer.user_id).unwrap();
        u.name = "Mailer".into();
        u.passkey = None;
        u.email = "mailer@example.com".into();
    }
    sleep(&server, &long.user_id, 37, 43);
    sleep(&server, &short.user_id, 3, 63);
    sleep(&server, &mailer.user_id, 3, 61);
    // Dormant, but in general only.
    sleep(&server, &elsewhere.user_id, 50, 50);
    drop(awake);

    // Admins only.
    assert_eq!(
        command_error_in(&mut bob, &room, "/users dormant"),
        (CODE_DENIED, "Only an admin can use /users".into())
    );
    let (result, notices) = command_in(&mut admin, &room, "/users dormant");
    assert!(result.is_empty(), "{result:?}");
    assert_eq!(
        notices,
        [[
            "**3 dormant members in this room**, longest dormant first:".to_owned(),
            format!(
                "- Name of long\\_one (`@{}`): dormant 37 days, seen 43 days ago, auth: passkey, token, device, device",
                long.user_id
            ),
            format!(
                "- Evil - \\[x\\](https://e.example) \\*b\\*\\&NewLine; (`@{}`): dormant 3 days, seen 63 days ago, auth: passkey",
                short.user_id
            ),
            format!(
                "- Mailer (`@{}`): dormant 3 days, seen 61 days ago, auth: email",
                mailer.user_id
            ),
        ]
        .join("\n")]
    );
    // It takes no words.
    assert_eq!(
        command_error_in(&mut admin, &room, "/users dormant 2"),
        (
            CODE_INVALID_PARAMS,
            "Usage: /users dormant, or /users online".into()
        )
    );
    // A room with no one dormant says so.
    let quiet = new_room(&mut admin, "Awake");
    assert_eq!(
        command_in(&mut admin, &quiet, "/users dormant").1,
        ["No one in this room is dormant."]
    );
}

#[test]
fn test_users_dormant_splits_a_long_list_and_says_how_many_more_past_500() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let room = new_room(&mut admin, "Many sleepers");
    let now = now_ms();
    {
        let mut st = server.app.lock();
        for index in 0..520 {
            let id = format!("many_{index:03}");
            let mut u = UserState::new(&id, &"N".repeat(100), 0);
            u.invited = true;
            u.active = now - 90 * DAY;
            u.dormant_at = now - DAY;
            st.users.insert(id.clone(), u);
            assert!(st.join_locked(&id, &room));
        }
    }
    let (result, notices) = command_in(&mut admin, &room, "/users dormant");
    assert!(result.is_empty(), "{result:?}");
    assert!(notices.len() > 3, "{} notices", notices.len());
    for text in &notices {
        assert!(text.len() <= 16 * 1024, "a notice of {} bytes", text.len());
    }
    let joined = notices.join("\n");
    let lines: Vec<&str> = joined.split('\n').collect();
    assert_eq!(
        lines[0],
        "**520 dormant members in this room**, longest dormant first:"
    );
    assert_eq!(lines.iter().filter(|l| l.starts_with("- ")).count(), 500);
    assert_eq!(lines[lines.len() - 2], "");
    assert_eq!(lines[lines.len() - 1], "…and 20 more not listed.");
}

/// The idle-accounts store test's cases, on this server's state.
#[test]
fn test_dormant_members_longest_dormant_first_counting_past_the_limit() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let now = now_ms();
    let mut seed = |id: &str, seen_days: i64| {
        let token = token_in(&private_reply(&mut admin, &format!("/invite-token {id}")));
        let mut st = server.app.lock();
        assert!(st.users[id].joined.contains("general"));
        st.users.get_mut(id).unwrap().active = now - seen_days * DAY;
        token
    };
    seed("early", 80);
    let late_token = seed("late", 62);
    seed("later", 62);
    seed("awake", 2);
    let listed = |limit: usize| server.app.lock().dormant_members_locked("general", limit);
    let ids = |members: Vec<DormantMember>| -> Vec<String> {
        members.into_iter().map(|m| m.user_id).collect()
    };
    // Nothing is dormant before the first mark.
    assert_eq!(listed(10), (vec![], 0));
    server.app.lock().mark_dormant(now - 5 * DAY);
    server.app.lock().mark_dormant(now);
    // A later pass does not restamp those already dormant.
    server.app.lock().mark_dormant(now + 3_600_000);
    let (members, total) = listed(10);
    assert_eq!(total, 3);
    assert_eq!(
        members,
        [
            ("early", now - 5 * DAY, now - 80 * DAY),
            ("late", now, now - 62 * DAY),
            ("later", now, now - 62 * DAY),
        ]
        .map(|(id, dormant_at, active)| DormantMember {
            user_id: id.into(),
            dormant_at,
            active
        })
    );
    // Past the limit: the first ones, and all of them counted.
    let (members, total) = listed(1);
    assert_eq!((ids(members), total), (vec!["early".to_owned()], 3));
    // A member added while dormant (its membership not marked) is listed
    // too; the longest unseen first among those dormant as long.
    {
        let mut st = server.app.lock();
        let later = st.users.get_mut("later").unwrap();
        later.dormant_rooms.remove("general");
        later.active = now - 65 * DAY;
    }
    assert_eq!(ids(listed(10).0), ["early", "later", "late"]);
    // An account that signs in is no longer listed.
    let (mut late, _) = dial_raw(&server);
    token_auth(&mut late, &late_token);
    assert_eq!(ids(listed(10).0), ["early", "later"]);
    // An unknown room has none.
    assert_eq!(
        server.app.lock().dormant_members_locked("nowhere", 10),
        (vec![], 0)
    );
}

/// When an account went dormant survives a restart; one stored dormant
/// before the time was kept counts from the earliest the hourly pass could
/// have marked it.
#[test]
fn test_dormant_at_survives_restart() {
    let dir = TempDir::new("apron-dormant-");
    let server = start_with_store(Arc::new(store::Memory::new()), &format!("{dir}/before"));
    let sleeper = account(&server);
    let id = sleeper.user_id.clone();
    drop(sleeper);
    let (active, dormant_at) = (now_ms() - 70 * DAY, now_ms() - 10 * DAY);
    {
        let mut st = server.app.lock();
        let u = st.users.get_mut(&id).unwrap();
        u.active = active;
        u.seen = 0;
        u.dormant_at = dormant_at;
    }
    let entries = server.app.lock().dump_locked();
    let kept = Arc::new(store::Memory::new());
    kept.apply(&entries).unwrap();
    let restored = start_with_store(kept, &format!("{dir}/after"));
    assert_eq!(restored.app.lock().users[&id].dormant_at, dormant_at);
    drop(restored);

    let legacy: Vec<_> = entries
        .into_iter()
        .map(|mut e| {
            if e.kind == "user" && e.id == id {
                let text = String::from_utf8(e.value.take().unwrap()).unwrap();
                let without = text.replace(&format!(",\"dormant_at\":{dormant_at}"), "");
                assert_ne!(without, text, "dormant_at is stored: {text}");
                e.value = Some(without.into_bytes());
            }
            e
        })
        .collect();
    let kept = Arc::new(store::Memory::new());
    kept.apply(&legacy).unwrap();
    let restored = start_with_store(kept, &format!("{dir}/legacy"));
    assert_eq!(
        restored.app.lock().users[&id].dormant_at,
        active + DORMANCY.milliseconds()
    );
    drop((restored, server));
}

/// The lines of every ~private notice before a command's empty result.
fn online_lines(c: &mut TestClient, room_id: &str) -> Vec<String> {
    let (result, notices) = command_in(c, room_id, "/users online");
    assert!(result.is_empty(), "{result:?}");
    notices.join("\n").split('\n').map(str::to_owned).collect()
}

/// The line after `line`, which must be there.
fn after(lines: &[String], line: &str) -> String {
    let at = lines
        .iter()
        .position(|l| l == line)
        .unwrap_or_else(|| panic!("no {line:?} in {lines:#?}"));
    lines[at + 1].clone()
}

fn assert_matches(text: &str, pattern: &str) {
    assert!(
        Regexp::new(pattern).unwrap().match_string(text),
        "{text:?} does not match {pattern}"
    );
}

#[test]
fn test_users_online_lists_the_rooms_connected_members_for_admins() {
    let server = new_test_server(Config {
        push_hosts: HostList::Any,
        ..admin_config()
    });
    let mut admin = admin(&server);
    // Bob registers a passkey, then signs in with its session token on a
    // connection of his own, as Cloudflare's test's Bob does.
    let (mut first, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut first, &mut new_test_authenticator());
    let bob_id = first.user_id.clone();
    let session = registered["token"].as_str().unwrap().to_owned();
    server.app.lock().users.get_mut(&bob_id).unwrap().name = format!("Name of {bob_id}");
    drop(first);
    wait_for(|| server.app.lock().users[&bob_id].clients.is_empty());
    let (mut bob, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    assert_eq!(
        user_id_of(&passkey_result(&token_auth(&mut bob, &session))),
        bob_id
    );
    bob.user_id = bob_id.clone();
    bob.drain();
    // Carol is signed in on the connection that registered her passkey.
    let carol = account(&server);
    // A guest whose client names itself in its auth request, with markdown
    // and a line break; its User-Agent header is not shown.
    let (mut guest, _) = dial_headers(
        &server,
        &[
            ("Origin", TEST_PASSKEY_ORIGIN),
            ("User-Agent", "Mozilla/5.0 hidden"),
        ],
    );
    let id = guest.next_id("auth");
    let guest_id = user_id_of(&guest.result(
        "auth",
        &id,
        obj! {"scheme" => "guest", "agent" => "bottomless-web/0.3 *b* [x](y)\n- fake"},
    ));
    // And a connection that has not signed in, which no room lists.
    let (_pending, _) = dial_raw(&server);
    admin.drain();

    assert_eq!(
        command_error_in(&mut bob, "general", "/users online"),
        (CODE_DENIED, "Only an admin can use /users".into())
    );
    for text in ["/users everyone", "/users online now", "/users"] {
        assert_eq!(
            command_error_in(&mut admin, "general", text),
            (
                CODE_INVALID_PARAMS,
                "Usage: /users dormant, or /users online".into()
            ),
            "{text}"
        );
    }

    let lines = online_lines(&mut admin, "general");
    assert_eq!(
        lines[0], "**4 members of this room online**, 4 connections:",
        "{lines:#?}"
    );
    let guest_line = format!(
        "- Guest {} (`@{guest_id}`), guest",
        &guest_id["guest_".len()..]
    );
    let bob_line = format!("- Name of {} (`@{bob_id}`)", bob_id.replace('_', "\\_"));
    assert_matches(
        &after(&lines, &guest_line),
        r"^  - agent: `bottomless-web/0\.3 \*b\* \[x\]\(y\) - fake`, from `http://localhost:5173`, via guest, connected \d+s ago, last request \d+s ago$",
    );
    assert_matches(
        &after(&lines, &bob_line),
        r"^  - no agent, from `http://localhost:5173`, via session token, connected \d+s ago, last request \d+s ago$",
    );
    let carol_name = server.app.lock().users[&carol.user_id].name.clone();
    assert_matches(
        &after(&lines, &format!("- {carol_name} (`@{}`)", carol.user_id)),
        r"^  - no agent, from `http://localhost:5173`, via webauthn, connected \d+s ago, last request \d+s ago$",
    );
    let text = lines.join("\n");
    assert!(
        text.contains("(`@admin`), admin\n  - no agent, via admin token, connected "),
        "{text}"
    );
    assert!(!text.contains("Mozilla"), "{text}");
    // Members by user_id.
    let mut members: Vec<&String> = lines.iter().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(members.len(), 4);
    let order: Vec<String> = members
        .iter()
        .map(|l| l[l.find("(`@").unwrap()..].to_owned())
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted);

    // Bob's device tokens, push registrations and webhooks, and the device
    // a connection signed in with, under his older connection.
    let minted = private_reply(&mut bob, "/invite-device add laptop");
    let device_token = token_in(&minted);
    private_reply(&mut bob, "/invite-device add phone");
    let (mut laptop, _) = dial_raw(&server);
    let id = laptop.next_id("auth");
    assert_eq!(
        user_id_of(&laptop.result(
            "auth",
            &id,
            obj! {"scheme" => "token", "token" => device_token.as_str(), "agent" => "apron-ios/1.2"},
        )),
        bob_id
    );
    unlimit_push_registers(&server, &bob_id);
    let url = format!("https://push.example.net/send/{bob_id}");
    assert_eq!(
        bob.request("push_register", "push", web_push_params(&url))
            .1,
        obj! {"state" => "on"}
    );
    // An expired one is not counted.
    let stale = format!("https://push.example.net/old/{bob_id}");
    bob.request("push_register", "push-old", web_push_params(&stale));
    {
        let mut st = server.app.lock();
        let old = st.pushes.get_mut(&push_key(&bob_id, &stale)).unwrap();
        old.renewed = old
            .renewed
            .add(PUSH_EXPIRY.mul(-1))
            .add(time::SECOND.mul(-1));
        st.hooks.map.insert(
            "hook".into(),
            Webhook {
                user_id: bob_id.clone(),
                url: "https://hooks.example.net/bob".into(),
                endpoint_id: "ep_bob".into(),
                server: String::new(),
                triggers: Default::default(),
                mode: Mode::Full,
                state: HookState::On,
                reason: None,
                failures: 0,
                filters: None,
                created: time::now(),
            },
        );
    }
    let devices = online_lines(&mut admin, "general");
    assert_eq!(
        devices[0],
        "**4 members of this room online**, 5 connections:"
    );
    let bob_full = format!("{bob_line}, devices: laptop, phone, push: 1, webhooks: 1");
    let at = devices
        .iter()
        .position(|l| *l == bob_full)
        .unwrap_or_else(|| panic!("{devices:#?}"));
    assert_matches(
        &devices[at + 1],
        r"^  - no agent, from `http://localhost:5173`, via session token, ",
    );
    assert_matches(
        &devices[at + 2],
        r"^  - agent: `apron-ios/1\.2`, via device token \(laptop\), connected \d+s ago, last request \d+s ago$",
    );
    drop(laptop);
    wait_for(|| server.app.lock().users[&bob_id].clients.len() == 1);

    // Another room lists only its own members.
    let room = new_room(&mut admin, "Few");
    assert!(server.app.lock().join_locked(&bob_id, &room));
    admin.drain();
    let few = online_lines(&mut admin, &room);
    assert_eq!(few[0], "**2 members of this room online**, 2 connections:");
    members = few.iter().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(members.len(), 2, "{few:#?}");
    assert!(members[0].contains("(`@admin`)"), "{few:#?}");
    assert_eq!(*members[1], bob_full);

    // An idle connection says so.
    let id = guest.next_id("idle");
    assert!(guest
        .request("status", &id, obj! {"idle" => 0i64})
        .1
        .is_empty());
    let again = online_lines(&mut admin, "general");
    assert_matches(&after(&again, &guest_line), r" ago, idle$");

    // A stale connection is left out, as is a room no one is connected to.
    {
        let st = server.app.lock();
        let conn = st.users[&guest_id].clients.iter().next().copied().unwrap();
        st.clients[&conn].client.last_frame.store(
            time::now().unix_nano() - 3_600_000_000_000,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    let without = online_lines(&mut admin, "general");
    assert_eq!(
        without[0], "**3 members of this room online**, 3 connections:",
        "{without:#?}"
    );
    assert!(!without.contains(&guest_line), "{without:#?}");
    // A top-level room stays visible to the admin who left it.
    let id = admin.next_id("room");
    let empty = save_room(&mut admin, &id, obj! {"title" => "Empty"}).0;
    server.app.lock().leave_locked("admin", &empty);
    admin.drain();
    assert_eq!(
        command_in(&mut admin, &empty, "/users online").1,
        ["No one in this room is online."]
    );

    // The kinds of token a connection signs in with: an /invite-token
    // token and a bot's, each with its agent; `@online` is `online`.
    let invited = token_in(&private_reply(&mut admin, "/invite-token dana"));
    let bot_token = token_in(&private_reply(&mut bob, "/invite-bot"));
    let bot_id = format!("bot_{bob_id}");
    let mut signed = Vec::new();
    for (token, agent) in [(invited.as_str(), "cli/1"), (bot_token.as_str(), "bot/2")] {
        let (mut c, _) = dial_raw(&server);
        let id = c.next_id("auth");
        c.result(
            "auth",
            &id,
            obj! {"scheme" => "token", "token" => token, "agent" => agent},
        );
        signed.push(c);
    }
    server.app.lock().join_locked(&bot_id, "general");
    admin.drain();
    let (result, notices) = command_in(&mut admin, "general", "/users @online");
    assert!(result.is_empty(), "{result:?}");
    let tokens: Vec<String> = notices.join("\n").split('\n').map(str::to_owned).collect();
    assert_matches(
        &under_of(&tokens, "dana"),
        r"^  - agent: `cli/1`, via invite token, connected ",
    );
    assert_matches(
        &under_of(&tokens, &bot_id),
        r"^  - agent: `bot/2`, via bot token, connected ",
    );

    // Signing in as another identity replaces the agent the guest named.
    let erin_token = token_in(&private_reply(&mut admin, "/invite-token erin"));
    let (mut erin, _) = dial_raw(&server);
    let id = erin.next_id("auth");
    erin.result(
        "auth",
        &id,
        obj! {"scheme" => "guest", "agent" => "guest-app/1"},
    );
    let id = erin.next_id("auth");
    erin.request(
        "auth",
        &id,
        obj! {"scheme" => "token", "token" => erin_token.as_str()},
    );
    erin.drain();
    assert_matches(
        &under_of(&online_lines(&mut admin, "general"), "erin"),
        r"^  - no agent, via invite token, connected ",
    );
    drop(erin);
    wait_for(|| server.app.lock().users["erin"].clients.is_empty());
    bob.drain();

    // A passkey added on a connection leaves how it signed in as it was.
    let options = begin_addition(&mut bob);
    passkey_result(&finish_addition(&mut bob, &options));
    assert_matches(
        &under_of(&online_lines(&mut admin, "general"), &bob_id),
        r"^  - no agent, from `http://localhost:5173`, via session token, ",
    );

    // A frame other than a ping is a request; a ping is not, and a
    // connection that sent neither since it opened has no last request.
    let carol_client = {
        let st = server.app.lock();
        let conn = st.users[&carol.user_id]
            .clients
            .iter()
            .next()
            .copied()
            .unwrap();
        st.clients[&conn].client.clone()
    };
    let hour_ago = time::now().unix_nano() - 3_600_000_000_000;
    carol_client
        .last_request
        .store(hour_ago, std::sync::atomic::Ordering::Relaxed);
    carol.write_raw(r#"{"method":"ping"}"#);
    wait_for(|| {
        carol_client
            .pinged
            .load(std::sync::atomic::Ordering::Relaxed)
    });
    assert_matches(
        &under_of(&online_lines(&mut admin, "general"), &carol.user_id),
        r", last request 1h 0m ago$",
    );
    carol_client
        .last_request
        .store(0, std::sync::atomic::Ordering::Relaxed);
    assert_matches(
        &under_of(&online_lines(&mut admin, "general"), &carol.user_id),
        r", via webauthn, connected \d+s ago$",
    );
    // A closing connection is left out.
    carol_client
        .closing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let closing = online_lines(&mut admin, "general");
    assert!(
        !closing
            .iter()
            .any(|l| l.contains(&format!("(`@{}`)", carol.user_id))),
        "{closing:#?}"
    );
    drop((bob, carol, guest, signed));
}

/// The first connection line under user_id's member line.
fn under_of(lines: &[String], user_id: &str) -> String {
    let at = lines
        .iter()
        .position(|l| l.starts_with("- ") && l.contains(&format!("(`@{user_id}`)")))
        .unwrap_or_else(|| panic!("no {user_id} in {lines:#?}"));
    lines[at + 1].clone()
}

/// The push store's count, as Cloudflare's store conformance tests it:
/// each user's live registrations, leaving out users with none and those
/// past expiry.
#[test]
fn test_push_counts_leave_out_users_with_none_and_those_past_expiry() {
    let server = new_test_server(Config {
        push_hosts: HostList::Any,
        ..admin_config()
    });
    let mut ada = account(&server);
    let mut bob = account(&server);
    let cy = account(&server);
    for c in [&ada, &bob] {
        unlimit_push_registers(&server, &c.user_id);
    }
    let old = format!("https://push.example.net/{}/old", bob.user_id);
    bob.request("push_register", "old", web_push_params(&old));
    for name in ["a", "b"] {
        let url = format!("https://push.example.net/{}/{name}", ada.user_id);
        ada.request("push_register", name, web_push_params(&url));
    }
    let later = time::now().add(PUSH_EXPIRY).add(time::SECOND);
    let st = server.app.lock();
    let ids = [
        ada.user_id.as_str(),
        bob.user_id.as_str(),
        cy.user_id.as_str(),
    ];
    assert_eq!(
        st.push_counts_locked(&ids, &time::now()),
        BTreeMap::from([(ada.user_id.clone(), 2), (bob.user_id.clone(), 1)])
    );
    // Bob's expired: renewing Ada's keeps hers.
    drop(st);
    {
        let mut st = server.app.lock();
        for name in ["a", "b"] {
            let key = push_key(
                &ada.user_id,
                &format!("https://push.example.net/{}/{name}", ada.user_id),
            );
            st.pushes.get_mut(&key).unwrap().renewed =
                later.add(PUSH_EXPIRY.mul(-1)).add(time::SECOND);
        }
    }
    let st = server.app.lock();
    assert_eq!(
        st.push_counts_locked(&ids, &later)
            .into_iter()
            .collect::<Vec<_>>(),
        [(ada.user_id.clone(), 2)]
    );
    assert!(st.push_counts_locked(&[], &later).is_empty());
    drop(st);
    // At most MAX_PUSHES_PER_USER, as pushes reach, though more are kept.
    let mut st = server.app.lock();
    for n in 0..=MAX_PUSHES_PER_USER {
        st.add_push_locked(PushRegistration {
            user_id: cy.user_id.clone(),
            url: format!("https://push.example.net/cy/{n}"),
            ..Default::default()
        });
    }
    assert_eq!(
        st.push_counts_locked(&[cy.user_id.as_str()], &time::now())
            .get(&cy.user_id),
        Some(&MAX_PUSHES_PER_USER)
    );
}

/// An admin command refuses a non-admin before it looks at a live text
/// embed, as Cloudflare's dispatchCommand authorizes first.
#[test]
fn test_users_refuses_a_non_admin_before_a_live_embed() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut bob = account(&server);
    let terminal = || {
        obj! {
            "room_id" => "general",
            "body" => obj! {
                "text" => "/users online",
                "embeds" => vec![Json::from(obj! {"kind" => "terminal"})],
            },
        }
    };
    for (c, code, message) in [
        (&mut bob, CODE_DENIED, "Only an admin can use /users"),
        (
            &mut admin,
            CODE_INVALID_PARAMS,
            "Terminal and append embeds go in a message (or use /embed-terminal or /embed-append)",
        ),
    ] {
        let id = c.next_id("embed");
        let frame = reply(c, "command", &id, terminal());
        assert_eq!(
            frame["error"],
            Json::from(obj! {"code" => code, "message" => message}),
            "{frame:?}"
        );
    }
    // A command for everyone keeps refusing the embed first.
    let id = bob.next_id("embed");
    let mut params = terminal();
    params.insert(
        "body".into(),
        obj! {"text" => "/help", "embeds" => vec![Json::from(obj! {"kind" => "terminal"})]}.into(),
    );
    assert_eq!(
        error_code(&reply(&mut bob, "command", &id, params)),
        Some(CODE_INVALID_PARAMS)
    );
}

/// An email link signs a connection in as `via email`, under scheme
/// `token` as under `email`, with the agent of the auth that presented it.
#[test]
fn test_users_online_says_an_email_link_signed_in() {
    let (server, mailbox) = email_test_server(|config| {
        config.admin_token = Some(rust_stdlib_crypto::sha256::sum256(ADMIN_TOKEN.as_bytes()));
    });
    let mut admin = admin(&server);
    let mut readers = Vec::new();
    for (address, scheme) in [("ada@example.com", "token"), ("bo@example.com", "email")] {
        let (mut proposer, _) = dial_raw(&server);
        propose(&mut proposer, address);
        let link = link_token(&mailbox.receive());
        let (mut reader, _) = dial_raw(&server);
        let id = reader.next_id("link");
        let result = reader.result(
            "auth",
            &id,
            obj! {"scheme" => scheme, "token" => link.as_str(), "agent" => "mail/1"},
        );
        let user_id = user_id_of(&result);
        readers.push((reader, user_id));
    }
    admin.drain();
    let lines = online_lines(&mut admin, "general");
    for (_, user_id) in &readers {
        assert_matches(
            &under_of(&lines, user_id),
            r"^  - agent: `mail/1`, via email, connected \d+s ago, last request \d+s ago$",
        );
    }
}

/// A connection a webhook call's token signed in says so; the in-memory
/// connection the call's answer runs on is never listed.
#[test]
fn test_users_online_says_a_webhook_token_signed_in() {
    let mut s = setup_with("/online", Object::new(), |config| {
        config.admin_token = Some(rust_stdlib_crypto::sha256::sum256(ADMIN_TOKEN.as_bytes()));
    });
    let mut admin = admin(&s.server);
    let bot_id = s.bot_id.clone();
    mention(&mut s.owner, &bot_id, "hi");
    s.wait_calls(1);
    let (_peer, _) = token_peer(&s, &call_token(&s));
    admin.drain();
    let lines = online_lines(&mut admin, "general");
    assert_matches(
        &under_of(&lines, &bot_id),
        r"^  - no agent, via webhook token, connected \d+s ago, last request \d+s ago$",
    );
    let bot_member = format!("(`@{bot_id}`)");
    let at = lines.iter().position(|l| l.contains(&bot_member)).unwrap();
    assert!(
        !lines.get(at + 2).is_some_and(|l| l.starts_with("  - ")),
        "{lines:#?}"
    );
}

/// Expiry's boundary as Cloudflare draws it: a registration renewed
/// exactly PUSH_EXPIRY ago, to the millisecond, is live; a millisecond
/// earlier it is not.
#[test]
fn test_push_expiry_includes_its_exact_boundary() {
    let now = time::unix_milli(1_800_000_000_123);
    let renewed = |ms: i64| PushRegistration {
        renewed: time::unix_milli(ms),
        ..Default::default()
    };
    let edge = now.unix_milli() - PUSH_EXPIRY.milliseconds();
    assert!(renewed(edge).live(&now));
    assert!(!renewed(edge - 1).live(&now));
    // Within the boundary's millisecond, a later nanosecond is no earlier.
    assert!(renewed(edge).live(&now.add(time::Duration::from_nanos(999_999))));

    let server = new_test_server(Config {
        push_hosts: HostList::Any,
        ..admin_config()
    });
    let ada = account(&server);
    let mut st = server.app.lock();
    for (n, ms) in [(0, edge), (1, edge - 1)] {
        st.add_push_locked(PushRegistration {
            user_id: ada.user_id.clone(),
            url: format!("https://push.example.net/ada/{n}"),
            ..renewed(ms)
        });
    }
    assert_eq!(
        st.push_counts_locked(&[ada.user_id.as_str()], &now)
            .get(&ada.user_id),
        Some(&1)
    );
}

/// `/users online` past 500 members: the header counts them all, 500 are
/// listed, a paragraph says how many more, and each notice holds at most
/// 16 KiB. The members are seeded in the state, each with a connection
/// that has no socket, as the connections a webhook call's answer runs on.
#[test]
fn test_users_online_lists_at_most_500_and_says_how_many_more() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let room = new_room(&mut admin, "Crowd");
    let mut outboxes = Vec::new();
    {
        let mut st = server.app.lock();
        let config = st.config.clone();
        for index in 0..520 {
            let id = format!("many_{index:03}");
            let mut u = UserState::new(&id, &"N".repeat(100), 0);
            u.invited = true;
            st.users.insert(id.clone(), u);
            assert!(st.join_locked(&id, &room));
            let (out, rx) = std::sync::mpsc::sync_channel(64);
            let client = Arc::new(Client::detached(
                crate::ws::detached(),
                out,
                String::new(),
                IpKey::webhook(&id),
                &config,
            ));
            let mut conn = Conn::new(client.clone());
            conn.user = Some(id.clone());
            st.clients.insert(client.id, conn);
            st.users.get_mut(&id).unwrap().clients.insert(client.id);
            outboxes.push(rx);
        }
    }
    admin.drain();
    let (result, notices) = command_in(&mut admin, &room, "/users online");
    assert!(result.is_empty(), "{result:?}");
    assert!(notices.len() > 3, "{} notices", notices.len());
    for text in &notices {
        assert!(text.len() <= 16 * 1024, "a notice of {} bytes", text.len());
    }
    let joined = notices.join("\n");
    let lines: Vec<&str> = joined.split('\n').collect();
    assert_eq!(
        lines[0],
        "**521 members of this room online**, 521 connections:"
    );
    let members: Vec<&&str> = lines.iter().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(members.len(), 500);
    assert!(members[0].contains("(`@admin`)"), "{}", members[0]);
    assert!(members[499].contains("(`@many_498`)"), "{}", members[499]);
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("  - ")).count(),
        500,
        "a connection line for each member listed"
    );
    assert_eq!(lines[lines.len() - 2], "");
    assert_eq!(lines[lines.len() - 1], "…and 21 more not listed.");
    drop(outboxes);
}
