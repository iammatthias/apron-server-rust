//! `/list-dormant`, ported from apron-server-cloudflare's tests of its #154
//! (test/admin.integration.test.ts and test/idle-accounts.integration.test.ts).

use std::sync::Arc;

use rust_stdlib::time;
use rust_stdlib_crypto::sha256;

use super::helpers::*;
use super::persist_test::start_with_store;
use crate::obj;
use crate::server::invites::InviteToken;
use crate::server::list_dormant::DormantMember;
use crate::server::protocol::*;
use crate::server::users::{UserState, DORMANCY};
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
fn test_list_dormant_lists_the_rooms_dormant_members_for_admins() {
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
        command_error_in(&mut bob, &room, "/list-dormant"),
        (CODE_DENIED, "Only an admin can use /list-dormant".into())
    );
    let (result, notices) = command_in(&mut admin, &room, "/list-dormant");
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
        command_error_in(&mut admin, &room, "/list-dormant 2"),
        (CODE_INVALID_PARAMS, "Usage: /list-dormant".into())
    );
    // A room with no one dormant says so.
    let quiet = new_room(&mut admin, "Awake");
    assert_eq!(
        command_in(&mut admin, &quiet, "/list-dormant").1,
        ["No one in this room is dormant."]
    );
}

#[test]
fn test_list_dormant_splits_a_long_list_and_says_how_many_more_past_500() {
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
    let (result, notices) = command_in(&mut admin, &room, "/list-dormant");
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
