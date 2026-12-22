//! Moderator moves and `ext:permissions` (EXTENSIONS.md), ported from
//! apron-server-cloudflare's test/admin.integration.test.ts.

use super::helpers::*;
use crate::obj;
use crate::server::protocol::*;

/// Reads frames until a `user` notification with `you`, and returns its ext.
fn own_ext(c: &mut TestClient) -> Json {
    loop {
        let frame = c.read();
        if frame.get("method") == Some(&Json::from("user")) {
            let params = notification_params(&frame, "user");
            if let Some(you) = params.get("you").and_then(Json::as_object) {
                return you.get("ext").cloned().unwrap_or_default();
            }
        }
    }
}

/// Reads frames until a `user` notification with `new` for user_id.
fn their_new(c: &mut TestClient, user_id: &str) -> Object {
    loop {
        let frame = c.read();
        if frame.get("method") == Some(&Json::from("user")) {
            let params = notification_params(&frame, "user");
            if let Some(new) = params.get("new").and_then(Json::as_object) {
                if new.get("user_id") == Some(&Json::from(user_id)) && new.contains_key("roles") {
                    return new.clone();
                }
            }
        }
    }
}

/// The ext of a `you` whose permissions grant `granted`, each `true`.
fn permissions(granted: &[&str]) -> Json {
    let fields: Object = granted
        .iter()
        .map(|key| ((*key).to_owned(), Json::Bool(true)))
        .collect();
    Json::from(obj! {"permissions" => fields})
}

fn move_to(c: &mut TestClient, id: &str, message_id: &str, room_id: &str) -> Object {
    reply(
        c,
        "message",
        id,
        obj! {"message_id" => message_id, "room_id" => room_id, "body" => obj! {"text" => "tidy me"}},
    )
}

fn denied(frame: &Object) -> bool {
    frame
        .get("error")
        .and_then(Json::as_object)
        .is_some_and(|e| e.get("code") == Some(&Json::from(CODE_DENIED)))
}

/// Admin, mod and threader move others' messages, keeping their content;
/// every account but a bot adds members; only the user is told their own
/// permissions.
#[test]
fn test_permissions_and_moderator_moves() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut tia = account(&server);
    let mut mate = account(&server);
    let tia_id = tia.user_id.clone();
    admin.drain();
    tia.drain();
    let (posted, _) = save(
        &mut mate,
        "post",
        obj! {"body" => obj! {"text" => "tidy me"}},
    );
    admin.drain();
    tia.drain();
    let (thread, _) = save_room(
        &mut admin,
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Tidied"},
    );
    tia.drain();
    mate.drain();

    assert!(denied(&move_to(&mut tia, "before", &posted, &thread)));
    for role in ["threader", "mod", "admin"] {
        private_reply(&mut admin, &format!("/role {tia_id} {role}"));
        let want: &[&str] = &["add_members", "move_any"];
        assert_eq!(own_ext(&mut tia), permissions(want), "{role}");
        assert!(!their_new(&mut mate, &tia_id).contains_key("ext"), "{role}");
        let frame = move_to(&mut tia, &format!("{role}-in"), &posted, &thread);
        assert!(frame.contains_key("result"), "{role} in: {frame:?}");
        let frame = move_to(&mut tia, &format!("{role}-out"), &posted, "general");
        assert!(frame.contains_key("result"), "{role} out: {frame:?}");
        // A move keeps the content as it was.
        let changed = reply(
            &mut tia,
            "message",
            &format!("{role}-edit"),
            obj! {"message_id" => posted.as_str(), "room_id" => thread.as_str(), "body" => obj! {"text" => "mine now"}},
        );
        assert_eq!(
            changed["error"].as_object().unwrap()["message"],
            Json::from(
                "Admins, mods and threaders may move someone else's message but not change it"
            )
        );
        // An empty body is refused as any save's is, before the content
        // is compared.
        let emptied = reply(
            &mut tia,
            "message",
            &format!("{role}-empty"),
            obj! {"message_id" => posted.as_str(), "room_id" => thread.as_str(), "body" => obj! {"text" => ""}},
        );
        assert_eq!(
            emptied["error"].as_object().unwrap()["message"],
            Json::from("Message needs text or embeds")
        );
        // Nor may a moderator edit it where it is.
        assert!(denied(&reply(
            &mut tia,
            "message",
            &format!("{role}-same"),
            obj! {"message_id" => posted.as_str(), "room_id" => "general", "body" => obj! {"text" => "tidy me"}},
        )));
        private_reply(&mut admin, &format!("/role {tia_id} {role}"));
        assert_eq!(
            own_ext(&mut tia),
            permissions(&["add_members"]),
            "{role} taken"
        );
        their_new(&mut mate, &tia_id);
        mate.drain();
        tia.drain();
    }
    assert!(denied(&move_to(&mut tia, "after", &posted, &thread)));

    // An owner's bot may move nothing and add no one, so it is told
    // neither, even with mod.
    let text = private_reply(&mut tia, "/invite-bot");
    let token = text
        .split("```\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let (mut bot, _) = dial_raw(&server);
    let frame = token_auth(&mut bot, &token);
    let you = you_of(frame["result"].as_object().unwrap());
    assert_eq!(you["ext"], permissions(&[]), "bot sign-in");
    let bot_id = you["user_id"].as_str().unwrap().to_owned();
    bot.drain();
    private_reply(&mut admin, &format!("/role {bot_id} mod"));
    assert_eq!(own_ext(&mut bot), permissions(&[]), "bot with mod");
    assert!(denied(&move_to(&mut bot, "bot-move", &posted, &thread)));

    // With `threader` it may re-thread others' messages, and is told so.
    private_reply(&mut admin, &format!("/role {bot_id} threader"));
    assert_eq!(
        own_ext(&mut bot),
        permissions(&["move_any"]),
        "bot with threader"
    );
    let frame = move_to(&mut bot, "bot-threader-in", &posted, &thread);
    assert!(frame.contains_key("result"), "bot in: {frame:?}");
    let frame = move_to(&mut bot, "bot-threader-out", &posted, "general");
    assert!(frame.contains_key("result"), "bot out: {frame:?}");
    private_reply(&mut admin, &format!("/role {bot_id} threader"));
    assert_eq!(own_ext(&mut bot), permissions(&[]), "bot without threader");
    assert!(denied(&move_to(
        &mut bot,
        "bot-unthreader-move",
        &posted,
        &thread
    )));
}

/// A threader, a threader bot included, adds anyone to a thread whatever
/// addmember says, but not to a top-level room, and removes no one
/// (Cloudflare's "lets a threader, a threader bot included, add anyone to
/// a thread").
#[test]
fn test_threaders_add_anyone_to_a_thread() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut tia = account(&server);
    let mut owner = account(&server);
    let others: Vec<TestClient> = (0..3).map(|_| account(&server)).collect();
    let tia_id = tia.user_id.clone();
    admin.drain();
    let (thread, _) = save_room(
        &mut admin,
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Rethreaded"},
    );
    let text = private_reply(&mut owner, "/invite-bot");
    let token = text
        .split("```\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let (mut bot, _) = dial_raw(&server);
    token_auth(&mut bot, &token);
    let bot_id = format!("bot_{}", owner.user_id);
    private_reply(&mut admin, "/toggle addmember");
    // This server has the adder join the room first (docs/DEVIATIONS.md,
    // Memberships of others).
    for c in [&mut tia, &mut bot] {
        reply(
            c,
            "room_join",
            "join-thread",
            obj! {"room_id" => thread.as_str()},
        );
    }
    let add = |c: &mut TestClient, id: &str, room_id: &str, user_id: &str| {
        reply(
            c,
            "room_join",
            id,
            obj! {"room_id" => room_id, "user_id" => user_id},
        )
    };
    let refusal = Json::from(obj! {
        "code" => CODE_DENIED,
        "message" => "Only an admin, a threader in a thread, or a bot's owner, can add someone else here",
    });

    // Without a role, neither may add anyone while addmember is off.
    assert_eq!(
        add(&mut tia, "tia-before", &thread, &others[0].user_id).get("error"),
        Some(&refusal)
    );
    assert_eq!(
        add(&mut bot, "bot-before", &thread, &others[0].user_id).get("error"),
        Some(&refusal)
    );
    // `mod` is a label on an owner's bot, so it adds nobody either.
    private_reply(&mut admin, &format!("/role {bot_id} mod"));
    assert_eq!(
        add(&mut bot, "bot-mod", &thread, &others[0].user_id).get("error"),
        Some(&refusal)
    );

    // A threader adds anyone to a thread, and a threader bot too.
    private_reply(&mut admin, &format!("/role {tia_id} threader"));
    private_reply(&mut admin, &format!("/role {bot_id} threader"));
    assert_eq!(
        add(&mut tia, "tia-thread", &thread, &others[0].user_id).get("result"),
        Some(&Json::from(obj! {}))
    );
    assert_eq!(
        add(&mut bot, "bot-thread", &thread, &others[1].user_id).get("result"),
        Some(&Json::from(obj! {}))
    );
    // But not to a top-level room, which only addmember opens.
    assert_eq!(
        add(&mut tia, "tia-general", "general", &others[2].user_id).get("error"),
        Some(&refusal)
    );
    assert_eq!(
        add(&mut bot, "bot-general", "general", &others[2].user_id).get("error"),
        Some(&refusal)
    );
    // Nor remove anyone from a thread it did not create.
    let removed = reply(
        &mut bot,
        "room_leave",
        "bot-remove",
        obj! {"room_id" => thread.as_str(), "user_id" => others[0].user_id.as_str()},
    );
    assert!(denied(&removed), "{removed:?}");

    // Without the role again, the bot adds nobody.
    private_reply(&mut admin, &format!("/role {bot_id} threader"));
    assert_eq!(
        add(&mut bot, "bot-after", &thread, &others[2].user_id).get("error"),
        Some(&refusal)
    );
}

/// A guest who may post has the defaults, and `me` cannot write them.
#[test]
fn test_permissions_belong_to_the_server() {
    let server = admin_test_server();
    let mut guest = dial_test_client(&server);
    let you = you_of(&guest.result("me", "guest", obj! {"status" => "dnd"}));
    assert_eq!(you["ext"], permissions(&[]), "guest you: {you:?}");
    let mut ada = account(&server);
    let you = you_of(&ada.result(
        "me",
        "forge",
        obj! {"ext" => obj! {"permissions" => strings(&["move_any"]), "bio" => "hi"}},
    ));
    assert_eq!(
        you["ext"],
        Json::from(obj! {"bio" => "hi", "permissions" => obj! {"add_members" => true}}),
    );
    assert!(!server.app.lock().users[&ada.user_id]
        .ext
        .contains_key("permissions"));
}

/// `/toggle addmember` sends each connected account but admins and bots
/// its new permissions in `you`.
#[test]
fn test_toggle_addmember_sends_permissions() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut ada = account(&server);
    let mut guest = dial_test_client(&server);
    admin.drain();
    ada.drain();
    let (before, _) = admin.request(
        "command",
        "off",
        obj! {"body" => obj! {"text" => "/toggle addmember"}},
    );
    assert_eq!(
        methods(&before),
        vec!["message"],
        "admin told only the notice"
    );
    let you = you_of(&admin.result("me", "admin-me", Object::new()));
    assert_eq!(
        you["ext"],
        permissions(&["add_members", "move_any"]),
        "an admin adds members while addmember is off"
    );
    let frame = ada.read();
    assert_eq!(
        notification_params(&frame, "user"),
        obj! {"you" => obj! {"user_id" => ada.user_id.as_str(), "ext" => permissions(&[])}},
    );
    admin.expect_quiet();
    guest.expect_quiet();
    private_reply(&mut admin, "/toggle addmember");
    assert_eq!(own_ext(&mut ada), permissions(&["add_members"]));
}

/// A guest who only reads is told it may not write.
#[test]
fn test_read_only_guest_may_not_write() {
    let server = new_test_server(crate::server::config::default_config());
    let mut guest = dial_test_client(&server);
    let you = you_of(&guest.result("me", "me", Object::new()));
    assert_eq!(
        you["ext"],
        Json::from(obj! {"permissions" => obj! {"write" => false}})
    );
}

/// An admin or mod deletes anyone's message they can see, in its room: a
/// tombstone, still from its author. A threader, an owner's bot with mod,
/// and a delete that would move it are refused (Cloudflare #129).
#[test]
fn test_admins_and_mods_delete_anyones_message() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut tia = account(&server);
    let mut mate = account(&server);
    let (tia_id, mate_id) = (tia.user_id.clone(), mate.user_id.clone());
    admin.drain();
    let (thread, _) = save_room(
        &mut admin,
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Elsewhere"},
    );
    tia.drain();
    mate.drain();
    let delete = |c: &mut TestClient, id: &str, message_id: &str, room_id: &str| {
        reply(
            c,
            "message",
            id,
            obj! {"message_id" => message_id, "room_id" => room_id, "deleted" => true},
        )
    };
    fn post(id: &str, mate: &mut TestClient, others: [&mut TestClient; 2]) -> String {
        mate.drain();
        let (posted, _) = save(mate, id, obj! {"body" => obj! {"text" => "remove me"}});
        for c in others {
            c.drain();
        }
        posted
    }
    let posted = post("first", &mut mate, [&mut admin, &mut tia]);
    assert!(
        denied(&delete(&mut tia, "plain", &posted, "general")),
        "no role"
    );
    private_reply(&mut admin, &format!("/role {tia_id} threader"));
    tia.drain();
    assert!(
        denied(&delete(&mut tia, "threader", &posted, "general")),
        "threader"
    );
    private_reply(&mut admin, &format!("/role {tia_id} threader"));
    for role in ["mod", "admin"] {
        let posted = post(role, &mut mate, [&mut admin, &mut tia]);
        private_reply(&mut admin, &format!("/role {tia_id} {role}"));
        tia.drain();
        mate.drain();
        assert!(
            denied(&delete(&mut tia, &format!("{role}-move"), &posted, &thread)),
            "{role} deleting into another room"
        );
        let frame = delete(&mut tia, &format!("{role}-delete"), &posted, "general");
        assert!(frame.contains_key("result"), "{role}: {frame:?}");
        let tombstone = mate.notification("message");
        assert!(
            tombstone["message_id"] == Json::from(posted.as_str())
                && tombstone["deleted"].is_true()
                && !tombstone.contains_key("body")
                && tombstone["from"].as_object().unwrap()["user_id"]
                    == Json::from(mate_id.as_str()),
            "{role} tombstone: {tombstone:?}"
        );
        private_reply(&mut admin, &format!("/role {tia_id} {role}"));
        tia.drain();
    }

    // An owner's bot's mod grants nothing.
    let token = private_reply(&mut tia, "/invite-bot")
        .split("```\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let (mut bot, _) = dial_raw(&server);
    let frame = token_auth(&mut bot, &token);
    let bot_id = you_of(frame["result"].as_object().unwrap())["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    private_reply(&mut admin, &format!("/role {bot_id} mod"));
    bot.drain();
    let posted = post("bot", &mut mate, [&mut admin, &mut bot]);
    assert!(
        denied(&delete(&mut bot, "bot", &posted, "general")),
        "bot with mod"
    );
}
