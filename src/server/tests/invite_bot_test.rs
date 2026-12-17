//! /invite-bot: an account gets a bot of its own, named after it, and a
//! bearer token that signs in as the bot from any origin, as
//! apron-server-cloudflare's does (§3.2, §4.1).

use std::sync::Arc;

use rust_stdlib::time;

use super::helpers::*;
use super::persist_test::start_with_store;
use super::push_test::subscription_keys;
use super::webauthn_test::*;
use crate::obj;
use crate::server::config::Config;
use crate::server::embeds::FILE_PATH;
use crate::server::protocol::*;
use crate::store::{self, Store};

const OTHER_ORIGIN: &str = "http://127.0.0.1:5173";

/// Signs a new connection in as a passkey account named name, and returns
/// it with its user_id.
pub(super) fn account(server: &TestServer, name: &str) -> (TestClient, String) {
    let (mut c, _) = dial_origin(server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut c, &mut new_test_authenticator());
    let user_id = you_of(&registered)["user_id"].as_str().unwrap().to_owned();
    c.result("me", "name", obj! {"name" => name});
    c.drain();
    (c, user_id)
}

/// Runs a command and returns the frames before its ~private notice, and
/// the notice's text; the notice comes last, just before the empty result.
fn notice_after(c: &mut TestClient, text: &str) -> (Vec<Object>, String) {
    let id = c.next_id("command");
    let (mut before, result) = c.request(
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {"text" => text}},
    );
    assert!(result.is_empty(), "{text} result {result:?}");
    let last = before.pop().unwrap_or_else(|| panic!("{text}: no notice"));
    let notice = notification_params(&last, "message");
    let body = notice["body"].as_object().unwrap();
    assert!(
        !notice.contains_key("message_id")
            && !notice.contains_key("log_id")
            && notice.get("room_id") == Some(&Json::from("general"))
            && body.get("format") == Some(&Json::from("markdown"))
            && notice.get("from")
                == Some(&Json::from(
                    obj! {"user_id" => "~private", "name" => "System message to you"}
                )),
        "{text} notice: {notice:?}"
    );
    (before, body["text"].as_str().unwrap().to_owned())
}

/// Runs /invite-bot and returns the token its notice carries and the frames
/// before the notice, after checking the whole notice text.
fn invite_bot(c: &mut TestClient, bot_id: &str, name: &str, server: &str) -> (String, Vec<Object>) {
    let (before, text) = notice_after(c, "/invite-bot");
    let token = text
        .split("```\n")
        .nth(1)
        .and_then(|block| block.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("no token block in {text:?}"))
        .to_owned();
    assert_eq!(
        text,
        format!(
            "Your bot signs in as **{name}** (`{bot_id}`) with this token. It replaces any earlier one, and anyone who has it can post as your bot, so keep it secret.\n\n```\n{token}\n```\n\nIf you're using an LLM, you can give it these instructions:\n\n```\nRead https://apron.chat/protocol\nConnect to {server}\nAuth using token scheme with this token: \"{token}\"\n```"
        ),
        "invite-bot notice"
    );
    assert!(
        token.starts_with("apron_bot_") && token.len() == "apron_bot_".len() + 43,
        "token {token:?}"
    );
    (token, before)
}

const NO_URL: &str = "this server's WebSocket URL";

/// Connects on origin and signs in with a bot token, returning the
/// connection and the auth response.
fn bot(server: &TestServer, origin: &str, token: &str) -> (TestClient, Object) {
    let (mut c, _) = dial_origin(server, origin);
    let frame = passkey_call(&mut c, "bot", "token", "", obj! {"token" => token});
    c.drain();
    (c, frame)
}

fn invalid_token() -> Json {
    Json::from(obj! {
        "code" => CODE_DENIED,
        "message" => "Bot token is not valid; its owner can get a new one with /invite-bot",
    })
}

fn command_error(c: &mut TestClient, text: &str) -> Json {
    let id = c.next_id("command");
    let frame = c.call(
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {"text" => text}},
    );
    frame
        .get("error")
        .cloned()
        .unwrap_or_else(|| panic!("{text}: {frame:?}"))
}

/// The user a room_update memberships frame says joined general.
fn joined_general(frame: &Object) -> Json {
    let params = notification_params(frame, "room_update");
    let membership = params["memberships"].as_list()[0]
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(
        membership["room_id"],
        Json::from("general"),
        "membership {membership:?}"
    );
    let member = membership["members"].as_list()[0]
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(member["joined"], Json::from(true), "member {member:?}");
    member["user"].clone()
}

/// A passkey account's user_id is `<slug>_<4 digits>` from its name, so
/// its bot is `bot_<slug>_<4 digits>`.
#[test]
fn test_bot_of_a_named_registration() {
    let server = passkey_test_server();
    let (mut ada, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    register_passkey_named(
        &mut ada,
        &mut new_test_authenticator(),
        Some("Ada Lovelace"),
    );
    let ada_id = ada.user_id.clone();
    assert!(
        rust_stdlib::regexp::Regexp::new(r"^ada_lovelace_[0-9]{4}$")
            .unwrap()
            .match_string(&ada_id),
        "registered as {ada_id}"
    );
    ada.drain();
    let bot_id = format!("bot_{ada_id}");
    let (token, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada Lovelace", NO_URL);
    let (_, frame) = bot(&server, TEST_PASSKEY_ORIGIN, &token);
    assert_eq!(
        you_of(&passkey_result(&frame))["user_id"],
        Json::from(bot_id.as_str()),
        "bot signs in as"
    );
}

#[test]
fn test_invite_bot_creates_a_bot_in_general() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let mut guest = dial_test_client(&server);
    ada.drain();
    let bot_id = format!("bot_{ada_id}");

    let (token, before) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let want = Json::from(obj! {"user_id" => bot_id.as_str(), "name" => "Bot of Ada"});
    assert_eq!(before.len(), 1, "frames before the notice: {before:?}");
    assert_eq!(joined_general(&before[0]), want, "owner sees the join");
    let seen = guest.drain();
    assert_eq!(seen.len(), 1, "guest frames: {seen:?}");
    assert_eq!(joined_general(&seen[0]), want, "member sees the join");

    for origin in [TEST_PASSKEY_ORIGIN, OTHER_ORIGIN, ""] {
        let (_, frame) = bot(&server, origin, &token);
        let result = passkey_result(&frame);
        let you = you_of(&result);
        assert_eq!(
            (
                result.len(),
                you["user_id"].clone(),
                you["name"].clone(),
                you["roles"].clone()
            ),
            (
                1,
                Json::from(bot_id.as_str()),
                Json::from("Bot of Ada"),
                Json::from(vec![Json::from("bot")])
            ),
            "bot from origin {origin:?}: no session token, signed in as the bot: {result:?}"
        );
    }
    let (_, frame) = bot(&server, "", "apron_bot_not-a-token");
    assert_eq!(frame.get("error"), Some(&invalid_token()), "unknown token");
}

#[test]
fn test_invite_bot_names_the_public_url() {
    let server = new_test_server(Config {
        web_authn: Some(test_web_authn()),
        public_url: "https://chat.example:8443/apron/".into(),
        ..default_config()
    });
    let (mut ada, ada_id) = account(&server, "Ada");
    invite_bot(
        &mut ada,
        &format!("bot_{ada_id}"),
        "Bot of Ada",
        "wss://chat.example:8443/apron/ws",
    );
}

#[test]
fn test_invite_bot_again_revokes_old_token() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (old, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let (mut first, _) = bot(&server, "", &old);
    first.result(
        "push_register",
        "push",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://fcm.googleapis.com/fcm/send/bot"},
    );
    assert_eq!(server.app.lock().pushes.len(), 1, "the bot's registration");

    // The bot exists, so nothing joins and nothing is renamed.
    let (new, before) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    assert!(before.is_empty(), "frames before the notice: {before:?}");
    assert_eq!(
        first.read(),
        obj! {"error" => obj! {
            "code" => CODE_DENIED,
            "message" => "Bot token replaced; sign in with the new one",
        }},
        "connection that signed in with the old token"
    );
    assert!(
        first.read_raw(time::SECOND).is_err(),
        "the old token's connection stayed open"
    );
    ada.drain();
    assert!(
        server.app.lock().pushes.is_empty(),
        "the replaced bot keeps getting pushes"
    );
    assert_eq!(server.app.lock().bots.keys().count(), 1, "one token");
    let (_, frame) = bot(&server, OTHER_ORIGIN, &old);
    assert_eq!(frame.get("error"), Some(&invalid_token()), "old token");
    let (_, frame) = bot(&server, OTHER_ORIGIN, &new);
    assert!(frame.contains_key("result"), "new token: {frame:?}");
}

/// The old token's connection, signed out at the replacement, runs nothing
/// more: a message it sends then is refused and reaches no one.
#[test]
fn test_replaced_bot_token_connection_runs_nothing() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (old, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let (first, _) = bot(&server, "", &old);
    let conn = token_connection(&server, &bot_id, &old, true);
    let ada_conn = token_connection(&server, &ada_id, &old, false);
    ada.drain();

    let before = command_revoking(&server, &mut ada, &ada_conn, "/invite-bot", &conn, &bot_id);
    assert_eq!(before.len(), 1, "only the notice: {before:?}");
    // The socket may be gone already; a frame that gets through is ignored.
    let _ = first.ws.write(
        crate::ws::MessageType::Text,
        br#"{"method":"message","id":"late","params":{"body":{"text":"after the reissue"}}}"#,
        time::SECOND,
    );
    assert_eq!(
        first.read(),
        obj! {"error" => obj! {
            "code" => CODE_DENIED,
            "message" => "Bot token replaced; sign in with the new one",
        }},
        "the old token's connection gets only the close error"
    );
    assert!(
        first.read_raw(time::SECOND).is_err(),
        "the old token's connection stayed open"
    );
    assert_revoked_runs_nothing(&server, &conn, &mut ada);
}

#[test]
fn test_invite_bot_denied_to_guests_and_bots() {
    let server = passkey_test_server();
    let mut guest = dial_test_client(&server);
    let denied = |command: &str| {
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => format!("Sign in with a passkey to use {command}"),
        })
    };
    assert_eq!(
        command_error(&mut guest, "/invite-bot"),
        denied("/invite-bot"),
        "guest"
    );
    let (mut ada, ada_id) = account(&server, "Ada");
    let (token, _) = invite_bot(&mut ada, &format!("bot_{ada_id}"), "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, "", &token);
    let bot_denied = |command: &str| {
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => format!("Bots can't use {command}"),
        })
    };
    assert_eq!(
        command_error(&mut b, "/invite-bot"),
        bot_denied("/invite-bot"),
        "bot"
    );
    assert_eq!(
        command_error(&mut b, "/invite-device add phone"),
        bot_denied("/invite-device"),
        "bot"
    );
    assert_eq!(
        command_error(&mut ada, "/invite-bot please"),
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "/invite-bot <bot_user_id> needs one of the roles admin, mod"}
        ),
        "arguments"
    );
    let app = server.app.lock();
    assert_eq!(app.bots.keys().count(), 1, "only ada's bot has a token");
    assert!(
        app.devices.keys().next().is_none(),
        "a bot got a device token"
    );
}

#[test]
fn test_bot_cannot_add_a_passkey() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let (token, _) = invite_bot(&mut ada, &format!("bot_{ada_id}"), "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, TEST_PASSKEY_ORIGIN, &token);
    let frame = passkey_call(&mut b, "register", "register", "begin", Object::new());
    assert_eq!(
        frame.get("error"),
        Some(&Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => "A bot signs in only with its token; it cannot add a passkey or an email address",
        })),
        "bot passkey registration"
    );
}

#[test]
fn test_bot_cannot_add_an_email_address() {
    let (server, _mailbox) = super::email_test::email_test_server(|config| {
        config.web_authn = Some(test_web_authn());
    });
    let (mut ada, ada_id) = account(&server, "Ada");
    let (token, _) = invite_bot(&mut ada, &format!("bot_{ada_id}"), "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, "", &token);
    let frame = b.call(
        "auth",
        "email",
        obj! {"scheme" => "email", "email" => "bot@example.com"},
    );
    assert_eq!(
        frame.get("error"),
        Some(&Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => "A bot signs in only with its token; it cannot add a passkey or an email address",
        })),
        "bot email proposal"
    );
}

#[test]
fn test_help_lists_invite_bot_for_accounts() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let mut guest = dial_test_client(&server);
    ada.drain();
    let listed = "- `/invite-bot [<bot_user_id>]`: Get a sign-in token for your bot; a new one replaces the last. An admin or a mod may name another bot\\_ user\\_id, for another bot of theirs";
    let (_, help) = notice_after(&mut ada, "/help");
    assert!(help.contains(listed), "account's help: {help:?}");
    let (_, help) = notice_after(&mut guest, "/help");
    assert!(!help.contains("/invite-bot"), "guest's help: {help:?}");
    let (token, _) = invite_bot(&mut ada, &format!("bot_{ada_id}"), "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, "", &token);
    let (_, help) = notice_after(&mut b, "/help");
    assert!(!help.contains("/invite-"), "bot's help: {help:?}");
}

#[test]
fn test_bot_names_itself_only_with_bot_in_the_name() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (token, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, "", &token);
    for (id, name) in [("evil", "Evil"), ("empty", "")] {
        let frame = b.call("me", id, obj! {"name" => name});
        assert_eq!(
            frame.get("error"),
            Some(&Json::from(obj! {
                "code" => CODE_DENIED,
                "message" => "Bot names must contain the substring \"bot\"",
            })),
            "bot rename to {name:?}"
        );
    }
    assert_eq!(
        server.app.lock().users[&bot_id].name,
        "Bot of Ada",
        "a denied rename changed the name"
    );
    ada.drain();
    for (id, name) in [("threader", "Threader Bot"), ("robotic", "roBOTic")] {
        let result = b.result("me", id, obj! {"name" => name});
        assert_eq!(you_of(&result)["name"], Json::from(name), "me {name:?}");
    }
    // The owner, who shares general with it, sees each new name.
    for name in ["Threader Bot", "roBOTic"] {
        let frame = ada.read();
        let new = notification_params(&frame, "user")["new"]
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(new["user_id"], Json::from(bot_id.as_str()));
        assert_eq!(new["name"], Json::from(name));
    }
    // Other fields still change.
    let result = b.result("me", "status", obj! {"status" => "dnd"});
    assert_eq!(you_of(&result)["status"], Json::from("dnd"));
}

#[test]
fn test_invite_bot_renames_after_the_owner() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let mut guest = dial_test_client(&server);
    ada.drain();
    let user = |frames: &[Object]| -> Vec<Json> {
        frames
            .iter()
            .filter(|f| f.get("method") == Some(&Json::from("user")))
            .map(|f| Json::from(notification_params(f, "user")))
            .collect()
    };
    let renamed = |name: &str| {
        Json::from(obj! {"new" => obj! {
            "user_id" => bot_id.as_str(), "name" => name,
            "status" => "offline", "roles" => vec![Json::from("bot")],
        }})
    };

    // The second name is cut to the name limit.
    let long = "G".repeat(64);
    let capped = format!("Bot of {}", "G".repeat(57));
    let mut token = String::new();
    for (owner, name) in [("Grace", "Bot of Grace"), (long.as_str(), capped.as_str())] {
        let id = ada.next_id("me");
        ada.result("me", &id, obj! {"name" => owner});
        guest.drain();
        let before;
        (token, before) = invite_bot(&mut ada, &bot_id, name, NO_URL);
        assert_eq!(user(&before), vec![renamed(name)], "owner: {before:?}");
        assert_eq!(user(&guest.drain()), vec![renamed(name)], "member");
    }
    let (_, frame) = bot(&server, "", &token);
    assert_eq!(
        you_of(&passkey_result(&frame))["name"],
        Json::from(capped.as_str()),
        "renamed bot signs in"
    );
}

#[test]
fn test_bot_ids_are_reserved() {
    // A guest asking for a bot's user_id, in any case, gets a guest_<n>.
    let server = passkey_test_server();
    for (n, requested) in ["bot_ada", "Bot_ada", "BOT_ADA", "bOt_x"]
        .iter()
        .enumerate()
    {
        let (mut c, _) = dial_raw(&server);
        let result = c.result(
            "auth",
            "guest",
            obj! {"scheme" => "guest", "user_id" => *requested},
        );
        assert_eq!(
            you_of(&result)["user_id"],
            Json::from(format!("guest_{}", n + 1)),
            "guest requesting {requested:?}"
        );
    }
    // So does a new email account, with a user_<n>.
    let (server, mailbox) = super::email_test::email_test_server(|_| {});
    for (n, requested) in ["bot_ada", "Bot_Ada"].iter().enumerate() {
        let (mut c, _) = dial_raw(&server);
        let email = format!("ada{n}@example.com");
        super::email_test::propose(&mut c, &email);
        let code = mailbox.receive().code;
        let (_, result) = super::email_test::approve(&mut c, &code, obj! {"user_id" => *requested});
        assert_eq!(
            you_of(&result)["user_id"],
            Json::from(format!("user_{}", n + 1)),
            "email account requesting {requested:?}: {result:?}"
        );
    }
}

/// /invite-bot never reissues a user_id (§3.3): a bot_<owner> someone else
/// holds, or one ever assigned, ignoring case, means no bot.
#[test]
fn test_invite_bot_denied_when_its_id_is_taken() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    {
        // A user who held the id before the prefix was reserved.
        let mut st = server.app.lock();
        let squatter = st.new_user_locked(&bot_id, "Not a bot");
        st.users.insert(bot_id.clone(), squatter);
        st.used_ids.insert(bot_id.to_lowercase());
    }
    assert_eq!(
        command_error(&mut ada, "/invite-bot"),
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => format!("The user_id {bot_id} belongs to someone else, so you cannot have a bot"),
        }),
        "held by another user"
    );
    // That user is gone, but its user_id was assigned.
    server.app.lock().users.remove(&bot_id);
    let taken = Json::from(obj! {
        "code" => CODE_DENIED,
        "message" => format!("The user_id {bot_id} was taken, so you cannot have a bot"),
    });
    assert_eq!(command_error(&mut ada, "/invite-bot"), taken, "used id");
    let st = server.app.lock();
    assert!(
        !st.users.contains_key(&bot_id) && st.bots.keys().next().is_none(),
        "a denied /invite-bot made a bot or a token"
    );
}

/// A user_id Config.roles names is never assigned to anyone but its holder,
/// so a role meant for a bot_ id cannot reach a bot: /invite-bot is denied.
#[test]
fn test_invite_bot_denied_for_a_role_holders_id() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-bot-roles-");
    let upload_dir = format!("{dir}/uploads");
    let mut server = start_with_store(kept.clone(), &upload_dir);
    let (mut ada, ada_id) = account(&server, "Ada");
    let (_, laptop) = notice_after(&mut ada, "/invite-device add laptop");
    let laptop = laptop.split("```\n").nth(1).unwrap().trim_end().to_owned();
    drop(ada);
    server.stop();

    let bot_id = format!("bot_{ada_id}");
    let roles_for = bot_id.to_uppercase();
    let server = super::persist_test::start_with(kept, &upload_dir, |config| {
        config.roles = std::collections::BTreeMap::from([("admin".into(), vec![roles_for])]);
    });
    let (mut ada, _) = dial_origin(&server, OTHER_ORIGIN);
    passkey_result(&passkey_call(
        &mut ada,
        "laptop",
        "token",
        "",
        obj! {"token" => laptop.as_str()},
    ));
    ada.drain();
    assert_eq!(
        command_error(&mut ada, "/invite-bot"),
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => format!("The user_id {bot_id} was taken, so you cannot have a bot"),
        }),
        "id granted a role"
    );
}

/// The token goes to the asking connection only: the owner's others get
/// the bot's join, and no notice.
#[test]
fn test_invite_bot_notice_only_to_the_asker() {
    let server = passkey_test_server();
    let (mut ada, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut ada, &mut new_test_authenticator());
    let ada_id = you_of(&registered)["user_id"].as_str().unwrap().to_owned();
    let (mut other, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    passkey_result(&passkey_call(
        &mut other,
        "resume",
        "token",
        "",
        obj! {"token" => registered["token"].clone()},
    ));
    ada.drain();
    other.drain();

    let bot_id = format!("bot_{ada_id}");
    // The account keeps the name of the guest that registered it.
    let name = "Bot of Guest 1";
    let (token, _) = invite_bot(&mut ada, &bot_id, name, NO_URL);
    let frames = other.drain();
    assert_eq!(frames.len(), 1, "the owner's other connection: {frames:?}");
    assert_eq!(
        joined_general(&frames[0]),
        Json::from(obj! {"user_id" => bot_id.as_str(), "name" => name}),
        "the join"
    );
    assert!(
        !format!("{frames:?}").contains(&token),
        "the token reached another connection"
    );
}

/// A bot entry whose bot is gone, or is no bot of that owner, is dropped at
/// start, from the store too.
#[test]
fn test_orphaned_bot_entries_dropped_at_restore() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-bot-orphan-");
    let upload_dir = format!("{dir}/uploads");
    let mut server = start_with_store(kept.clone(), &upload_dir);
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (token, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    drop(ada);
    server.stop();

    let orphan = "11".repeat(32);
    let stranger = "22".repeat(32);
    kept.apply(&[
        crate::store::Entry::put(
            "bot",
            &orphan,
            r#"{"bot":"bot_gone","owner":"gone","created":"2026-10-28T00:00:00Z"}"#,
        ),
        crate::store::Entry::put(
            "bot",
            &stranger,
            format!(
                r#"{{"bot":"{bot_id}","owner":"someone_else","created":"2026-10-28T00:00:00Z"}}"#
            ),
        ),
    ])
    .unwrap();
    let mut server = start_with_store(kept.clone(), &upload_dir);
    assert_eq!(
        server.app.lock().bots.keys().count(),
        1,
        "only the bot's own token is restored"
    );
    let (_, frame) = bot(&server, "", &token);
    assert!(frame.contains_key("result"), "the kept token: {frame:?}");
    server.stop();

    let mut ids = Vec::new();
    kept.load(&mut |e| {
        if e.kind == "bot" {
            ids.push(e.id);
        }
        Ok(())
    })
    .unwrap();
    assert!(
        ids.len() == 1 && !ids.contains(&orphan) && !ids.contains(&stranger),
        "bot entries in the store: {ids:?}"
    );
}

#[test]
fn test_invite_bot_tokens_survive_restart() {
    let dir = TempDir::new("apron-invite-bot-");
    let path = format!("{dir}/aprond.db");
    let upload_dir = format!("{dir}/uploads");
    let open = || -> Arc<dyn Store> { Arc::new(store::SQLite::open(&path).unwrap()) };
    let mut server = start_with_store(open(), &upload_dir);
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (old, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let (token, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    drop(ada);
    server.stop();

    let server = start_with_store(open(), &upload_dir);
    let (_, frame) = bot(&server, OTHER_ORIGIN, &old);
    assert_eq!(frame.get("error"), Some(&invalid_token()), "old token");
    let (mut b, frame) = bot(&server, OTHER_ORIGIN, &token);
    let you = you_of(&passkey_result(&frame));
    assert_eq!(
        (you["user_id"].clone(), you["roles"].clone()),
        (
            Json::from(bot_id.as_str()),
            Json::from(vec![Json::from("bot")])
        ),
        "bot signed in after restart: {frame:?}"
    );
    // The bot is still a member of general, and still no account.
    let app = server.app.lock();
    assert!(app.rooms["general"].members.contains(&bot_id), "membership");
    drop(app);
    assert_eq!(
        command_error(&mut b, "/invite-bot"),
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => "Bots can't use /invite-bot",
        }),
        "bot after restart"
    );
}

/// A bot sets its avatar with /avatar and streams live text, but invites no
/// bots or devices and manages no passkeys (Cloudflare's "lets a bot set its
/// avatar with /avatar and stream live text, but not invite bots or
/// devices").
#[test]
fn test_bot_sets_its_avatar_and_streams_live_text() {
    let server = passkey_test_server();
    let (mut ada, ada_id) = account(&server, "Ada");
    let bot_id = format!("bot_{ada_id}");
    let (token, _) = invite_bot(&mut ada, &bot_id, "Bot of Ada", NO_URL);
    let (mut b, _) = bot(&server, "", &token);

    let (_, help) = notice_after(&mut b, "/help");
    for name in ["/avatar", "/embed-append", "/embed-terminal"] {
        assert!(help.contains(&format!("`{name}")), "{name} in {help:?}");
    }
    for name in ["/invite-bot", "/invite-device", "/logins", "/passkeys"] {
        assert!(!help.contains(&format!("`{name}")), "{name} in {help:?}");
    }
    for (text, name) in [
        ("/invite-bot", "invite-bot"),
        ("/invite-device add laptop", "invite-device"),
        ("/logins", "logins"),
        ("/passkeys", "passkeys"),
    ] {
        assert_eq!(
            command_error(&mut b, text),
            Json::from(
                obj! {"code" => CODE_DENIED, "message" => format!("Bots can't use /{name}")}
            ),
        );
    }

    ada.drain();
    let started = b.result(
        "command",
        "avatar",
        obj! {"body" => obj! {"text" => "/avatar", "embeds" => vec![Json::from(obj! {"kind" => "upload"})]}},
    );
    let write_url = started["embeds"].as_list()[0].as_object().unwrap()["write_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        http_do("PUT", &write_url, Some(&test_png()), "").0,
        201,
        "avatar upload"
    );
    let you = b.notification("user")["you"].as_object().cloned().unwrap();
    assert_eq!(you["user_id"], Json::from(bot_id.as_str()));
    let avatar = you["avatar"].as_str().unwrap().to_owned();
    assert!(avatar.contains(FILE_PATH), "avatar: {you:?}");
    let new = ada.notification("user")["new"]
        .as_object()
        .cloned()
        .unwrap();
    assert_eq!(new["user_id"], Json::from(bot_id.as_str()));
    assert_eq!(new["avatar"], Json::from(avatar.as_str()));

    // /embed-append starts a text, and /embed-terminal is refused only by
    // the one-open-at-a-time rule everyone has, not for being a bot.
    b.drain();
    let (_, appended) = b.request(
        "command",
        "live-append",
        obj! {"room_id" => "general", "body" => obj! {"text" => "/embed-append"}},
    );
    assert!(appended.contains_key("embeds"), "{appended:?}");
    let refused = command_error(&mut b, "/embed-terminal build");
    assert!(
        refused.as_object().unwrap()["message"]
            .as_str()
            .unwrap()
            .starts_with("You already have a live text open"),
        "{refused:?}"
    );
}

#[test]
fn named_bot_ownership_is_exclusive_and_adoptable_after_purge() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let (mut owner, id) = account(&server, "Alice");
    grant_role(&server, &id, "mod");
    let token = token_in(&private_reply(&mut owner, "/invite-bot @bot_news"));
    assert_eq!(
        server.app.lock().users["bot_news"].owner.as_deref(),
        Some(id.as_str())
    );
    admin.drain();
    assert_eq!(
        command_error(&mut admin, "/invite-bot bot_news"),
        Json::from(obj! {"code"=>CODE_DENIED,"message"=>"bot_news belongs to another user"})
    );
    assert_eq!(
        command_error(&mut admin, "/invite-token news")
            .as_object()
            .unwrap()["code"],
        Json::from(CODE_INVALID_PARAMS)
    );
    assert!(private_reply(&mut admin, &format!("/purge {id}")).contains("bot_news"));
    let (mut c, _) = dial_raw(&server);
    assert_eq!(error_code(&token_auth(&mut c, &token)), Some(CODE_DENIED));
    private_reply(&mut admin, "/invite-bot bot_news");
    assert_eq!(
        server.app.lock().users["bot_news"].owner.as_deref(),
        Some("admin")
    );
}
