//! /invite-reset: an admin takes away every way an account signs in and
//! gets a new token for it, ported from apron-server-cloudflare's "/invite-reset
//! removes every way a user signs in and gives the admin a new token for
//! them" (test/admin.integration.test.ts).

use std::sync::Arc;

use rust_stdlib::time;

use super::helpers::*;
use super::persist_test::start_with;
use super::push_test::subscription_keys;
use super::reference_test::absent;
use super::webauthn_test::*;
use crate::obj;
use crate::server::invites::RESET_TOKEN_TTL;
use crate::server::protocol::*;
use crate::store::{self, Store};

/// Checks that c got the close error with message, and closed.
fn expect_closed(c: &TestClient, message: &str, what: &str) {
    assert_eq!(
        c.read(),
        obj! {"error" => obj! {"code" => CODE_DENIED, "message" => message}},
        "{what}"
    );
    assert!(c.read_raw(time::SECOND).is_err(), "{what} stayed open");
}

/// Connects from origin and signs in with token, returning the connection
/// and the reply.
fn signed_in(server: &TestServer, origin: &str, token: &str) -> (TestClient, Object) {
    let (mut c, _) = dial_origin(server, origin);
    let frame = token_auth(&mut c, token);
    c.drain();
    (c, frame)
}

fn error_of(frame: &Object) -> (i64, String) {
    let error = frame
        .get("error")
        .and_then(Json::as_object)
        .unwrap_or_else(|| panic!("want an error: {frame:?}"));
    (
        match error["code"] {
            Json::Number(code) => code as i64,
            ref other => panic!("code {other:?}"),
        },
        error["message"].as_str().unwrap().to_owned(),
    )
}

/// The notice /invite-reset sends on a server without a public URL, for
/// the one-time token it carries, which expires a week on.
fn reset_notice(server: &TestServer, user_id: &str, passkeys: &str, token: &str) -> String {
    let expires = {
        let st = server.app.lock();
        let (_, invite) = st.invites.of(user_id).next().expect("the reset token");
        invite.expires_ms.expect("a one-time token")
    };
    let week = time::now().add(RESET_TOKEN_TTL).unix_milli();
    assert!(
        (week - expires).abs() < 60_000,
        "expires {expires}, a week is {week}"
    );
    let until = time::unix_milli(expires).utc().format("2006-01-02 15:04");
    format!(
        "Signed `{user_id}` out everywhere and removed {passkeys} and every token they had. Send them this token, which signs in as them. It works once, until {until} UTC, and whoever uses it first signs in as `{user_id}`, so hand it over privately. Signing in with it gives them their own token to sign in again with, and they can add a passkey once they're in.\n\n```\n{token}\n```\n\nTo sign in, authenticate with the token scheme: `{{\"method\": \"auth\", \"params\": {{\"scheme\": \"token\", \"token\": \"{token}\"}}}}`"
    )
}

/// The user's own token a reset token's sign-in hands back.
fn own_token(frame: &Object) -> String {
    let token = passkey_result(frame)["token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(token.starts_with("apron_invite_"), "own token: {frame:?}");
    token
}

const NOT_VALID: &str = "This invite token is not valid; ask an admin for a new one";

#[test]
fn test_invite_reset_removes_every_way_in() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut a = new_test_authenticator();
    let (mut target, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut target, &mut a);
    let user_id = user_id_of(&registered);
    let session = registered["token"].as_str().unwrap().to_owned();
    target.user_id = user_id.clone();
    target.drain();
    let old_handle = server.app.lock().users[&user_id]
        .passkey
        .as_ref()
        .unwrap()
        .handle
        .clone();
    let (mut on_session, frame) = signed_in(&server, TEST_PASSKEY_ORIGIN, &session);
    assert_eq!(user_id_of(&passkey_result(&frame)), user_id, "session");
    let device = token_in(&private_reply(&mut target, "/invite-device add phone"));
    let (mut on_device, frame) = signed_in(&server, "", &device);
    assert_eq!(user_id_of(&passkey_result(&frame)), user_id, "device");
    on_device.result(
        "push_register",
        "push",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://fcm.googleapis.com/fcm/send/phone"},
    );
    let bot_token = token_in(&private_reply(&mut target, "/invite-bot"));
    let (mut bot, frame) = signed_in(&server, "", &bot_token);
    let bot_id = user_id_of(&passkey_result(&frame));
    for c in [&mut target, &mut on_session, &mut on_device, &mut admin] {
        c.drain();
    }

    let text = private_reply(&mut admin, &format!("/invite-reset @{user_id}"));
    let fresh = token_in(&text);
    assert_eq!(
        text,
        reset_notice(&server, &user_id, "1 passkey", &fresh),
        "notice"
    );
    assert!(
        fresh.starts_with("apron_invite_") && fresh.len() == "apron_invite_".len() + 43,
        "token {fresh:?}"
    );
    for (c, what) in [
        (&target, "the passkey connection"),
        (&on_session, "the session connection"),
        (&on_device, "the device connection"),
    ] {
        expect_closed(c, "Signed out by an admin", what);
    }
    {
        let st = server.app.lock();
        let u = &st.users[&user_id];
        assert!(
            u.passkey.is_none() && u.account(),
            "passkeys after: {:?}",
            u.passkey
        );
        assert!(st.credentials.is_empty(), "credentials left");
        assert!(
            !st.pushes.values().any(|p| p.user_id == user_id),
            "push registrations left"
        );
        assert!(
            !st.users[&bot_id].clients.is_empty(),
            "the bot was signed out"
        );
    }
    bot.drain();

    // Nothing they signed in with works any more, but the new token does.
    let (_, frame) = signed_in(&server, TEST_PASSKEY_ORIGIN, &session);
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, "Session expired; sign in again".into()),
        "old session"
    );
    let (_, frame) = signed_in(&server, "", &device);
    assert_eq!(error_of(&frame).0, CODE_DENIED, "old device token");
    let (mut login, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let options = passkey_result(&passkey_call(
        &mut login,
        "begin",
        "login",
        "begin",
        Object::new(),
    ));
    let credential = a.assertion(&options, TEST_PASSKEY_ORIGIN, "localhost", 0x05);
    let frame = passkey_call(
        &mut login,
        "finish",
        "login",
        "finish",
        obj! {"credential" => credential},
    );
    assert_eq!(
        error_of(&frame).0,
        CODE_DENIED,
        "removed passkey: {frame:?}"
    );
    let (_, frame) = signed_in(&server, TEST_PASSKEY_ORIGIN, &fresh);
    assert_eq!(user_id_of(&passkey_result(&frame)), user_id, "new token");
    // It works once, and hands back the user's own token, which lasts.
    let own = own_token(&frame);
    assert!(
        server
            .app
            .lock()
            .invites
            .of(&user_id)
            .all(|(_, t)| t.expires_ms.is_none()),
        "the own token expires"
    );
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, NOT_VALID.into()),
        "spent token"
    );
    let (mut on_fresh, frame) = signed_in(&server, TEST_PASSKEY_ORIGIN, &own);
    assert_eq!(user_id_of(&passkey_result(&frame)), user_id, "own token");
    assert!(
        absent(&passkey_result(&frame), "token"),
        "own token's result"
    );
    on_fresh.user_id = user_id.clone();
    assert_eq!(
        private_reply(&mut on_fresh, "/invite-device list"),
        "You have no device tokens; get one with `/invite-device add`.",
        "device tokens after"
    );
    // A passkey added later takes a new user handle.
    let options = passkey_result(&passkey_call(
        &mut on_fresh,
        "add-begin",
        "register",
        "begin",
        Object::new(),
    ));
    let credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    let added = passkey_result(&passkey_call(
        &mut on_fresh,
        "add-finish",
        "register",
        "finish",
        obj! {"credential" => credential},
    ));
    assert_eq!(user_id_of(&added), user_id, "passkey added after");
    on_fresh.drain();
    assert_ne!(
        server.app.lock().users[&user_id]
            .passkey
            .as_ref()
            .unwrap()
            .handle,
        old_handle,
        "user handle after"
    );

    // Again, the token it gave before stops working too.
    let text = private_reply(&mut admin, &format!("/invite-reset {user_id}"));
    let again = token_in(&text);
    assert_eq!(
        text,
        reset_notice(&server, &user_id, "1 passkey", &again),
        "again"
    );
    expect_closed(
        &on_fresh,
        "Signed out by an admin",
        "the new token's connection",
    );
    let (_, frame) = signed_in(&server, "", &own);
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, NOT_VALID.into()),
        "the own token"
    );
    let text = private_reply(&mut admin, &format!("/invite-reset {user_id}"));
    assert!(text.contains("removed 0 passkeys"), "{text}");
}

#[test]
fn test_invite_reset_refusals() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut other = account(&server);
    let mut plain = account(&server);
    let other_id = other.user_id.clone();
    private_reply(&mut admin, &format!("/admin {other_id}"));
    other.drain();
    let bot_token = token_in(&private_reply(&mut plain, "/invite-bot"));
    let (_, frame) = signed_in(&server, "", &bot_token);
    let bot_id = user_id_of(&passkey_result(&frame));
    let guest = dial_test_client(&server);
    assert_eq!(
        command_error(&mut other, &format!("/invite-reset {other_id}")),
        (CODE_DENIED, "You can't /invite-reset yourself".into()),
    );
    assert_eq!(
        command_error(&mut other, "/invite-reset admin"),
        (
            CODE_DENIED,
            "The admin user signs in with APRON_ADMIN_TOKEN only".into()
        ),
    );
    for id in [bot_id.as_str(), "bot_nobody"] {
        assert_eq!(
            command_error(&mut admin, &format!("/invite-reset {id}")),
            (
                CODE_DENIED,
                "A bot signs in with its token only; its owner replaces it with /invite-bot".into()
            ),
            "{id}"
        );
    }
    for id in ["nobody", guest.user_id.as_str()] {
        assert_eq!(
            command_error(&mut admin, &format!("/invite-reset {id}")),
            (CODE_INVALID_PARAMS, format!("No user has the user_id {id}")),
            "{id}"
        );
    }
    for text in ["/invite-reset", "/invite-reset a b"] {
        assert_eq!(
            command_error(&mut admin, text),
            (CODE_INVALID_PARAMS, "Usage: /invite-reset @user".into()),
            "{text}"
        );
    }
    assert_eq!(
        command_error(&mut plain, &format!("/invite-reset {other_id}")),
        (CODE_DENIED, "Only an admin can use /invite-reset".into()),
    );
}

#[test]
fn test_invite_reset_survives_restart() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-invite-reset-");
    let configure = |config: &mut crate::server::config::Config| {
        config.admin_token = admin_config().admin_token;
        config.web_authn = admin_config().web_authn;
    };
    let mut server = start_with(kept.clone(), &format!("{dir}/a"), configure);
    let mut admin = admin(&server);
    let (mut target, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut target, &mut new_test_authenticator());
    let user_id = user_id_of(&registered);
    target.user_id = user_id.clone();
    target.drain();
    let device = token_in(&private_reply(&mut target, "/invite-device add phone"));
    let fresh = token_in(&private_reply(
        &mut admin,
        &format!("/invite-reset {user_id}"),
    ));
    drop((admin, target));
    server.stop();

    let server = start_with(kept, &format!("{dir}/b"), configure);
    let (_, frame) = signed_in(
        &server,
        TEST_PASSKEY_ORIGIN,
        registered["token"].as_str().unwrap(),
    );
    assert_eq!(error_of(&frame).0, CODE_DENIED, "old session after restart");
    let (_, frame) = signed_in(&server, "", &device);
    assert_eq!(
        error_of(&frame).0,
        CODE_DENIED,
        "old device token after restart"
    );
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(
        user_id_of(&passkey_result(&frame)),
        user_id,
        "new token after restart"
    );
    own_token(&frame);
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, NOT_VALID.into()),
        "spent after restart"
    );
    let st = server.app.lock();
    assert!(
        st.users[&user_id].passkey.is_none() && st.credentials.is_empty(),
        "passkeys after restart"
    );
}

/// A reset deletes the user's push registrations from the store even while
/// --push.disable leaves them unloaded, so a lost phone's subscription does
/// not come back when push is enabled again (SPEC §5, `/invite-reset`).
#[test]
fn test_invite_reset_with_push_disabled_deletes_stored_registrations() {
    let dir = TempDir::new("apron-invite-reset-");
    let path = format!("{dir}/aprond.db");
    let open = || -> Arc<dyn Store> { Arc::new(store::SQLite::open(&path).unwrap()) };
    let configure = |disable_push: bool| {
        move |config: &mut crate::server::config::Config| {
            config.admin_token = admin_config().admin_token;
            config.web_authn = admin_config().web_authn;
            config.disable_push = disable_push;
        }
    };
    let mut server = start_with(open(), &format!("{dir}/a"), configure(false));
    let (mut target, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut target, &mut new_test_authenticator());
    let user_id = user_id_of(&registered);
    target.user_id = user_id.clone();
    target.drain();
    target.result(
        "push_register",
        "laptop",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://fcm.googleapis.com/fcm/send/laptop"},
    );
    let device = token_in(&private_reply(&mut target, "/invite-device add phone"));
    let (mut on_device, _) = signed_in(&server, "", &device);
    on_device.result(
        "push_register",
        "phone",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://fcm.googleapis.com/fcm/send/phone"},
    );
    assert_eq!(server.app.lock().pushes.len(), 2, "registered");
    drop((target, on_device));
    server.stop();

    let mut server = start_with(open(), &format!("{dir}/b"), configure(true));
    let mut admin = admin(&server);
    private_reply(&mut admin, &format!("/invite-reset {user_id}"));
    drop(admin);
    server.stop();

    let server = start_with(open(), &format!("{dir}/c"), configure(false));
    let kept: Vec<String> = server.app.lock().pushes.keys().cloned().collect();
    assert!(kept.is_empty(), "registrations after the reset: {kept:?}");
}

/// An expired reset token is refused and dropped when tried, and `/rename`
/// drops one too; a live one moves with the user (Cloudflare #117).
#[test]
fn test_reset_tokens_expire() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let target = account(&server);
    let user_id = target.user_id.clone();
    let expire = |user_id: &str| {
        let mut st = server.app.lock();
        let key = st.invites.of(user_id).next().unwrap().0;
        st.invites.get_mut(&key).unwrap().expires_ms = Some(time::now().unix_milli() - 1);
    };
    let fresh = token_in(&private_reply(
        &mut admin,
        &format!("/invite-reset {user_id}"),
    ));
    expire(&user_id);
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(
        error_of(&frame),
        (
            CODE_DENIED,
            "This reset token has expired; ask an admin for a new one".into()
        ),
        "expired"
    );
    assert_eq!(
        server.app.lock().invites.of(&user_id).count(),
        0,
        "kept after"
    );

    // A live one moves with a /rename.
    let fresh = token_in(&private_reply(
        &mut admin,
        &format!("/invite-reset {user_id}"),
    ));
    private_reply(&mut admin, &format!("/rename {user_id} renamed"));
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(user_id_of(&passkey_result(&frame)), "renamed", "renamed");
    own_token(&frame);

    // An expired one goes with one.
    let fresh = token_in(&private_reply(&mut admin, "/invite-reset renamed"));
    expire("renamed");
    private_reply(&mut admin, "/rename renamed again");
    assert_eq!(
        server.app.lock().invites.of("again").count(),
        0,
        "moved expired"
    );
    let (_, frame) = signed_in(&server, "", &fresh);
    assert_eq!(
        error_of(&frame),
        (CODE_DENIED, NOT_VALID.into()),
        "after the rename"
    );
}
