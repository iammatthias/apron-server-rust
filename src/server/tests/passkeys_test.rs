//! /logins, /passkeys (its name before) and the notice of an added passkey,
//! as apron-server-cloudflare has them (its SPEC.md, section 5, WebAuthn,
//! and test/admin.integration.test.ts).

use rust_stdlib::time;

use super::helpers::*;
use super::webauthn_test::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::PushRegistration;

/// The ~private notice in no room that c reads next.
fn roomless_notice(c: &TestClient) -> String {
    let frame = c.read();
    let notice = notification_params(&frame, "message");
    assert!(
        !notice.contains_key("room_id")
            && notice["from"]
                == Json::from(obj! {"user_id" => "~private", "name" => "System message to you"}),
        "notice: {frame:?}"
    );
    notice["body"].as_object().unwrap()["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Adds a passkey from a new authenticator to the account c is signed in
/// as, and returns the authenticator.
pub(super) fn add_passkey(c: &mut TestClient) -> TestAuthenticator {
    let options = passkey_result(&passkey_call(c, "add", "register", "begin", Object::new()));
    let mut a = new_test_authenticator();
    let credential = a.registration(&options, TEST_PASSKEY_ORIGIN);
    passkey_result(&passkey_call(
        c,
        "add-end",
        "register",
        "finish",
        obj! {"credential" => credential},
    ));
    a
}

/// Signs a new connection in with authenticator a, returning the frame.
fn login(server: &TestServer, a: &mut TestAuthenticator) -> Object {
    let (mut c, _) = dial_origin(server, TEST_PASSKEY_ORIGIN);
    let options = passkey_result(&passkey_call(
        &mut c,
        "begin",
        "login",
        "begin",
        Object::new(),
    ));
    let credential = a.assertion(&options, TEST_PASSKEY_ORIGIN, "localhost", 0x05);
    passkey_call(
        &mut c,
        "finish",
        "login",
        "finish",
        obj! {"credential" => credential},
    )
}

/// A passkey added from one connection is told to the account's others;
/// /logins lists them with when each was added and used, and removes one,
/// told to the others too, with the account's push registrations, but never
/// the last one. /passkeys runs it, saying so first.
#[test]
fn test_logins_list_and_remove() {
    let server = passkey_test_server();
    let (mut owner, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let mut first = new_test_authenticator();
    let registered = register_test_passkey(&mut owner, &mut first);
    owner.drain();
    let (mut other, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    passkey_result(&passkey_call(
        &mut other,
        "resume",
        "token",
        "",
        obj! {"token" => registered["token"].clone()},
    ));
    other.drain();
    let mut second = add_passkey(&mut other);
    assert_eq!(
        roomless_notice(&owner),
        "A passkey was added to your account from another connection. If it wasn't you, remove it with `/logins`."
    );
    other.expect_quiet();
    passkey_result(&login(&server, &mut second));

    let today = time::now().utc().format("2006-01-02");
    let ids: Vec<String> = {
        let app = server.app.lock();
        let passkey = app.users[&owner.user_id].passkey.clone().unwrap();
        passkey
            .credentials
            .iter()
            .map(|c| crate::server::webpush::encode_base64_url(&c.id.0)[..8].to_owned())
            .collect()
    };
    let listed = format!(
        "Your sign-ins:\n1. Passkey `{}…`, added {today}, last used {today}\n2. Passkey `{}…`, added {today}, last used {today}",
        ids[0], ids[1]
    );
    assert_eq!(private_reply(&mut owner, "/logins"), listed);
    assert_eq!(private_reply(&mut owner, "/logins list"), listed);
    assert_eq!(
        private_reply(&mut owner, "/passkeys"),
        format!("`/passkeys` is now `/logins`, which lists every way you sign in.\n\n{listed}")
    );
    for bad in [
        "/logins remove",
        "/logins remove x",
        "/logins remove 100",
        "/logins drop 1",
        "/logins list 1",
    ] {
        assert_eq!(
            command_error(&mut owner, bad),
            (
                CODE_INVALID_PARAMS,
                "Usage: /logins list, or /logins remove <n>".into()
            ),
            "{bad}"
        );
    }
    for bad in ["/passkeys list", "/passkeys remove x"] {
        assert_eq!(
            command_error(&mut owner, bad),
            (
                CODE_INVALID_PARAMS,
                "Usage: /passkeys, or /passkeys remove <n>".into()
            ),
            "{bad}"
        );
    }
    for out_of_range in ["/logins remove 3", "/logins remove 0"] {
        assert_eq!(
            command_error(&mut owner, out_of_range),
            (
                CODE_INVALID_PARAMS,
                "You have 2 sign-ins; see /logins".into()
            ),
        );
    }

    server.app.lock().add_push_locked(PushRegistration {
        user_id: owner.user_id.clone(),
        url: "https://push.example/phone".into(),
        ..PushRegistration::default()
    });
    let removed = format!(
        "Removed the passkey `{}…` from your account's sign-ins.",
        ids[1]
    );
    assert_eq!(private_reply(&mut owner, "/logins remove 2"), removed);
    assert_eq!(roomless_notice(&other), removed);
    assert!(
        !server.app.lock().user_has_pushes(&owner.user_id),
        "push registrations kept"
    );
    assert!(
        login(&server, &mut second).contains_key("error"),
        "the removed passkey still signs in"
    );
    // It is free to register again, as a new account.
    let (mut again, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    guest_auth(&mut again);
    let options = passkey_result(&passkey_call(
        &mut again,
        "reg",
        "register",
        "begin",
        Object::new(),
    ));
    let credential = second.registration(&options, TEST_PASSKEY_ORIGIN);
    passkey_result(&passkey_call(
        &mut again,
        "reg-end",
        "register",
        "finish",
        obj! {"credential" => credential},
    ));
    assert_eq!(
        command_error(&mut owner, "/logins remove 1"),
        (
            CODE_DENIED,
            "Your only way to sign in can't be removed. Add another first".into()
        ),
    );
    assert_eq!(
        command_error(&mut owner, "/logins remove 2"),
        (
            CODE_INVALID_PARAMS,
            "You have 1 sign-in; see /logins".into()
        ),
    );
    // The deprecated name removes too, saying so first.
    let mut third = add_passkey(&mut owner);
    owner.drain();
    let text = private_reply(&mut owner, "/passkeys remove 2");
    assert!(
        text.starts_with("`/passkeys` is now `/logins`, which lists every way you sign in.\n\nRemoved the passkey `"),
        "{text}"
    );
    assert!(login(&server, &mut third).contains_key("error"));
    passkey_result(&login(&server, &mut first));
}

/// An account with no passkey is told so; a guest may not run /logins.
#[test]
fn test_logins_without_one() {
    let server = super::helpers::admin_test_server();
    let mut admin = super::helpers::admin(&server);
    assert_eq!(
        private_reply(&mut admin, "/logins"),
        "Your account has no passkey. Register one while signed in to add it."
    );
    let mut guest = dial_test_client(&server);
    for name in ["logins", "passkeys"] {
        assert_eq!(
            command_error(&mut guest, &format!("/{name}")),
            (
                CODE_DENIED,
                format!("Sign in with a passkey to use /{name}")
            ),
        );
    }
}

/// Catches: a finish whose last place another registration took since its
/// begin answered "Registration changed" instead of the cap's text, as
/// Cloudflare's store (addCredential) words it.
#[test]
fn test_a_finish_past_a_cap_filled_since_begin_names_the_cap() {
    use crate::server::webauthn::MAX_PASSKEYS;
    let server = passkey_test_server();
    let (mut owner, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    register_test_passkey(&mut owner, &mut new_test_authenticator());
    owner.drain();
    let options = passkey_result(&passkey_call(
        &mut owner,
        "begun",
        "register",
        "begin",
        Object::new(),
    ));
    {
        let mut st = server.app.lock();
        let passkey = st
            .users
            .get_mut(&owner.user_id)
            .unwrap()
            .passkey
            .as_mut()
            .unwrap();
        while passkey.credentials.len() < MAX_PASSKEYS {
            passkey.credentials.push(Default::default());
        }
    }
    let credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    let refused = passkey_call(
        &mut owner,
        "finished",
        "register",
        "finish",
        obj! {"credential" => credential},
    );
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Accounts hold at most 8 passkeys and other sign-ins"}
        ),
        "{refused:?}"
    );
}

/// Accounts hold at most 8 passkeys and other sign-ins: a ninth
/// registration is denied at its begin, worded as Cloudflare's, which
/// counts both against the cap.
#[test]
fn test_an_account_holds_at_most_8_passkeys() {
    let server = passkey_test_server();
    let (mut owner, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    register_test_passkey(&mut owner, &mut new_test_authenticator());
    for _ in 0..7 {
        owner.drain();
        add_passkey(&mut owner);
    }
    owner.drain();
    let refused = passkey_call(&mut owner, "ninth", "register", "begin", Object::new());
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Accounts hold at most 8 passkeys and other sign-ins"}
        ),
        "{refused:?}"
    );
}
