//! /logins, /passkeys (its name before) and the notice of an added passkey,
//! as apron-server-cloudflare has them (its SPEC.md, section 5, WebAuthn,
//! and test/admin.integration.test.ts).

use rust_stdlib::encoding::base64::URL_SAFE_NO_PAD;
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

/// An addition begun on `owner`'s connection: its creation options.
pub(super) fn begin_addition(owner: &mut TestClient) -> Object {
    passkey_result(&passkey_call(
        owner,
        "begun",
        "register",
        "begin",
        Object::new(),
    ))
}

/// The finish of an addition `begin_addition` began, with a new passkey.
pub(super) fn finish_addition(owner: &mut TestClient, options: &Object) -> Object {
    let credential = new_test_authenticator().registration(options, TEST_PASSKEY_ORIGIN);
    passkey_call(
        owner,
        "finished",
        "register",
        "finish",
        obj! {"credential" => credential},
    )
}

/// Catches: an addition finished after `/invite-reset` that registers a
/// passkey under the user handle the reset cleared. The finish is sent
/// after the reset, and the test waits for one of the two ends it may
/// have: its answer, which must refuse it, or the connection closed under
/// it (the reset closes the account's connections). A read that times out
/// with neither fails the test. Either way the account is left without a
/// passkey.
#[test]
fn test_an_addition_finished_after_invite_reset_adds_no_passkey() {
    let server = admin_test_server();
    let mut owner = account(&server);
    let user_id = owner.user_id.clone();
    let options = begin_addition(&mut owner);
    let mut admin = admin(&server);
    private_reply(&mut admin, &format!("/invite-reset {user_id}"));
    let credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    let finish = obj! {"method" => "auth", "id" => "finished", "params" => obj! {
        "scheme" => "webauthn", "action" => "register", "step" => "finish",
        "challenge_id" => owner.passkey_challenge.as_str(), "credential" => credential,
    }};
    let payload = encode_json(&finish).unwrap();
    // A write to a connection the server has closed may fail; the read
    // below then sees the close.
    let written = owner
        .ws
        .write(crate::ws::MessageType::Text, &payload, time::SECOND)
        .is_ok();
    let end = loop {
        match owner.read_raw(time::Duration::from_secs(5)) {
            Ok(raw) => {
                let frame = decode_frame(&raw);
                if frame.get("id").and_then(Json::as_str) == Some("finished") {
                    assert!(
                        !frame.contains_key("result") && frame.contains_key("error"),
                        "the finish was not refused: {frame:?}"
                    );
                    break "refused";
                }
            }
            Err(crate::ws::Error::Closed { .. }) => break "closed",
            // The reset drops the connection without a close frame.
            Err(crate::ws::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                break "closed"
            }
            Err(e) => panic!("the finish (written: {written}) got no answer and no close: {e:?}"),
        }
    };
    let st = server.app.lock();
    assert!(st.users[&user_id].passkey.is_none(), "{end}");
    assert!(
        !st.credentials.values().any(|owner| *owner == user_id),
        "{end}"
    );
}

/// Catches: an addition whose account lost its user handle since begin,
/// on a connection that stayed open, registered under the old handle
/// instead of refused as Cloudflare's registerCredential refuses it.
#[test]
fn test_an_addition_whose_handle_was_cleared_since_begin_is_refused() {
    let server = passkey_test_server();
    let mut owner = account(&server);
    let user_id = owner.user_id.clone();
    let options = begin_addition(&mut owner);
    {
        let mut st = server.app.lock();
        let u = st.users.get_mut(&user_id).unwrap();
        // As `/invite-reset` leaves the account, but for its connections.
        u.invited = true;
        let passkey = u.passkey.take().unwrap();
        for credential in passkey.credentials {
            st.credentials.remove(&credential.id.0);
        }
    }
    let refused = finish_addition(&mut owner, &options);
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Your account changed; reconnect and try again"}
        ),
        "{refused:?}"
    );
    assert!(server.app.lock().users[&user_id].passkey.is_none());
}

/// Catches: an addition whose account became a bot since begin answered
/// otherwise than Cloudflare's store (addCredential), or let through.
#[test]
fn test_an_addition_whose_account_became_a_bot_since_begin_is_refused() {
    let server = passkey_test_server();
    let mut owner = account(&server);
    let user_id = owner.user_id.clone();
    let options = begin_addition(&mut owner);
    server
        .app
        .lock()
        .users
        .get_mut(&user_id)
        .unwrap()
        .roles
        .push("bot".into());
    let refused = finish_addition(&mut owner, &options);
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Only a registered user can add a passkey"}
        ),
        "{refused:?}"
    );
}

/// Catches: a guest's registration finished after its connection signed
/// in as someone else answered otherwise than Cloudflare's finish.
#[test]
fn test_a_registration_whose_connection_signed_in_since_begin_is_refused() {
    let server = admin_test_server();
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    guest_auth(&mut c);
    let options = begin_addition(&mut c);
    let signed_in = token_auth(&mut c, ADMIN_TOKEN);
    assert_eq!(user_id_of(&passkey_result(&signed_in)), "admin");
    c.drain();
    let refused = finish_addition(&mut c, &options);
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Passkey registration identity changed"}
        ),
        "{refused:?}"
    );
}

/// Catches: a guest's registration finished after an email address made
/// the guest an account under its own user_id, which would make a second
/// account and hand the first one's rooms over. Cloudflare has no email
/// sign-in, so the text is this server's (docs/DEVIATIONS.md, Email
/// sign-in).
#[test]
fn test_a_registration_whose_guest_became_an_account_since_begin_is_refused() {
    let server = passkey_test_server();
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let guest = str_of(&you_of(&guest_auth(&mut c)), "user_id").to_owned();
    let options = begin_addition(&mut c);
    server.app.lock().users.get_mut(&guest).unwrap().email = "guest@example.com".into();
    let refused = finish_addition(&mut c, &options);
    assert_eq!(
        refused["error"],
        Json::from(obj! {"code" => CODE_DENIED, "message" => "Registration changed; try again"}),
        "{refused:?}"
    );
}

/// Catches: the missing-challenge text with more than Cloudflare's words.
#[test]
fn test_a_finish_without_a_begin_says_the_challenge_is_missing() {
    let server = passkey_test_server();
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let refused = passkey_call(
        &mut c,
        "finished",
        "login",
        "finish",
        obj! {"challenge_id" => "never-begun", "credential" => Object::new()},
    );
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Passkey challenge is missing or expired"}
        ),
        "{refused:?}"
    );
}

/// Catches: a malformed credential answered in other words, or checked in
/// another order, than Cloudflare's passkeyCredentialParam: each finish
/// follows a begin of its own, since a finish uses its ceremony up.
#[test]
fn test_names_a_malformed_credential_as_cloudflare_does() {
    let server = passkey_test_server();
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let response =
        || obj! {"clientDataJSON" => "e30", "authenticatorData" => "AAAA", "signature" => "AAAA"};
    let shaped = |extra: Object| {
        let mut credential = obj! {"id" => "AAAA", "rawId" => "AAAA", "type" => "public-key"};
        credential.extend(extra);
        credential
    };
    let mut unsigned = response();
    unsigned.remove("signature");
    let mut null_handle = response();
    null_handle.insert("userHandle".into(), Json::Null);
    for (params, message) in [
        (Object::new(), "credential must be an object"),
        (
            obj! {"credential" => Json::Number(5.0)},
            "credential must be an object",
        ),
        (
            obj! {"credential" => obj! {"id" => "AAAA", "rawId" => "AAAA"}},
            "credential.type must be public-key",
        ),
        (
            obj! {"credential" => obj! {"id" => "AAA=", "rawId" => "AAA=", "type" => "public-key"}},
            "credential.id must be unpadded base64url",
        ),
        (
            obj! {"credential" => obj! {"id" => "AA+A", "rawId" => "AA+A", "type" => "public-key"}},
            "credential.id must be unpadded base64url",
        ),
        (
            obj! {"credential" => obj! {"id" => "AAAA", "rawId" => "BBBB", "type" => "public-key"}},
            "credential.id must be unpadded base64url",
        ),
        (
            obj! {"credential" => obj! {"id" => "A".repeat(1025), "rawId" => "A".repeat(1025), "type" => "public-key"}},
            "credential.id must be unpadded base64url",
        ),
        (
            obj! {"credential" => shaped(Object::new())},
            "response must be an object",
        ),
        (
            obj! {"credential" => shaped(obj! {"response" => unsigned, "clientExtensionResults" => Json::Number(5.0)})},
            "credential.response.signature must be a non-empty string",
        ),
        (
            obj! {"credential" => shaped(obj! {"response" => response(), "clientExtensionResults" => Json::Number(5.0)})},
            "clientExtensionResults must be an object",
        ),
        (
            obj! {"credential" => shaped(obj! {"response" => null_handle})},
            "credential.response.userHandle must be a non-empty string",
        ),
    ] {
        passkey_result(&passkey_call(
            &mut c,
            "begun",
            "login",
            "begin",
            Object::new(),
        ));
        let refused = passkey_call(&mut c, "finished", "login", "finish", params);
        assert_eq!(
            refused["error"],
            Json::from(obj! {"code" => CODE_INVALID_PARAMS, "message" => message}),
            "{refused:?}"
        );
    }
}

/// Catches: an addition of a passkey another account already holds worded
/// otherwise than Cloudflare's store (alreadyRegistered).
#[test]
fn test_an_addition_of_a_registered_passkey_says_so() {
    let server = passkey_test_server();
    let mut owner = account(&server);
    let options = begin_addition(&mut owner);
    let credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    let id = URL_SAFE_NO_PAD
        .decode(credential["id"].as_str().unwrap())
        .unwrap();
    server
        .app
        .lock()
        .credentials
        .insert(id, "someone_else".into());
    let refused = passkey_call(
        &mut owner,
        "finished",
        "register",
        "finish",
        obj! {"credential" => credential},
    );
    assert_eq!(
        refused["error"],
        Json::from(obj! {"code" => CODE_DENIED, "message" => "This passkey is already registered"}),
        "{refused:?}"
    );
}

/// A passkey registered on `c` in the client, then a new connection's
/// login with it, its credential changed by `change`: the finish's frame.
fn login_with(
    server: &crate::server::tests::helpers::TestServer,
    a: &mut TestAuthenticator,
    change: impl Fn(&mut Object),
) -> Object {
    let (mut c, _) = dial_origin(server, TEST_PASSKEY_ORIGIN);
    let options = passkey_result(&passkey_call(
        &mut c,
        "begun",
        "login",
        "begin",
        Object::new(),
    ));
    let mut credential = a.assertion(&options, TEST_PASSKEY_ORIGIN, "localhost", 0x05);
    change(&mut credential);
    passkey_call(
        &mut c,
        "finished",
        "login",
        "finish",
        obj! {"credential" => credential},
    )
}

/// Catches: extension results that a password manager leaves out or sends
/// as null refused, where Cloudflare counts either as `{}`
/// (admin.integration.test.ts), or an array taken for an object.
#[test]
fn test_takes_extension_results_left_out_or_null() {
    let server = passkey_test_server();
    let (mut owner, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let mut a = new_test_authenticator();
    let user_id = user_id_of(&register_test_passkey(&mut owner, &mut a));
    let left_out = login_with(&server, &mut a, |c| {
        c.remove("clientExtensionResults");
    });
    assert_eq!(user_id_of(&passkey_result(&left_out)), user_id);
    let null = login_with(&server, &mut a, |c| {
        c.insert("clientExtensionResults".into(), Json::Null);
    });
    assert_eq!(user_id_of(&passkey_result(&null)), user_id);
    let listed = login_with(&server, &mut a, |c| {
        c.insert("clientExtensionResults".into(), Json::Array(Vec::new()));
    });
    assert_eq!(
        listed["error"],
        Json::from(
            obj! {"code" => CODE_INVALID_PARAMS, "message" => "clientExtensionResults must be an object"}
        ),
        "{listed:?}"
    );
}

/// Catches: a credential refused for fields Cloudflare never checks: an
/// authenticatorAttachment or transports of another type, or a
/// registration's userHandle. Both a check of its own and the library's
/// typed decode would refuse them.
#[test]
fn test_ignores_fields_cloudflare_does_not_check() {
    let server = passkey_test_server();
    let mut owner = account(&server);
    let user_id = owner.user_id.clone();
    let options = begin_addition(&mut owner);
    let mut credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    credential.insert("authenticatorAttachment".into(), Json::Number(5.0));
    let Some(Json::Object(response)) = credential.get_mut("response") else {
        panic!("credential: {credential:?}");
    };
    response.insert("transports".into(), "usb".into());
    response.insert("userHandle".into(), Json::Number(5.0));
    let added = passkey_call(
        &mut owner,
        "finished",
        "register",
        "finish",
        obj! {"credential" => credential},
    );
    assert_eq!(user_id_of(&passkey_result(&added)), user_id);
}

/// Catches: valid authenticatorAttachment and transports dropped along
/// with malformed ones: the credential keeps what the browser reported.
#[test]
fn test_keeps_a_valid_attachment_and_transports() {
    let server = passkey_test_server();
    let mut owner = account(&server);
    let user_id = owner.user_id.clone();
    let options = begin_addition(&mut owner);
    let mut credential = new_test_authenticator().registration(&options, TEST_PASSKEY_ORIGIN);
    credential.insert("authenticatorAttachment".into(), "cross-platform".into());
    let Some(Json::Object(response)) = credential.get_mut("response") else {
        panic!("credential: {credential:?}");
    };
    response.insert(
        "transports".into(),
        Json::Array(vec!["usb".into(), "nfc".into()]),
    );
    let added = passkey_call(
        &mut owner,
        "finished",
        "register",
        "finish",
        obj! {"credential" => credential},
    );
    assert_eq!(user_id_of(&passkey_result(&added)), user_id);
    let st = server.app.lock();
    let stored = st.users[&user_id].passkey.as_ref().expect("a passkey");
    let added = stored.credentials.last().expect("a credential");
    assert_eq!(
        format!("{:?}", added.authenticator.attachment),
        format!(
            "{:?}",
            crate::webauthn::protocol::AuthenticatorAttachment::CROSS_PLATFORM
        )
    );
    assert_eq!(added.transport.len(), 2, "{:?}", added.transport);
}

/// Catches: a finish that judges the ceremony's expiry or the connection's
/// identity before the credential's shape: Cloudflare's index.ts reads the
/// credential before its auth.ts finish looks at either.
#[test]
fn test_names_a_malformed_credential_before_the_ceremony_s_state() {
    let server = admin_test_server();
    let malformed =
        || obj! {"credential" => obj! {"id" => "AAAA", "rawId" => "AAAA", "type" => "public-key"}};
    let expected =
        Json::from(obj! {"code" => CODE_INVALID_PARAMS, "message" => "response must be an object"});
    // The identity changed since begin.
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    guest_auth(&mut c);
    begin_addition(&mut c);
    passkey_result(&token_auth(&mut c, ADMIN_TOKEN));
    c.drain();
    let refused = passkey_call(&mut c, "finished", "register", "finish", malformed());
    assert_eq!(refused["error"], expected, "{refused:?}");
    // The ceremony expired.
    let (mut c, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    passkey_result(&passkey_call(
        &mut c,
        "begun",
        "login",
        "begin",
        Object::new(),
    ));
    for conn in server.app.lock().clients.values_mut() {
        if let Some(ceremony) = conn.ceremony.as_mut() {
            ceremony.expires = time::now().add(time::Duration::from_secs(-1));
        }
    }
    let refused = passkey_call(&mut c, "finished", "login", "finish", malformed());
    assert_eq!(refused["error"], expected, "{refused:?}");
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
