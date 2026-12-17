//! Push registration, expiry, and persistence, ported from push_test.go.
//! The service fixture lives in push_test.rs.

use std::sync::Arc;

use rust_stdlib::time::{self, Time};

use super::helpers::*;
use super::persist_test::{start_with, start_with_store};
use super::push_test::{
    add_push, list, new_push_service, paths, push_client, push_group, push_test_server, strs,
    subscription_keys, test_keys, web_push, web_push_params,
};
use super::status_test::add_account;
use super::webpush_test::RFC8291;
use crate::obj;
use crate::server::config::Config;
use crate::server::open;
use crate::server::persist::{ENTRY_PUSH, ENTRY_USER};
use crate::server::protocol::*;
use crate::server::push::*;
use crate::server::status::{MuteState, STATUS_DND, STATUS_INVISIBLE, STATUS_NONE, STATUS_ONLINE};
use crate::server::webpush::VapidKey;
use crate::store::{self, Entry, Store};
use crate::ws;

#[test]
fn test_push_registration() {
    let server = push_test_server();
    let mut clients = push_group(&server, 2);
    let mut b = clients.pop().unwrap();
    let mut a = clients.pop().unwrap();
    unlimit_push_registers(&server, &a.user_id);
    let keys = subscription_keys();
    let endpoint = "https://push.example.net/s/abc";
    let web = |extra: Object| -> Object {
        let mut params = web_push_params(endpoint);
        params.extend(extra);
        params
    };
    let cases: Vec<Object> = vec![
        obj! {"kind" => "ext:other", "url" => endpoint},
        // Retired with protocol v11 (§4.9.3).
        obj! {"kind" => "relay", "url" => endpoint},
        obj! {"kind" => "webpush", "subscription_keys" => keys.clone()},
        web(obj! {"url" => "ftp://service.example/a"}),
        web(obj! {"url" => "/relative"}),
        web(obj! {"url" => "https://user:pass@service.example/a"}),
        web(obj! {"url" => "https://service.example/a b"}),
        web(obj! {"push_id" => ""}),
        web(obj! {"push_id" => "has space"}),
        web(obj! {"push_id" => "dot.ted"}),
        web(obj! {"push_id" => "a".repeat(65)}),
        web(obj! {"push_id" => 7i64}),
        obj! {"kind" => "webpush", "url" => endpoint},
        // v10's name for subscription_keys.
        obj! {"kind" => "webpush", "url" => endpoint, "keys" => keys.clone()},
        web(obj! {"subscription_keys" => "abc"}),
        web(obj! {"subscription_keys" => obj! {"p256dh" => keys["p256dh"].clone()}}),
        web(
            obj! {"subscription_keys" => obj! {"p256dh" => "AAAA", "auth" => keys["auth"].clone()}},
        ),
        web(
            obj! {"subscription_keys" => obj! {"p256dh" => keys["p256dh"].clone(), "auth" => "AAAA"}},
        ),
        web(obj! {"triggers" => "mentions"}),
        web(obj! {"triggers" => Json::from(vec![Json::from("mentions"), Json::from(5i64)])}),
        web(obj! {"triggers" => Json::Null}),
        // A triggers list with none this server supports (§4.9.2): empty,
        // only unknown ones, v10's badge, or joined for a user who may not
        // push for it.
        web(obj! {"triggers" => Json::from(Vec::<Json>::new())}),
        web(obj! {"triggers" => list(&["ext:later", "badge"])}),
        web(obj! {"triggers" => list(&["joined"])}),
    ];
    for (i, params) in cases.into_iter().enumerate() {
        a.expect_error(
            "push_register",
            &format!("bad-{i}"),
            params,
            CODE_INVALID_PARAMS,
        );
    }
    // A url rejected for its size is too_large (§1.1).
    a.expect_error(
        "push_register",
        "long-url",
        web_push_params(&format!(
            "https://service.example/{}",
            "a".repeat(MAX_PUSH_URL_BYTES)
        )),
        CODE_TOO_LARGE,
    );
    let registration = |user: &str| {
        server
            .app
            .lock()
            .pushes
            .get(&push_key(user, endpoint))
            .cloned()
    };
    // A registration belongs to its user and url: another user's of the
    // same url is their own, and re-registering replaces only the caller's.
    // Triggers the server does not implement are ignored. The result is
    // the registration's state (§4.9.1).
    let result = a.result(
        "push_register",
        "webpush",
        web(obj! {
            "push_id" => "t65S5XBst9bSDpjJ",
            "triggers" => list(&["mentions", "private", "ext:later", "unknown"]),
        }),
    );
    assert_eq!(result, obj! {"state" => "on"}, "push_register result");
    b.result("push_register", "other", web(Object::new()));
    let first = registration(&a.user_id).expect("webpush registration");
    assert!(
        first.kind == "webpush"
            && first.push_id == "t65S5XBst9bSDpjJ"
            && first.triggers == Trigger::MENTIONS | Trigger::PRIVATE
            && first.keys == test_keys(),
        "webpush registration: {first:?}"
    );
    let other = registration(&b.user_id).expect("other registration");
    assert!(
        other.triggers == Trigger::DEFAULT,
        "other registration: {other:?}"
    );
    a.result(
        "push_register",
        "again",
        web(obj! {"triggers" => list(&["unread"])}),
    );
    let again = registration(&a.user_id).expect("re-registration");
    // The same subscription keys: the same registration, renewed.
    assert!(
        again.generation == first.generation
            && again.push_id.is_empty()
            && again.triggers == Trigger::UNREAD
            && !again.renewed.before(&first.renewed),
        "re-registration: {again:?}"
    );
    // Another spelling of the same endpoint is the same registration.
    a.result(
        "push_register",
        "spelling",
        web(obj! {"url" => "HTTPS://Push.Example.NET:443/s/abc"}),
    );
    let spellings = server.app.lock().sorted_pushes(&a.user_id).len();
    assert_eq!(
        spellings, 1,
        "registrations of one endpoint under two spellings"
    );
    a.expect_error(
        "push_register",
        "long",
        web_push_params(&format!(
            "https://push.example.net/{}",
            "a".repeat(MAX_PUSH_URL_BYTES - "https://push.example.net/".len() + 1)
        )),
        CODE_TOO_LARGE,
    );
    // Unregistering removes only the caller's; an unknown url succeeds.
    a.result(
        "push_unregister",
        "unregister",
        obj! {"url" => "https://PUSH.example.net/s/abc"},
    );
    a.result(
        "push_unregister",
        "unknown",
        obj! {"url" => "https://push.example.net/never"},
    );
    assert!(
        registration(&a.user_id).is_none() && registration(&b.user_id).is_some(),
        "unregister removed the wrong registration"
    );
    // Without url, push_unregister needs kind, so a forgotten url never
    // removes everything; with kind, all of the caller's of that kind go,
    // and a kind this server does not offer has none (§4.9.1).
    a.expect_error(
        "push_unregister",
        "no-url",
        Object::new(),
        CODE_INVALID_PARAMS,
    );
    for i in 0..2 {
        a.result(
            "push_register",
            &format!("kind-{i}"),
            web(obj! {"url" => format!("{endpoint}{i}")}),
        );
    }
    a.result("push_unregister", "other-kind", obj! {"kind" => "webhook"});
    assert_eq!(
        server.app.lock().sorted_pushes(&a.user_id).len(),
        2,
        "after another kind"
    );
    a.result("push_unregister", "by-kind", obj! {"kind" => "webpush"});
    assert!(
        server.app.lock().sorted_pushes(&a.user_id).is_empty()
            && registration(&b.user_id).is_some(),
        "unregistering by kind"
    );

    // A user holds at most five; another replaces the least recently
    // registered, and registering a url again renews it.
    for i in 0..5 {
        a.result(
            "push_register",
            &format!("many-{i}"),
            web(obj! {"url" => format!("{endpoint}{i}")}),
        );
        time::sleep(time::MILLISECOND);
    }
    a.result(
        "push_register",
        "renew",
        web(obj! {"url" => format!("{endpoint}0")}),
    );
    a.result(
        "push_register",
        "sixth",
        web(obj! {"url" => format!("{endpoint}new")}),
    );
    let prefix = format!("{} {endpoint}", a.user_id);
    let urls: Vec<String> = server
        .app
        .lock()
        .sorted_pushes(&a.user_id)
        .iter()
        .map(|k| k.trim_start_matches(&prefix).to_owned())
        .collect();
    assert!(
        urls.len() == 5
            && !urls.contains(&"1".to_owned())
            && urls.contains(&"0".to_owned())
            && urls.contains(&"new".to_owned()),
        "registrations after the sixth: {urls:?}"
    );
    a.expect_quiet();
    b.expect_quiet();
}

#[test]
fn test_push_registrations_expire() {
    let service = new_push_service();
    let server = push_test_server();
    let mut a = push_client(&server);
    add_account(&server, "dora", &[&a]);
    let stale = add_push(
        &server,
        "dora",
        PushRegistration {
            renewed: time::now().add(-time::Duration::from_hours(60 * 24) - time::MINUTE),
            ..web_push(format!("{}/stale", service.url), Trigger::DEFAULT)
        },
    );
    add_push(
        &server,
        "dora",
        PushRegistration {
            renewed: time::now().add(-time::Duration::from_hours(59 * 24)),
            ..web_push(format!("{}/fresh", service.url), Trigger::DEFAULT)
        },
    );
    save(
        &mut a,
        "mention",
        obj! {"body" => obj! {"text" => "@dora", "mentions" => list(&["dora"])}},
    );
    assert_eq!(
        paths(&service.pushes(&server, &mut a)),
        strs(&["/fresh"]),
        "deliveries"
    );
    assert!(
        !server.app.lock().pushes.contains_key(&stale),
        "an expired registration was kept"
    );
}

/// Registrations, with their keys, push_id, and triggers, survive a
/// restart, and so do the VAPID key and the status and mutes the user set
/// (§4.5). A stored status the server does not support loads as "". A
/// registration stored before protocol v11, kind relay, is deleted.
#[test]
fn test_push_and_status_survive_restart() {
    let memory: Arc<dyn Store> = Arc::new(store::Memory::new());
    let relay_url = "https://service.example/erin";
    let stored = crate::server::persist::StoredPush {
        user: "erin".into(),
        kind: "relay".into(),
        url: relay_url.into(),
        triggers: Trigger::DEFAULT.names(),
        renewed: time::now(),
        ..Default::default()
    };
    memory
        .apply(&[
            Entry::put(
                ENTRY_USER,
                "erin",
                br#"{"name":"Erin","passkey":{"handle":"aA=="}}"#.to_vec(),
            ),
            Entry::put(
                ENTRY_USER,
                "finn",
                br#"{"name":"Finn","passkey":{"handle":"aA=="},"status":"invisible"}"#.to_vec(),
            ),
            Entry::put(
                ENTRY_USER,
                "gail",
                br#"{"name":"Gail","passkey":{"handle":"aQ=="},"status":"away"}"#.to_vec(),
            ),
            Entry::put(
                ENTRY_PUSH,
                &push_key("erin", relay_url),
                encode_json(&stored).unwrap(),
            ),
        ])
        .unwrap();
    let dir = TempDir::new("apron-push-");
    let mut server = start_with_store(memory.clone(), &dir);
    let (_, frame) = dial_raw(&server);
    let key = frame["params"].as_object().unwrap()["push"]
        .as_object()
        .unwrap()["webpush"]
        .as_object()
        .unwrap()["vapid_key"]
        .clone();
    {
        let mut st = server.app.lock();
        assert!(
            !st.pushes.contains_key(&push_key("erin", relay_url)),
            "a relay registration was loaded"
        );
        st.add_push_locked(PushRegistration {
            user_id: "erin".into(),
            kind: "webpush".into(),
            url: "https://push.example/s".into(),
            push_id: "p1".into(),
            keys: test_keys(),
            triggers: Trigger::JOINED | Trigger::UNREAD,
            ..PushRegistration::default()
        });
        let (erin, finn, gail) = (
            &st.users["erin"].chosen,
            &st.users["finn"].chosen,
            &st.users["gail"].chosen,
        );
        assert!(
            finn == STATUS_INVISIBLE && gail == STATUS_NONE && erin == STATUS_ONLINE,
            "loaded statuses: erin {erin:?} finn {finn:?} gail {gail:?}"
        );
        let erin = st.users.get_mut("erin").unwrap();
        erin.chosen = STATUS_DND.into();
        erin.mute = MuteState {
            forever: false,
            until: time::now().add(time::HOUR),
        };
        erin.room_mutes.insert(
            "general".into(),
            MuteState {
                forever: true,
                until: Time::default(),
            },
        );
        st.users.get_mut("finn").unwrap().chosen = STATUS_NONE.into();
        st.touch_user("erin");
        st.touch_user("finn");
    }
    server.stop();

    let dir2 = TempDir::new("apron-push-");
    let server = start_with_store(memory.clone(), &dir2);
    let (_, frame) = dial_raw(&server);
    let again = frame["params"].as_object().unwrap()["push"]
        .as_object()
        .unwrap()["webpush"]
        .as_object()
        .unwrap()["vapid_key"]
        .clone();
    assert_eq!(again, key, "VAPID key changed across a restart");
    {
        let st = server.app.lock();
        let web = st.pushes.get(&push_key("erin", "https://push.example/s"));
        assert!(
            web.is_some_and(|w| w.kind == "webpush"
                && w.push_id == "p1"
                && w.triggers == Trigger::JOINED | Trigger::UNREAD
                && w.keys == test_keys()),
            "webpush registration after restart: {web:?}"
        );
        assert!(
            st.pushes.len() == 1,
            "registrations after restart: {:?}",
            st.pushes.keys()
        );
        let erin = &st.users["erin"];
        assert!(
            erin.chosen == STATUS_DND
                && st.users["finn"].chosen == STATUS_NONE
                && erin.mute.active(&time::now())
                && erin.room_mutes["general"].forever,
            "status after restart: {:?} {:?}",
            erin.chosen,
            st.users["finn"].chosen
        );
    }
    let mut stored = Vec::new();
    memory
        .load(&mut |e| {
            if e.kind == ENTRY_PUSH {
                stored.push(e.id);
            }
            Ok(())
        })
        .unwrap();
    stored.sort();
    assert_eq!(
        stored,
        strs(&["erin https://push.example/s"]),
        "stored registrations"
    );
    // A configured VAPID key replaces the stored one, and a malformed one
    // stops the server from starting.
    let configured = VapidKey::generate().unwrap();
    let mut config = default_config();
    config.vapid_private_key = configured.encoded();
    let configured_server = new_test_server(config.clone());
    let public = configured_server
        .app
        .lock()
        .vapid
        .as_ref()
        .unwrap()
        .public
        .clone();
    assert_eq!(
        public, configured.public,
        "the configured VAPID key is not used"
    );
    config.vapid_private_key = "nope".into();
    assert!(open(config).is_err(), "a malformed VAPID key was accepted");
}

/// With push disabled, stored registrations are kept but not loaded;
/// enabled again, they apply.
#[test]
fn test_disabled_push_ignores_stored_registrations() {
    let memory: Arc<dyn Store> = Arc::new(store::Memory::new());
    let url = "https://service.example/erin";
    let stored = crate::server::persist::StoredPush {
        user: "erin".into(),
        kind: "webpush".into(),
        url: url.into(),
        p256dh: RFC8291.ua_public.into(),
        auth: RFC8291.auth.into(),
        triggers: Trigger::DEFAULT.names(),
        renewed: time::now(),
        ..Default::default()
    };
    memory
        .apply(&[
            Entry::put(
                ENTRY_USER,
                "erin",
                br#"{"name":"Erin","passkey":{"handle":"aA=="}}"#.to_vec(),
            ),
            Entry::put(
                ENTRY_PUSH,
                &push_key("erin", url),
                encode_json(&stored).unwrap(),
            ),
        ])
        .unwrap();
    let dir = TempDir::new("apron-push-");
    let mut server = start_with(memory.clone(), &dir, |c: &mut Config| c.disable_push = true);
    assert_eq!(server.app.lock().pushes.len(), 0, "with push disabled");
    server.stop();
    let server = start_with_store(memory, &dir);
    assert_eq!(server.app.lock().pushes.len(), 1, "with push enabled again");
    drop(server);
}

/// push_register is limited to PUSH_REGISTERS_PER_MINUTE a user, across
/// their connections, refused requests included.
#[test]
fn test_push_register_rate_limit() {
    use super::webauthn_test::*;
    let mut config = default_config();
    config.web_authn = Some(test_web_authn());
    let server = new_test_server(config);
    let (mut a, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut a, &mut new_test_authenticator());
    a.drain();
    let token = registered["token"].as_str().unwrap().to_owned();
    let params = web_push_params("https://fcm.googleapis.com/fcm/send/again");
    a.expect_error(
        "push_register",
        "refused",
        obj! {"kind" => "webpush", "url" => "https://service.example/x"},
        CODE_INVALID_PARAMS,
    );
    for i in 1..10 {
        a.result("push_register", &format!("again-{i}"), params.clone());
    }
    let _ = a.ws.close(ws::STATUS_NORMAL_CLOSURE, "bye");
    let (mut second, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    super::helpers::token_auth(&mut second, &token);
    let over = reply(&mut second, "push_register", "over", params);
    let error = over["error"].as_object().expect("an error");
    assert_eq!(error["code"], Json::from(CODE_RETRY_AFTER), "{over:?}");
    assert_eq!(error["message"], Json::from("Push registrations limited"));
    let data = error["data"].as_object().unwrap();
    assert_eq!(data.keys().collect::<Vec<_>>(), ["retry_after"], "data");
    assert!(
        matches!(data["retry_after"], Json::Number(n) if n > 0.0),
        "{data:?}"
    );
}

/// push_register refuses in Cloudflare's order with Cloudflare's texts:
/// kind, triggers, push_id, the url's size, then the url, then the keys.
#[test]
fn test_push_register_refusals() {
    let server = push_test_server();
    let mut c = push_client(&server);
    let keys = subscription_keys();
    let url = "https://push.example.net/p";
    let long = format!(
        "https://push.example.net/{}",
        "x".repeat(MAX_PUSH_URL_BYTES)
    );
    let refusals = [
        (
            obj! {"kind" => "apns", "url" => url},
            CODE_INVALID_PARAMS,
            "Unknown push kind; this server offers webpush and webhook",
        ),
        (
            obj! {"kind" => "webpush", "url" => long.as_str(), "triggers" => list(&["x"; 17]), "push_id" => "a b"},
            CODE_DENIED,
            "triggers lists at most 16 trigger names",
        ),
        (
            obj! {"kind" => "webpush", "url" => long.as_str(), "triggers" => list(&[&"x".repeat(65)])},
            CODE_TOO_LARGE,
            "Trigger names in triggers are at most 64 characters",
        ),
        (
            obj! {"kind" => "webpush", "url" => long.as_str(), "triggers" => list(&["badge"]), "push_id" => "a b"},
            CODE_INVALID_PARAMS,
            "triggers does not select a trigger that this server supports for webpush",
        ),
        (
            obj! {"kind" => "webpush", "url" => long.as_str(), "push_id" => "a b"},
            CODE_INVALID_PARAMS,
            "push_id must be 1 to 64 letters, digits, _ or -",
        ),
        (
            obj! {"kind" => "webpush", "url" => long.as_str(), "subscription_keys" => keys.clone()},
            CODE_TOO_LARGE,
            "url is at most 512 bytes",
        ),
        (
            obj! {"kind" => "webpush", "url" => url},
            CODE_INVALID_PARAMS,
            "subscription_keys is required",
        ),
        (
            obj! {"kind" => "webpush", "url" => url, "subscription_keys" => obj! {"p256dh" => 7i64, "auth" => "x"}},
            CODE_INVALID_PARAMS,
            "subscription_keys.p256dh must be an uncompressed P-256 public key in base64url",
        ),
        (
            obj! {"kind" => "webpush", "url" => url, "subscription_keys" => obj! {"p256dh" => keys["p256dh"].clone(), "auth" => "AAAA"}},
            CODE_INVALID_PARAMS,
            "subscription_keys.auth must be 16 bytes in base64url",
        ),
    ];
    for (i, (params, code, message)) in refusals.into_iter().enumerate() {
        let frame = c.call("push_register", &format!("r{i}"), params);
        assert_eq!(
            frame.get("error"),
            Some(&Json::from(obj! {"code" => code, "message" => message})),
            "{message}"
        );
    }
}

/// A subscription key may carry at most two `=` of padding, as Cloudflare's
/// base64UrlDecode reads it (src/webpush.ts); one with more is refused with
/// the key's own text.
#[test]
fn test_push_register_bounds_key_padding() {
    let server = push_test_server();
    let mut c = push_client(&server);
    unlimit_push_registers(&server, &c.user_id);
    let url = "https://push.example.net/padded";
    let register = |c: &mut TestClient, id: &str, p256dh: String, auth: String| {
        c.call(
            "push_register",
            id,
            obj! {"kind" => "webpush", "url" => url, "subscription_keys" => obj! {"p256dh" => p256dh, "auth" => auth}},
        )
    };
    let (p256dh, auth) = (RFC8291.ua_public.to_owned(), RFC8291.auth.to_owned());
    let refusals = [
        (
            p256dh.clone(),
            format!("{auth}{}", "=".repeat(300)),
            "subscription_keys.auth must be 16 bytes in base64url",
        ),
        (
            p256dh.clone(),
            format!("{auth}==="),
            "subscription_keys.auth must be 16 bytes in base64url",
        ),
        (
            p256dh.clone(),
            format!("{auth}{}", "\n".repeat(300)),
            "subscription_keys.auth must be 16 bytes in base64url",
        ),
        (
            p256dh.clone(),
            format!("{}\n{}", &auth[..10], &auth[10..]),
            "subscription_keys.auth must be 16 bytes in base64url",
        ),
        (
            format!("{p256dh}==="),
            auth.clone(),
            "subscription_keys.p256dh must be an uncompressed P-256 public key in base64url",
        ),
    ];
    for (i, (p256dh, auth, message)) in refusals.into_iter().enumerate() {
        let frame = register(&mut c, &format!("r{i}"), p256dh, auth);
        assert_eq!(
            frame.get("error"),
            Some(&Json::from(
                obj! {"code" => CODE_INVALID_PARAMS, "message" => message}
            )),
            "{i}"
        );
    }
    let frame = register(&mut c, "padded", format!("{p256dh}="), format!("{auth}=="));
    assert_eq!(
        frame.get("result"),
        Some(&Json::from(obj! {"state" => "on"})),
        "{frame:?}"
    );
}

/// A frame a client sent before closing its connection still runs, so the
/// push_unregister of a sign-out takes effect (apron-server-go #35).
#[test]
fn test_frames_sent_before_a_close_still_run() {
    let service = new_push_service();
    let server = push_test_server();
    let mut a = push_client(&server);
    let url = format!("{}/signed-out", service.url);
    a.result("push_register", "register", web_push_params(&url));
    let user_id = a.user_id.clone();
    let count = || server.app.lock().sorted_pushes(&user_id).len();
    assert_eq!(count(), 1, "registered");
    a.write(&obj! {"method" => "push_unregister", "id" => "bye", "params" => obj! {"url" => url.as_str()}});
    let _ = a.ws.close(ws::STATUS_NORMAL_CLOSURE, "signed out");
    let deadline = time::now().add(time::SECOND * 5);
    while !server.app.lock().users[&user_id].clients.is_empty() && time::now().before(&deadline) {
        time::sleep(time::MILLISECOND * 10);
    }
    assert!(
        server.app.lock().users[&user_id].clients.is_empty(),
        "connection still attached"
    );
    assert_eq!(count(), 0, "push_unregister before the close was dropped");
}

/// Two v10 registrations v11 refuses: an empty triggers list, which in v10
/// registered for nothing, and the retired kind relay (§4.9.1, §4.9.2).
#[test]
fn test_push_register_refuses_v10_registrations() {
    let server = push_test_server();
    let mut c = push_client(&server);
    let url = "https://fcm.googleapis.com/fcm/send/v10";
    for (params, message) in [
        (
            obj! {"kind" => "webpush", "url" => url, "subscription_keys" => subscription_keys(), "triggers" => list(&[])},
            "triggers does not select a trigger that this server supports for webpush",
        ),
        (
            obj! {"kind" => "relay", "url" => url},
            "Unknown push kind; this server offers webpush and webhook",
        ),
    ] {
        let frame = c.call("push_register", "v10", params);
        assert_eq!(
            frame.get("error"),
            Some(&Json::from(
                obj! {"code" => CODE_INVALID_PARAMS, "message" => message}
            )),
            "{message}"
        );
    }
    assert!(server.app.lock().pushes.is_empty(), "registered");
}
