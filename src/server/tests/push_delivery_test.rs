//! How pushes are delivered, ported from push_test.go. These cover Web Push
//! encryption, payload size, the daily limit, and the per-host lanes. The
//! service fixture lives in push_test.rs.

use crate::server::host_list::HostList;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use rust_stdlib::net::http::{handler_func, httptest, ResponseWriter};
use rust_stdlib::time::{self, Duration};

use super::helpers::*;
use super::push_test::{
    add_push, go_idle, has_push, list, new_push_service, paths, push_client, push_test_server,
    strs, web_push, without_coalescing,
};
use super::push_test::{decrypt_test_body, test_deliverer, test_keys};
use super::status_test::add_account;
use super::webpush_test::{check_vapid, decode, must_decode, test_subscription};
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::*;
use crate::server::push_delivery::PushDeliverer;
use crate::server::webpush::decrypt_push;

/// webpush deliveries are RFC 8291 ciphertext signed with VAPID (RFC 8292).
#[test]
fn test_web_push_delivery() {
    let service = new_push_service();
    let mut config = default_config();
    config.allow_insecure_push = true;
    config.push_hosts = HostList::Any;
    config.public_url = "https://chat.example".into();
    config.push_delay = Duration::from_secs(0);
    let server = new_test_server(config);
    without_coalescing(&server);
    let (mut c, frame) = dial_raw(&server);
    guest_auth(&mut c);
    make_account(&server, &c.user_id);
    let key = frame["params"].as_object().unwrap()["push"]
        .as_object()
        .unwrap()["webpush"]
        .as_object()
        .unwrap()["vapid_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let (browser, keys) = test_subscription();
    let auth = must_decode(keys["auth"].as_str().unwrap());
    c.result(
        "push_register",
        "web",
        obj! {"kind" => "webpush", "url" => format!("{}/web", service.url), "subscription_keys" => keys.clone(), "push_id" => "web-1"},
    );
    c.result(
        "push_register",
        "second",
        obj! {"kind" => "webpush", "url" => format!("{}/second", service.url), "subscription_keys" => keys.clone(), "push_id" => "second-1"},
    );
    go_idle(&mut c);
    let mut poster = push_client(&server);
    expect_membership(&c, "general", &poster.user_id, true);
    save(
        &mut poster,
        "mention",
        obj! {"body" => obj! {"text" => "hi @guest_1", "format" => "markdown", "mentions" => list(&["guest_1"])}},
    );
    c.notification("message");
    let got = service.pushes(&server, &mut poster);
    assert_eq!(paths(&got), strs(&["/second", "/web"]), "deliveries");
    for request in &got {
        assert!(
            request.header("Content-Encoding") == "aes128gcm"
                && request.header("Content-Type") == "application/octet-stream",
            "{} headers: {:?}",
            request.path,
            request.header
        );
        let payload = decode(&decrypt_push(&request.body, &browser, &auth).expect("decrypt"));
        let message_id = payload["message"].as_object().unwrap()["message_id"].clone();
        let want = obj! {
            "push_id" => format!("{}-1", request.path.trim_start_matches('/')),
            "unread" => 1i64,
            "message" => obj! {
                "message_id" => message_id, "room_id" => "general", "from" => obj! {"user_id" => "guest_2", "name" => "Guest 2"},
                "body" => obj! {"text" => "hi @guest_1", "mentions" => list(&["guest_1"])},
            },
        };
        assert_eq!(payload, want, "{} payload", request.path);
    }
    assert!(
        got[1].header("TTL") == "86400" && got[1].header("Urgency") == "high",
        "webpush headers: {:?}",
        got[1].header
    );
    // The VAPID token is for the endpoint's origin, signed with the key the
    // server frame advertises, with the public URL as its contact.
    let claims = check_vapid(got[1].header("Authorization"), &key);
    assert!(
        claims["aud"] == Json::from(service.url.as_str())
            && claims["sub"] == Json::from("https://chat.example"),
        "claims: {claims:?}"
    );
    // A subscription that answers 404 is removed.
    c.result(
        "push_register",
        "missing",
        obj! {"kind" => "webpush", "url" => format!("{}/web/missing", service.url), "subscription_keys" => keys.clone()},
    );
    save(
        &mut poster,
        "again",
        obj! {"body" => obj! {"text" => "again", "mentions" => list(&["guest_1"])}},
    );
    c.notification("message");
    assert_eq!(
        paths(&service.pushes(&server, &mut poster)),
        strs(&["/second", "/web", "/web/missing"]),
        "deliveries"
    );
    assert!(
        !has_push(&server, &c.user_id, &format!("{}/web/missing", service.url)),
        "a webpush subscription answering 404 was kept"
    );
    // So is one that refuses the server's VAPID key with 403, as after a
    // key change.
    c.result(
        "push_register",
        "forbidden",
        obj! {"kind" => "webpush", "url" => format!("{}/web/forbidden", service.url), "subscription_keys" => keys.clone()},
    );
    save(
        &mut poster,
        "third",
        obj! {"body" => obj! {"text" => "third", "mentions" => list(&["guest_1"])}},
    );
    c.notification("message");
    assert_eq!(
        paths(&service.pushes(&server, &mut poster)),
        strs(&["/second", "/web", "/web/forbidden"]),
        "deliveries"
    );
    assert!(
        !has_push(
            &server,
            &c.user_id,
            &format!("{}/web/forbidden", service.url)
        ),
        "a webpush subscription answering 403 was kept"
    );
}

#[test]
fn test_push_payload_fits_in_limit() {
    let mut snapshot = obj! {
        "message_id" => "1724803200042", "log_id" => "1724803200043", "room_id" => "general",
        "from" => obj! {"user_id" => "alice", "name" => "Alice"},
        "reply_to" => obj! {"message_id" => "1724803200001"},
        "body" => obj! {"text" => "short", "format" => "markdown", "embeds" => Json::from(vec![Json::from(obj! {"kind" => "upload"})])},
        "ext" => obj! {"x" => 1i64},
    };
    let decode_payload = |payload: Vec<u8>| -> Object {
        assert!(
            payload.len() <= MAX_PUSH_PAYLOAD_BYTES,
            "payload of {} bytes",
            payload.len()
        );
        decode(&payload)
    };
    let body_of = |value: &Object| {
        value["message"].as_object().unwrap()["body"]
            .as_object()
            .unwrap()
            .clone()
    };
    let got = decode_payload(push_payload("p", 3, &snapshot));
    let want = obj! {"push_id" => "p", "unread" => 3i64, "message" => obj! {
        "message_id" => "1724803200042", "room_id" => "general", "from" => obj! {"user_id" => "alice", "name" => "Alice"},
        "reply_to" => obj! {"message_id" => "1724803200001"}, "body" => obj! {"text" => "short"},
    }};
    assert_eq!(got, want, "payload");
    // Text is cut to 200 code points, the last of them `…`.
    snapshot.insert("body".into(), obj! {"text" => "e".repeat(700)}.into());
    let text = body_of(&decode_payload(push_payload("", 0, &snapshot)))["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let runes: Vec<char> = text.chars().collect();
    assert!(
        runes.len() == 200 && runes.last() == Some(&'…'),
        "truncated text: {} runes",
        runes.len()
    );
    // Mentions go first.
    let many: Vec<String> = (0..200)
        .map(|i| format!("a_rather_long_user_id_{i}"))
        .collect();
    snapshot.insert(
        "body".into(),
        obj! {"text" => "hi", "mentions" => many}.into(),
    );
    assert_eq!(
        body_of(&decode_payload(push_payload("", 0, &snapshot))),
        obj! {"text" => "hi"},
        "body without mentions"
    );
    // Then text is shortened to fit, which takes a long name besides: 200
    // code points of text alone always fit.
    snapshot.insert(
        "body".into(),
        obj! {"text" => "\u{2028}".repeat(MAX_PUSH_TEXT_RUNES)}.into(),
    );
    snapshot.insert(
        "from".into(),
        obj! {"user_id" => "alice", "name" => "\\".repeat(900)}.into(),
    );
    let payload = push_payload("", 0, &snapshot);
    let size = payload.len();
    let text = body_of(&decode_payload(payload))["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        text.ends_with('…') && size >= MAX_PUSH_PAYLOAD_BYTES - 16,
        "shortened text: {size} bytes of payload"
    );
    // Then body goes, from keeps only user_id, and reply_to goes.
    snapshot.insert("body".into(), obj! {"text" => "hi"}.into());
    snapshot.insert(
        "from".into(),
        obj! {"user_id" => "alice", "name" => "\\".repeat(3000)}.into(),
    );
    let value = decode_payload(push_payload("", 0, &snapshot));
    let message = value["message"].as_object().unwrap();
    assert!(
        !message.contains_key("body")
            && message["from"] == Json::from(obj! {"user_id" => "alice"})
            && message.contains_key("reply_to"),
        "message without body and name: {message:?}"
    );
}

/// A user gets at most MAX_PUSHES_PER_USER_DAY pushes a day, each charged
/// when it is sent, as Cloudflare's claim charges it: one its endpoint
/// refuses counts too.
#[test]
fn test_pushes_per_user_day() {
    let service = new_push_service();
    let server = push_test_server();
    let mut a = push_client(&server);
    add_account(&server, "dora", &[&a]);
    add_push(
        &server,
        "dora",
        web_push(format!("{}/broken/missing", service.url), Trigger::DEFAULT),
    );
    let mention = |a: &mut TestClient| -> usize {
        let id = a.next_id("mention");
        save(
            a,
            &id,
            obj! {"body" => obj! {"text" => "@dora", "mentions" => list(&["dora"])}},
        );
        service.pushes(&server, a).len()
    };
    let today = || {
        let mut st = server.app.lock();
        st.users
            .get_mut("dora")
            .unwrap()
            .pushes_today_locked(&time::now())
    };
    // A refused delivery counts (and 404 forgets the registration).
    assert_eq!(mention(&mut a), 1, "deliveries");
    assert_eq!(today(), 1, "a refused push was not charged");
    add_push(
        &server,
        "dora",
        web_push(format!("{}/dora", service.url), Trigger::DEFAULT),
    );
    assert_eq!(mention(&mut a), 1, "deliveries");
    assert_eq!(today(), 2, "an accepted push was not charged");
    server
        .app
        .lock()
        .users
        .get_mut("dora")
        .unwrap()
        .pushes_today = MAX_PUSHES_PER_USER_DAY;
    assert_eq!(mention(&mut a), 0, "deliveries past the daily cap");
    // A new day starts over.
    server.app.lock().users.get_mut("dora").unwrap().push_day = "2000-01-01".into();
    assert_eq!(mention(&mut a), 1, "deliveries on a new day");
}

/// Deliveries still on their way count toward MAX_PUSHES_PER_USER_DAY, so
/// one round to several registrations cannot pass it: at one push short of
/// the cap, a count push to five registrations makes one POST.
#[test]
fn test_pushes_per_user_day_counts_deliveries_in_flight() {
    let service = new_push_service();
    let server = push_test_server();
    let mut poster = push_client(&server);
    add_account(&server, "dora", &[&poster]);
    for i in 0..MAX_PUSHES_PER_USER {
        add_push(
            &server,
            "dora",
            web_push(format!("{}/dora/{i}", service.url), Trigger::UNREAD),
        );
    }
    {
        let mut st = server.app.lock();
        let dora = st.users.get_mut("dora").unwrap();
        dora.pushes_today_locked(&time::now());
        dora.pushes_today = MAX_PUSHES_PER_USER_DAY - 1;
    }
    save(&mut poster, "post", obj! {"body" => obj! {"text" => "hi"}});
    let delivered = service.pushes(&server, &mut poster).len();
    let today = server
        .app
        .lock()
        .users
        .get_mut("dora")
        .unwrap()
        .pushes_today_locked(&time::now());
    assert!(
        delivered == 1 && today == MAX_PUSHES_PER_USER_DAY,
        "deliveries {delivered}, pushes today {today}"
    );
}

/// Fills the host's lane of deliverer with deliveries to busy_url that the
/// service holds until released, and waits until it has them all.
fn fill_lane(deliverer: &Arc<PushDeliverer>, busy_url: &str, started: impl Fn() -> bool) {
    for _ in 0..MAX_PUSH_PER_HOST {
        deliverer.deliver(
            PushRegistration {
                user_id: "filler".into(),
                url: busy_url.to_owned(),
                keys: test_keys(),
                ..PushRegistration::default()
            },
            b"{}".to_vec(),
            "normal",
            String::new(),
            true,
            Box::new(|_| {}),
        );
    }
    let deadline = time::now().add(time::SECOND * 2);
    while time::now().before(&deadline) && !started() {
        time::sleep(time::MILLISECOND * 5);
    }
}

/// A gate the test relays hold requests at until it opens.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    cv: std::sync::Condvar,
}

impl Gate {
    fn wait(&self) {
        let open = self.open.lock().unwrap();
        let _unused = self
            .cv
            .wait_timeout_while(open, std::time::Duration::from_secs(15), |open| !*open)
            .unwrap();
    }

    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

/// Badge deliveries for one registration that have not started give way to
/// the latest; lanes are per host, ignoring case.
#[test]
fn test_push_deliveries_coalesce_badges() {
    let release = Arc::new(Gate::default());
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let (gate, seen) = (release.clone(), bodies.clone());
    let mut service = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        let plain = decrypt_test_body(&body).unwrap_or_default();
        seen.lock()
            .unwrap()
            .push(String::from_utf8_lossy(&plain).into_owned());
        gate.wait();
    }))
    .unwrap();
    let deliverer = test_deliverer(true);
    // Fill the host's lane so later deliveries wait.
    let local = service.url.replace("127.0.0.1", "localhost");
    fill_lane(&deliverer, &format!("{local}/busy"), || {
        bodies.lock().unwrap().len() == MAX_PUSH_PER_HOST
    });
    let upper = service.url.replace("127.0.0.1", "LocalHost");
    for i in 0..3 {
        deliverer.deliver(
            PushRegistration {
                user_id: "u".into(),
                url: format!("{upper}/badge"),
                keys: test_keys(),
                ..PushRegistration::default()
            },
            i.to_string().into_bytes(),
            "low",
            format!("u {upper}/badge"),
            true,
            Box::new(|_| {}),
        );
    }
    let (lanes, queued) = (deliverer.lanes(), deliverer.queued_for("u"));
    release.release();
    deliverer.wait();
    service.close();
    assert!(
        lanes == 1 && queued == 1,
        "lanes {lanes}, queued badge deliveries {queued}"
    );
    let bodies = bodies.lock().unwrap();
    assert!(
        bodies.contains(&"2".to_owned())
            && !bodies.contains(&"0".to_owned())
            && !bodies.contains(&"1".to_owned()),
        "delivered bodies: {bodies:?}"
    );
}

#[test]
fn test_push_lanes_isolate_stalled_relays() {
    let release = Arc::new(Gate::default());
    let stalled = Arc::new(AtomicI32::new(0));
    let (gate, count) = (release.clone(), stalled.clone());
    let mut slow = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, _r| {
        count.fetch_add(1, Ordering::SeqCst);
        gate.wait();
    }))
    .unwrap();
    let (tx, delivered) = channel::<()>();
    let tx = Mutex::new(tx);
    let mut fast = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, _r| {
        let _ = tx.lock().unwrap().send(());
        w.write_header(204);
    }))
    .unwrap();
    let deliverer = test_deliverer(true);
    let finish = |slow: &mut httptest::Server, fast: &mut httptest::Server| {
        release.release();
        deliverer.wait();
        slow.close();
        fast.close();
    };
    let deliver = |user: &str, url: String| {
        deliverer.deliver(
            PushRegistration {
                user_id: user.into(),
                url,
                keys: test_keys(),
                ..PushRegistration::default()
            },
            b"{}".to_vec(),
            "normal",
            String::new(),
            true,
            Box::new(|_| {}),
        );
    };

    // One user queues at most MAX_PUSH_QUEUED_PER_USER deliveries.
    for _ in 0..MAX_PUSH_QUEUED_PER_USER + 5 {
        deliver("spammer", format!("{}/slow", slow.url));
    }
    let queued = deliverer.queued_for("spammer");
    for i in 0..MAX_CONCURRENT_PUSH_POST {
        deliver(&format!("user{i}"), format!("{}/slow", slow.url));
    }
    let deadline = time::now().add(time::SECOND);
    while (stalled.load(Ordering::SeqCst) as usize) < MAX_PUSH_PER_HOST
        && time::now().before(&deadline)
    {
        time::sleep(time::MILLISECOND * 10);
    }
    let concurrent = stalled.load(Ordering::SeqCst) as usize;
    // Another push host has its own lane.
    deliver("victim", format!("{}/fast", fast.url));
    let reached = delivered
        .recv_timeout(std::time::Duration::from_secs(2))
        .is_ok();
    finish(&mut slow, &mut fast);
    assert_eq!(
        queued, MAX_PUSH_QUEUED_PER_USER,
        "queued deliveries for one user"
    );
    assert_eq!(
        concurrent, MAX_PUSH_PER_HOST,
        "concurrent deliveries to one host"
    );
    assert!(
        reached,
        "a stalled push host blocked delivery to another host"
    );
}

/// A count-only delivery that replaces one still queued goes with the
/// registration as it is now, not as it was when the first was queued.
#[test]
fn test_coalesced_badge_uses_latest_registration() {
    let release = Arc::new(Gate::default());
    let seen = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let (gate, received) = (release.clone(), seen.clone());
    let mut service = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        let topic = r.header.get("Topic").unwrap_or("").to_owned();
        received.lock().unwrap().insert(r.url.path.clone(), topic);
        let _ = body;
        gate.wait();
    }))
    .unwrap();
    let deliverer = test_deliverer(true);
    fill_lane(&deliverer, &format!("{}/busy", service.url), || {
        !seen.lock().unwrap().is_empty()
    });
    let key = format!("u {}/badge", service.url);
    for path in ["old", "new"] {
        deliverer.deliver(
            PushRegistration {
                user_id: "u".into(),
                url: format!("{}/badge/{path}", service.url),
                keys: test_keys(),
                ..PushRegistration::default()
            },
            b"{}".to_vec(),
            "normal",
            key.clone(),
            true,
            Box::new(|_| {}),
        );
    }
    release.release();
    deliverer.wait();
    service.close();
    let seen = seen.lock().unwrap();
    assert!(
        !seen.contains_key("/badge/old")
            && seen.get("/badge/new").map(String::as_str) == Some("unread"),
        "count-only deliveries: {seen:?}"
    );
}

/// A registration whose delivery fails is `failing`, with why, until a
/// delivery succeeds; registering it again keeps its state (§4.9.1).
#[test]
fn test_push_register_reports_failing_deliveries() {
    let service = new_push_service();
    let server = push_test_server();
    let mut c = push_client(&server);
    let url = format!("{}/flaky", service.url);
    let register = |c: &mut TestClient, id: &str| {
        let mut params = super::push_test::web_push_params(&url);
        params.insert("triggers".into(), list(&["unread"]));
        c.result("push_register", id, params)
    };
    assert_eq!(register(&mut c, "first"), obj! {"state" => "on"});
    service.failing.store(true, Ordering::SeqCst);
    let mut poster = push_client(&server);
    expect_membership(&c, "general", &poster.user_id, true);
    save(&mut poster, "post", obj! {"body" => obj! {"text" => "hi"}});
    c.notification("message");
    assert_eq!(service.pushes(&server, &mut poster).len(), 1, "count push");
    assert_eq!(
        register(&mut c, "failing"),
        obj! {"state" => "failing", "reason" => "delivery: HTTP 500 from the push service"}
    );
    service.failing.store(false, Ordering::SeqCst);
    save(
        &mut poster,
        "again",
        obj! {"body" => obj! {"text" => "again"}},
    );
    c.notification("message");
    assert_eq!(service.pushes(&server, &mut poster).len(), 1, "count push");
    assert_eq!(register(&mut c, "on"), obj! {"state" => "on"});
}

/// Registers `{service}/sub` with the trigger `unread`, has the service
/// answer each delivery with the next of `statuses`, holding the last until
/// the url is registered again, with new subscription keys where new_keys,
/// and returns the registration afterwards, if still held, with what
/// registering it once more reports.
fn renew_during_delivery(
    statuses: &'static [u16],
    new_keys: bool,
) -> (Object, Option<PushRegistration>) {
    let release = Arc::new(Gate::default());
    let (tx, arrived) = channel::<()>();
    let tx = Mutex::new(tx);
    let answered = Arc::new(AtomicI32::new(0));
    let gate = release.clone();
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, _r| {
        let n = answered.fetch_add(1, Ordering::SeqCst) as usize;
        let _ = tx.lock().unwrap().send(());
        if n + 1 == statuses.len() {
            gate.wait();
        }
        w.write_header(statuses[n.min(statuses.len() - 1)]);
    }))
    .unwrap();
    let server = push_test_server();
    let mut c = push_client(&server);
    unlimit_push_registers(&server, &c.user_id);
    let url = format!("{}/sub", service.url);
    let register = |c: &mut TestClient, id: &str| {
        let mut params = super::push_test::web_push_params(&url);
        params.insert("triggers".into(), list(&["unread"]));
        c.result("push_register", id, params)
    };
    register(&mut c, "first");
    let mut poster = push_client(&server);
    expect_membership(&c, "general", &poster.user_id, true);
    for (i, _) in statuses.iter().enumerate() {
        let id = format!("post-{i}");
        save(&mut poster, &id, obj! {"body" => obj! {"text" => "hi"}});
        c.notification("message");
        arrived
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a delivery");
        if i + 1 < statuses.len() {
            poster.drain();
            server.app.push.wait();
        }
    }
    if new_keys {
        let mut params = super::push_test::web_push_params(&url);
        params.insert("subscription_keys".into(), test_subscription().1.into());
        params.insert("triggers".into(), list(&["unread"]));
        c.result("push_register", "renewed", params);
    } else {
        register(&mut c, "renewed");
    }
    release.release();
    server.app.push.wait();
    service.close();
    let held = server
        .app
        .lock()
        .pushes
        .get(&push_key(&c.user_id, &url))
        .cloned();
    let state = if held.is_some() && !new_keys {
        register(&mut c, "after")
    } else {
        Object::new()
    };
    (state, held)
}

/// A delivery's outcome applies to the registration it was sent for when
/// the client registers the same subscription again before the answer, as
/// on Cloudflare, which matches the outcome on user, url and p256dh
/// (§4.9.1): a 410 forgets it.
#[test]
fn test_gone_answer_survives_renewing_the_same_subscription() {
    let (_, held) = renew_during_delivery(&[410], false);
    assert!(
        held.is_none(),
        "a 410 left the renewed subscription registered"
    );
}

/// As above: a 429 makes it `failing`.
#[test]
fn test_failed_answer_survives_renewing_the_same_subscription() {
    let (state, _) = renew_during_delivery(&[429], false);
    assert_eq!(
        state,
        obj! {"state" => "failing", "reason" => "delivery: HTTP 429 from the push service"},
    );
}

/// As above: a success ends its `failing`, and records the count the
/// endpoint has.
#[test]
fn test_accepted_answer_survives_renewing_the_same_subscription() {
    let (state, held) = renew_during_delivery(&[500, 201], false);
    assert_eq!(state, obj! {"state" => "on"});
    let p = held.expect("registered");
    assert!(
        p.sent == 2 && p.accepted == 2 && p.last_unread == 2 && !p.in_flight,
        "{p:?}"
    );
}

/// A 410 for a subscription forgets only it: the url registered again with
/// new keys meanwhile stays, as Cloudflare deletes only the row that still
/// has the keys pushed to.
#[test]
fn test_gone_answer_spares_a_new_subscription_of_the_url() {
    let (_, held) = renew_during_delivery(&[410], true);
    assert!(
        held.is_some(),
        "a 410 for the old keys removed the new subscription"
    );
}

/// A registration's `failing` and why are kept in the store, as on
/// Cloudflare (src/store/push.ts, notePushDeliveries): a restart keeps
/// them until a delivery succeeds, and that `on` is kept too (§4.9.1).
#[test]
fn test_failing_state_survives_restart() {
    let service = new_push_service();
    let dir = TempDir::new("apron-push-");
    let path = format!("{dir}/aprond.db");
    let open =
        || -> Arc<dyn crate::store::Store> { Arc::new(crate::store::SQLite::open(&path).unwrap()) };
    let start = || {
        let server = super::persist_test::start_with(open(), &format!("{dir}/uploads"), |c| {
            c.allow_insecure_push = true;
            c.push_hosts = HostList::Any;
            c.push_delay = Duration::from_secs(0);
        });
        server.app.lock().badge_delay = Duration::from_secs(0);
        without_coalescing(&server);
        server
    };
    let url = format!("{}/flaky", service.url);
    let state = |server: &TestServer, user_id: &str| {
        server.app.lock().pushes[&push_key(user_id, &url)].state()
    };
    let post = |server: &TestServer| {
        let mut poster = push_client(server);
        save(&mut poster, "post", obj! {"body" => obj! {"text" => "hi"}});
        assert_eq!(service.pushes(server, &mut poster).len(), 1, "count push");
    };

    let mut server = start();
    let mut c = push_client(&server);
    let user_id = c.user_id.clone();
    let mut params = super::push_test::web_push_params(&url);
    params.insert("triggers".into(), list(&["unread"]));
    c.result("push_register", "push", params);
    service.failing.store(true, Ordering::SeqCst);
    post(&server);
    let failing =
        obj! {"state" => "failing", "reason" => "delivery: HTTP 500 from the push service"};
    assert_eq!(state(&server, &user_id), failing, "before the restart");
    drop(c);
    server.stop();

    let mut server = start();
    assert_eq!(state(&server, &user_id), failing, "after a restart");
    service.failing.store(false, Ordering::SeqCst);
    post(&server);
    assert_eq!(
        state(&server, &user_id),
        obj! {"state" => "on"},
        "after a success"
    );
    server.stop();

    let server = start();
    assert_eq!(
        state(&server, &user_id),
        obj! {"state" => "on"},
        "after a success and a restart"
    );
}

/// Hands two pushes to one registration, in one batch or (`apart`) in
/// two, has the service answer the newer
/// with `newer` and, only once that outcome is applied, the older with
/// `older`, and returns the registration afterwards, if still held.
fn reversed_outcomes(older: u16, newer: u16, apart: bool) -> Option<PushRegistration> {
    let release = Arc::new(Gate::default());
    let gate = release.clone();
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        if decrypt_test_body(&body).as_deref() == Some(b"older".as_slice()) {
            gate.wait();
            w.write_header(older);
        } else {
            w.write_header(newer);
        }
    }))
    .unwrap();
    let server = push_test_server();
    let c = push_client(&server);
    let key = add_push(
        &server,
        &c.user_id,
        web_push(format!("{}/sub", service.url), Trigger::UNREAD),
    );
    {
        let mut st = server.app.lock();
        st.deliver_push_locked(&key, 1, b"older".to_vec(), "normal", false, apart);
        st.deliver_push_locked(&key, 2, b"newer".to_vec(), "normal", false, true);
    }
    let deadline = time::now().add(time::SECOND * 5);
    while server.app.push.queued_for(&c.user_id) > 1 && time::now().before(&deadline) {
        time::sleep(time::MILLISECOND * 5);
    }
    let newer_done = server.app.push.queued_for(&c.user_id) == 1;
    release.release();
    server.app.push.wait();
    service.close();
    assert!(newer_done, "the newer push was not answered first");
    let held = server.app.lock().pushes.get(&key).cloned();
    held
}

/// Only the last push of a batch to a registration decides its state, as
/// Cloudflare's deliverPushes notes a registration by its last push
/// (§4.9.1): the batch's earlier push, its 429 answered after the last's
/// 201, leaves it `on`.
#[test]
fn test_older_failure_answered_late_keeps_registration_on() {
    let p = reversed_outcomes(429, 201, false).expect("registered");
    assert!(
        p.failing.is_none() && p.last_unread == 2 && !p.in_flight,
        "{p:?}"
    );
}

/// As above: an older push's 410 answered late keeps the registration.
#[test]
fn test_older_gone_answered_late_keeps_registration() {
    assert!(
        reversed_outcomes(410, 201, false).is_some(),
        "an older push's 410 removed the registration"
    );
}

/// As above: an older push's 201 answered after the newer's 500 leaves it
/// `failing`.
#[test]
fn test_older_success_answered_late_keeps_registration_failing() {
    let p = reversed_outcomes(201, 500, false).expect("registered");
    assert_eq!(
        p.failing.as_deref(),
        Some("delivery: HTTP 500 from the push service"),
        "{p:?}"
    );
}

/// A count-only push that replaces one still waiting takes no more of the
/// day's allowance, so at the cap's last push a newer count replaces the
/// older rather than being refused (Cloudflare's Topic: a count supersedes
/// one not yet delivered).
#[test]
fn test_count_replacing_a_waiting_one_passes_the_daily_cap() {
    let release = Arc::new(Gate::default());
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let (gate, seen) = (release.clone(), bodies.clone());
    let mut service = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        let plain = decrypt_test_body(&body).unwrap_or_default();
        seen.lock()
            .unwrap()
            .push(String::from_utf8_lossy(&plain).into_owned());
        if r.url.path == "/busy" {
            gate.wait();
        }
    }))
    .unwrap();
    let server = push_test_server();
    let c = push_client(&server);
    let key = add_push(
        &server,
        &c.user_id,
        web_push(format!("{}/badge", service.url), Trigger::UNREAD),
    );
    fill_lane(&server.app.push, &format!("{}/busy", service.url), || {
        bodies.lock().unwrap().len() == MAX_PUSH_PER_HOST
    });
    {
        let mut st = server.app.lock();
        let u = st.users.get_mut(&c.user_id).unwrap();
        u.pushes_today_locked(&time::now());
        u.pushes_today = MAX_PUSHES_PER_USER_DAY - 1;
        st.deliver_push_locked(&key, 5, b"5".to_vec(), "normal", true, true);
        st.deliver_push_locked(&key, 6, b"6".to_vec(), "normal", true, true);
    }
    let queued = server.app.push.queued_for(&c.user_id);
    release.release();
    server.app.push.wait();
    service.close();
    let bodies = bodies.lock().unwrap();
    assert!(
        queued == 1 && bodies.contains(&"6".to_owned()) && !bodies.contains(&"5".to_owned()),
        "queued {queued}, delivered bodies: {bodies:?}"
    );
}

/// Hands a push for `invited` to a service that answers `status` only after
/// `invited` is renamed `renamed`, and returns the server, the moved
/// registration's key, and what was on its way for `invited` and `renamed`
/// after the rename.
fn rename_during_delivery(status: u16) -> (TestServer, String, (usize, usize)) {
    let release = Arc::new(Gate::default());
    let gate = release.clone();
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, _r| {
        gate.wait();
        w.write_header(status);
    }))
    .unwrap();
    let server = new_test_server(super::purge_test::account_config());
    let mut admin = admin(&server);
    private_reply(&mut admin, "/invite-token invited");
    let url = format!("{}/sub", service.url);
    let key = add_push(&server, "invited", web_push(url.clone(), Trigger::UNREAD));
    server
        .app
        .lock()
        .deliver_push_locked(&key, 3, b"3".to_vec(), "normal", false, true);
    private_reply(&mut admin, "/rename invited renamed");
    let queued = (
        server.app.push.queued_for("invited"),
        server.app.push.queued_for("renamed"),
    );
    release.release();
    server.app.push.wait();
    service.close();
    (server, push_key("renamed", &url), queued)
}

/// A rename while a push is on its way moves it with the registration, as
/// Cloudflare moves a user's pending push work and limits (moveUserState):
/// it counts toward the new user_id's allowance. Its outcome changes no
/// state, as Cloudflare matches it on the old user_id, but no longer leaves
/// the moved registration waiting on it.
#[test]
fn test_rename_moves_a_push_on_its_way() {
    let (server, key, queued) = rename_during_delivery(429);
    assert_eq!(queued, (0, 1), "deliveries on their way, old and new");
    assert_eq!(server.app.push.queued_for("renamed"), 0, "after the answer");
    let p = server.app.lock().pushes[&key].clone();
    assert!(!p.in_flight && p.failing.is_none(), "{p:?}");
}

/// As above: a push accepted after the rename counts toward the renamed
/// user's day.
#[test]
fn test_rename_charges_an_accepted_push_to_the_new_user_id() {
    let (server, key, _) = rename_during_delivery(201);
    let mut st = server.app.lock();
    let today = st
        .users
        .get_mut("renamed")
        .unwrap()
        .pushes_today_locked(&time::now());
    let p = st.pushes[&key].clone();
    drop(st);
    assert!(today == 1 && !p.in_flight, "pushes today {today}, {p:?}");
}

/// A count still waiting when its user is renamed gives way to a newer
/// count for the moved registration, as before the rename.
#[test]
fn test_rename_keeps_a_waiting_count_replaceable() {
    let release = Arc::new(Gate::default());
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let (gate, seen) = (release.clone(), bodies.clone());
    let mut service = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        let plain = decrypt_test_body(&body).unwrap_or_default();
        seen.lock()
            .unwrap()
            .push(String::from_utf8_lossy(&plain).into_owned());
        if r.url.path == "/busy" {
            gate.wait();
        }
    }))
    .unwrap();
    let server = new_test_server(super::purge_test::account_config());
    let mut admin = admin(&server);
    private_reply(&mut admin, "/invite-token invited");
    let url = format!("{}/badge", service.url);
    let key = add_push(&server, "invited", web_push(url.clone(), Trigger::UNREAD));
    fill_lane(&server.app.push, &format!("{}/busy", service.url), || {
        bodies.lock().unwrap().len() == MAX_PUSH_PER_HOST
    });
    server
        .app
        .lock()
        .deliver_push_locked(&key, 5, b"5".to_vec(), "normal", true, true);
    private_reply(&mut admin, "/rename invited renamed");
    server.app.lock().deliver_push_locked(
        &push_key("renamed", &url),
        6,
        b"6".to_vec(),
        "normal",
        true,
        true,
    );
    let queued = server.app.push.queued_for("renamed");
    release.release();
    server.app.push.wait();
    service.close();
    let bodies = bodies.lock().unwrap();
    assert!(
        queued == 1 && bodies.contains(&"6".to_owned()) && !bodies.contains(&"5".to_owned()),
        "queued {queued}, delivered bodies: {bodies:?}"
    );
}

/// A count back to the one the endpoint last accepted, while another waits
/// to be sent, is sent: it takes the waiting count's place, which would
/// otherwise land last and stay.
#[test]
fn test_count_back_to_the_accepted_one_replaces_a_waiting_count() {
    let release = Arc::new(Gate::default());
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let (gate, seen) = (release.clone(), bodies.clone());
    let mut service = httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        if r.url.path == "/busy" {
            seen.lock().unwrap().push(String::new());
            gate.wait();
        } else if let Some(plain) = decrypt_test_body(&body) {
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&plain).into_owned());
        }
    }))
    .unwrap();
    let server = push_test_server();
    let c = push_client(&server);
    let key = add_push(
        &server,
        &c.user_id,
        web_push(format!("{}/badge", service.url), Trigger::UNREAD),
    );
    fill_lane(&server.app.push, &format!("{}/busy", service.url), || {
        bodies.lock().unwrap().len() == MAX_PUSH_PER_HOST
    });
    let badge = |count: i64| {
        let mut st = server.app.lock();
        st.users.get_mut(&c.user_id).unwrap().unread =
            Some([("general".to_owned(), count)].into_iter().collect());
        st.badge_locked(&c.user_id, &time::now());
    };
    server.app.lock().pushes.get_mut(&key).unwrap().last_unread = 5;
    badge(6);
    badge(5);
    release.release();
    server.app.push.wait();
    service.close();
    let sent: Vec<String> = bodies
        .lock()
        .unwrap()
        .iter()
        .filter(|b| !b.is_empty())
        .cloned()
        .collect();
    assert!(
        sent.len() == 1 && sent[0].contains(r#""unread":5"#),
        "counts the endpoint received: {sent:?}"
    );
}

/// A push is charged when it is sent, as Cloudflare's claim charges it, so
/// a rename and then the registration's removal before the answer leave
/// the charge with the renamed user.
#[test]
fn test_push_charged_before_a_rename_stays_with_the_renamed_user() {
    let release = Arc::new(Gate::default());
    let gate = release.clone();
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, _r| {
        gate.wait();
        w.write_header(201);
    }))
    .unwrap();
    let server = new_test_server(super::purge_test::account_config());
    let mut admin = admin(&server);
    private_reply(&mut admin, "/invite-token invited");
    let url = format!("{}/sub", service.url);
    let key = add_push(&server, "invited", web_push(url.clone(), Trigger::UNREAD));
    server
        .app
        .lock()
        .deliver_push_locked(&key, 3, b"3".to_vec(), "normal", false, true);
    private_reply(&mut admin, "/rename invited renamed");
    server
        .app
        .lock()
        .remove_push_locked(&push_key("renamed", &url));
    release.release();
    server.app.push.wait();
    service.close();
    let today = server
        .app
        .lock()
        .users
        .get_mut("renamed")
        .unwrap()
        .pushes_today_locked(&time::now());
    assert_eq!(today, 1, "pushes today for the renamed user");
}

/// Batches are noted each on its own, as Cloudflare's deliverPushes notes
/// them: a 410 for one batch removes the registration although a later
/// batch's push is still on its way.
#[test]
fn test_gone_removes_the_registration_with_a_later_push_on_its_way() {
    let release = Arc::new(Gate::default());
    let gate = release.clone();
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, r| {
        let body = r
            .body
            .as_ref()
            .map(|b| b.read_all().unwrap())
            .unwrap_or_default();
        if decrypt_test_body(&body).as_deref() == Some(b"newer".as_slice()) {
            gate.wait();
            w.write_header(201);
        } else {
            w.write_header(410);
        }
    }))
    .unwrap();
    let server = push_test_server();
    let c = push_client(&server);
    let key = add_push(
        &server,
        &c.user_id,
        web_push(format!("{}/sub", service.url), Trigger::UNREAD),
    );
    {
        let mut st = server.app.lock();
        st.deliver_push_locked(&key, 1, b"older".to_vec(), "normal", false, true);
        st.deliver_push_locked(&key, 2, b"newer".to_vec(), "normal", false, true);
    }
    let deadline = time::now().add(time::SECOND * 5);
    while server.app.lock().pushes.contains_key(&key) && time::now().before(&deadline) {
        time::sleep(time::MILLISECOND * 5);
    }
    let removed = !server.app.lock().pushes.contains_key(&key);
    release.release();
    server.app.push.wait();
    service.close();
    assert!(removed, "the 410 waited on the later push");
}

/// Across batches each is noted on its own, as Cloudflare does, and an
/// older batch sent to a healthy registration recovers nothing: its 201
/// answered after a newer batch's 429 leaves it `failing`.
#[test]
fn test_older_batch_success_answered_late_does_not_recover() {
    let p = reversed_outcomes(201, 429, true).expect("registered");
    assert_eq!(
        p.failing.as_deref(),
        Some("delivery: HTTP 429 from the push service"),
        "{p:?}"
    );
}

/// A batch the day's cap cuts short is noted by the last push it sent: at
/// one push short of the cap with two read cursors waiting, the one read
/// push sent decides, so its 410 forgets the registration.
#[test]
fn test_batch_cut_short_by_the_cap_is_noted_by_its_last_push_sent() {
    let mut service = httptest::Server::new(handler_func(move |w: &mut dyn ResponseWriter, _r| {
        w.write_header(410);
    }))
    .unwrap();
    let server = push_test_server();
    let c = push_client(&server);
    let key = add_push(
        &server,
        &c.user_id,
        web_push(format!("{}/sub", service.url), Trigger::UNREAD),
    );
    {
        let mut st = server.app.lock();
        let u = st.users.get_mut(&c.user_id).unwrap();
        u.pushes_today_locked(&time::now());
        u.pushes_today = MAX_PUSHES_PER_USER_DAY - 1;
        u.pending_reads = vec![
            ("general".to_owned(), "m1".to_owned()),
            ("random".to_owned(), "m2".to_owned()),
        ];
        st.badge_locked(&c.user_id, &time::now());
    }
    server.app.push.wait();
    service.close();
    assert!(
        !server.app.lock().pushes.contains_key(&key),
        "the 410 was not noted"
    );
}

/// A push service that answers each request 201 with keep-alive and then
/// closes the connection, as a host past its idle timeout does: the next
/// delivery dials again rather than writing into the closed connection
/// (Cloudflare's fetch does), and both arrive.
#[test]
fn test_delivery_after_the_service_closes_an_idle_connection() {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicI32::new(0));
    let served = requests.clone();
    let service = std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    served.fetch_add(1, Ordering::SeqCst);
                    stream
                        .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                    break;
                }
            }
            // The idle timeout passes: the connection closes after the answer.
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(stream);
        }
    });
    let deliverer = test_deliverer(true);
    let deliver = || {
        let (tx, rx) = channel();
        deliverer.deliver(
            PushRegistration {
                user_id: "u".into(),
                url: format!("http://{addr}/sub"),
                keys: test_keys(),
                ..PushRegistration::default()
            },
            b"{}".to_vec(),
            "normal",
            String::new(),
            true,
            Box::new(move |status| tx.send(status).unwrap()),
        );
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap()
    };
    assert_eq!(deliver(), 201, "first delivery");
    // Past the close, so the pooled connection is already shut: the
    // service closes 50 ms after answering.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        deliver(),
        201,
        "delivery after the service closed the connection"
    );
    service.join().unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}
