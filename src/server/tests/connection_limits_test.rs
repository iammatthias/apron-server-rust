//! Connection caps and admissions, apron-server-cloudflare's (its SPEC.md,
//! section 6, Connections), after its admission and connection-status
//! integration tests.

use std::sync::atomic::Ordering;

use super::helpers::*;
use crate::obj;
use crate::server::config::Config;
use crate::server::config::RETRY_AFTER_SECONDS;
use crate::server::limits::Limits;
use crate::server::protocol::*;

fn limited(limits: Limits) -> Config {
    Config {
        limits,
        ..default_config()
    }
}

/// Connects from `ip` behind a proxy that names it in Cf-Connecting-IP.
fn dial_from(server: &TestServer, ip: &str) -> (TestClient, Object) {
    dial_server_frame(server, &[("Cf-Connecting-IP", ip)])
}

/// The error a refused connection gets after its server frame, without an
/// id, as (message, retry_after).
fn refusal(c: &TestClient) -> (String, i64) {
    let frame = c.read();
    assert!(!frame.contains_key("id"), "{frame:?}");
    let error = frame["error"].as_object().expect("error");
    assert_eq!(error["code"], Json::from(CODE_RETRY_AFTER), "{frame:?}");
    (
        error["message"].as_str().unwrap().to_owned(),
        match error["data"].as_object().unwrap()["retry_after"] {
            Json::Number(n) => n as i64,
            ref other => panic!("retry_after {other:?}"),
        },
    )
}

fn admitted(c: &TestClient) {
    welcome_text(&c.read());
}

fn proxied(limits: Limits) -> TestServer {
    let mut config = limited(limits);
    config.client_ip_header = "Cf-Connecting-IP".into();
    new_test_server(config)
}

#[test]
fn test_connections_per_ip_group_ipv6_by_56() {
    let server = proxied(Limits {
        connections_per_ip: 2,
        ..Limits::unlimited()
    });
    let mut held = Vec::new();
    for ip in ["2001:db8:1:2::1", "2001:db8:1:ff::7"] {
        let (c, _) = dial_from(&server, ip);
        admitted(&c);
        held.push(c);
    }
    let (c, _) = dial_from(&server, "2001:db8:1:20::1");
    assert_eq!(
        refusal(&c),
        (
            "Connection limit reached for this network".to_owned(),
            RETRY_AFTER_SECONDS
        )
    );
    let (other, _) = dial_from(&server, "2001:db8:1:102::1");
    admitted(&other);
    let (v4, _) = dial_from(&server, "192.0.2.10");
    admitted(&v4);
}

#[test]
fn test_guest_connections_per_ip_leave_room_for_accounts() {
    let server = proxied(Limits {
        connections_per_ip: 3,
        guest_connections_per_ip: 1,
        ..Limits::unlimited()
    });
    let (mut guest, _) = dial_from(&server, "198.51.100.1");
    admitted(&guest);
    guest_auth(&mut guest);
    let (pending, _) = dial_from(&server, "198.51.100.1");
    assert_eq!(
        refusal(&pending).0,
        "Connection limit reached for this network"
    );
    drop(guest);
    wait_for(|| server.app.lock().clients.is_empty());
    let (pending, _) = dial_from(&server, "198.51.100.1");
    admitted(&pending);
}

/// Past Limits.connections_per_user a sign-in succeeds, and the account's
/// oldest connection is signed out in its place, each told why
/// (apron-server-cloudflare #95).
#[test]
fn test_a_sign_in_past_connections_per_user_closes_the_oldest() {
    let mut config = admin_config();
    config.limits = Limits {
        connections_per_user: 2,
        ..Limits::unlimited()
    };
    let server = new_test_server(config);
    let mut held = Vec::new();
    for _ in 0..2 {
        let (mut c, _) = dial_raw(&server);
        assert!(token_auth(&mut c, ADMIN_TOKEN).contains_key("result"));
        c.drain();
        held.push(c);
    }
    let (mut third, _) = dial_raw(&server);
    let reply = token_auth(&mut third, ADMIN_TOKEN);
    assert!(reply.contains_key("result"), "{reply:?}");
    let evicted = held[0].read();
    assert_eq!(
        evicted["error"],
        Json::from(obj! {
            "code" => CODE_DENIED,
            "message" => "Signed out here: this account signed in on a newer connection, and at most 2 may be open at once. Sign in to use it here again",
        }),
        "{evicted:?}"
    );
    assert!(!evicted.contains_key("id"));
    let notice = notice_text(&mut third);
    assert!(
        notice.starts_with("**Signed out your oldest connection.** This account had 3 connections open, more than the 2 this server allows at once, so the oldest (opened ")
            && notice.contains(" UTC) was closed to make room for this one.\n\nIf this doesn't sound right then it could be a bug, please report it to the server admin with the time "),
        "{notice}"
    );
    held[1].expect_quiet();
    // Guests are not accounts: any number sign in.
    let guests: Vec<TestClient> = (0..3).map(|_| dial_test_client(&server)).collect();
    drop(guests);
}

/// A connection that pinged and then went quiet for more than an interval
/// and a half closes before the oldest.
#[test]
fn test_a_quiet_connection_closes_before_the_oldest() {
    let mut config = admin_config();
    config.limits = Limits {
        connections_per_user: 2,
        ..Limits::unlimited()
    };
    let server = new_test_server(config);
    let mut held = Vec::new();
    for _ in 0..2 {
        let (mut c, _) = dial_raw(&server);
        assert!(token_auth(&mut c, ADMIN_TOKEN).contains_key("result"));
        c.drain();
        held.push(c);
    }
    held[1].write_raw(r#"{"method":"ping"}"#);
    held[1].drain();
    {
        let st = server.app.lock();
        let interval = server.app.config.ping_interval.as_nanos();
        let quiet = st
            .clients
            .values()
            .filter(|conn| conn.user.as_deref() == Some("admin"))
            .find(|conn| conn.client.pinged.load(Ordering::Relaxed))
            .expect("the pinged connection");
        quiet.client.last_frame.store(
            rust_stdlib::time::now().unix_nano() - interval * 2,
            Ordering::Relaxed,
        );
    }
    let (mut third, _) = dial_raw(&server);
    assert!(token_auth(&mut third, ADMIN_TOKEN).contains_key("result"));
    let evicted = held[1].read();
    assert_eq!(error_code(&evicted), Some(CODE_DENIED), "{evicted:?}");
    let notice = notice_text(&mut third);
    assert!(
        notice.starts_with("**Signed out a connection that stopped answering.** This account had 3 connections open, more than the 2 this server allows at once, so one not heard from since "),
        "{notice}"
    );
    held[0].expect_quiet();
}

/// The text of the unscoped ~private notice among c's frames.
fn notice_text(c: &mut TestClient) -> String {
    c.drain()
        .iter()
        .filter(|f| f.get("method") == Some(&Json::from("message")))
        .map(|f| notification_params(f, "message"))
        .find(|m| {
            !m.contains_key("room_id")
                && m["from"].as_object().unwrap()["user_id"] == Json::from("~private")
        })
        .map(|m| {
            m["body"].as_object().unwrap()["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .expect("a notice")
}

#[test]
fn test_admissions_per_ip_minute() {
    let server = proxied(Limits {
        admissions_per_ip_minute: 2,
        ..Limits::unlimited()
    });
    for _ in 0..2 {
        let (c, _) = dial_from(&server, "203.0.113.9");
        admitted(&c);
    }
    let (c, _) = dial_from(&server, "203.0.113.9");
    // A minute's allowance of 2 refills one every 30 s.
    assert_eq!(
        refusal(&c),
        ("Connection admission limit reached".to_owned(), 30)
    );
    let (other, _) = dial_from(&server, "203.0.113.10");
    admitted(&other);
}

#[test]
fn test_probe_reports_the_ip_cap_without_admitting() {
    let server = proxied(Limits {
        connections_per_ip: 1,
        admissions_per_ip_minute: 1,
        ..Limits::unlimited()
    });
    let (held, _) = dial_from(&server, "198.51.100.5");
    admitted(&held);
    let url = format!("{}/ws?apron_connection_status=1", server.http.url);
    let mut request = rust_stdlib::net::http::Request::new("GET", &url).unwrap();
    request.header.set("Cf-Connecting-IP", "198.51.100.5");
    let response = rust_stdlib::net::http::client::DEFAULT_CLIENT
        .do_request(request)
        .unwrap();
    let body = response.body.as_ref().unwrap().read_all().unwrap();
    assert_eq!(response.status_code, 429);
    assert_eq!(
        String::from_utf8_lossy(&body),
        r#"{"error":"Connection limit reached for this network"}"#
    );
    assert_eq!(
        response.header.get("Retry-After"),
        Some(RETRY_AFTER_SECONDS.to_string().as_str())
    );
    // With the held connection gone, the cap no longer applies, and the
    // next connection is refused for the admission rate instead.
    drop(held);
    wait_for(|| server.app.lock().clients.is_empty());
    let (c, _) = dial_from(&server, "198.51.100.5");
    assert_eq!(refusal(&c).0, "Connection admission limit reached");
}

/// The error of a refused request, as (message, retry_after).
fn request_refusal(reply: &Object) -> (String, i64) {
    let error = reply["error"].as_object().expect("error");
    assert_eq!(error["code"], Json::from(CODE_RETRY_AFTER), "{reply:?}");
    (
        error["message"].as_str().unwrap().to_owned(),
        match error["data"].as_object().unwrap()["retry_after"] {
            Json::Number(n) => n as i64,
            ref other => panic!("retry_after {other:?}"),
        },
    )
}

#[test]
fn test_auth_attempts_per_ip_minute() {
    let server = proxied(Limits {
        auth_attempts_per_ip_minute: 2,
        ..Limits::unlimited()
    });
    let (mut c, _) = dial_from(&server, "203.0.113.20");
    admitted(&c);
    // A scheme that is not offered is refused before an attempt counts.
    let unknown = c.call("auth", "unknown", obj! {"scheme" => "ext:nope"});
    assert_eq!(error_code(&unknown), Some(CODE_UNSUPPORTED), "{unknown:?}");
    let failed = c.call("auth", "bad", obj! {"scheme" => "token", "token" => "nope"});
    assert_eq!(error_code(&failed), Some(CODE_DENIED), "{failed:?}");
    c.request("auth", "guest", obj! {"scheme" => "guest"});
    c.drain();
    // A guest auth on a signed-in connection changes nothing and is free.
    let again = c.call("auth", "again", obj! {"scheme" => "guest"});
    assert!(again.contains_key("result"), "{again:?}");
    let (mut other, _) = dial_from(&server, "203.0.113.20");
    admitted(&other);
    let refused = other.call("auth", "third", obj! {"scheme" => "guest"});
    // A minute's allowance of 2 refills one every 30 s.
    assert_eq!(
        request_refusal(&refused),
        ("Authentication attempts limited".to_owned(), 30)
    );
    let (mut elsewhere, _) = dial_from(&server, "203.0.113.21");
    admitted(&elsewhere);
    elsewhere.request("auth", "fresh", obj! {"scheme" => "guest"});
}
