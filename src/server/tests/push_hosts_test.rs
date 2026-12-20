//! The host checks on push endpoints, ported from push_test.go. The service
//! fixture lives in push_test.rs.

use crate::server::host_list::HostList;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;

use rust_stdlib::net::http::{handler_func, httptest, ResponseWriter};
use rust_stdlib::time::Duration;

use super::helpers::*;
use super::push_test::{
    add_push, has_push, list, new_push_service, paths, push_client, strs, web_push,
};
use super::push_test::{subscription_keys, test_deliverer, test_keys};
use super::status_test::add_account;
use super::webpush_test::test_subscription;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::*;

#[test]
fn test_push_refuses_internal_addresses() {
    let hits = Arc::new(AtomicI32::new(0));
    let counter = hits.clone();
    let mut service =
        httptest::Server::new(handler_func(move |_w: &mut dyn ResponseWriter, _r| {
            counter.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let deliverer = test_deliverer(false);
    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    deliverer.deliver(
        PushRegistration {
            url: service.url.clone(),
            keys: test_keys(),
            ..PushRegistration::default()
        },
        b"{}".to_vec(),
        "normal",
        String::new(),
        true,
        Box::new(move |status| flag.store(status != 0, Ordering::SeqCst)),
    );
    deliverer.wait();
    service.close();
    assert!(
        hits.load(Ordering::SeqCst) == 0 && !called.load(Ordering::SeqCst),
        "delivered to a loopback address: hits={} called={}",
        hits.load(Ordering::SeqCst),
        called.load(Ordering::SeqCst)
    );
    assert!(
        check_push_url("http://service.example/p", false, &HostList::Any).is_err(),
        "http push URL accepted without allow_insecure_push"
    );
    // Cloudflare's pushEndpointError: no address literal, single label or
    // internal suffix, no credentials or port but https's own, and no
    // trailing dot.
    let public = "url must name a public push service";
    let port = "url must not carry credentials or a port";
    for (endpoint, want) in [
        ("https://10.0.0.1/p", public),
        ("https://93.184.215.14/p", public),
        ("https://[::1]/p", public),
        ("https://[2606:4700::1111]/p", public),
        ("https://169.254.169.254/p", public),
        ("https://2130706433/p", public),
        ("https://localhost/p", public),
        ("https://push.localhost/p", public),
        ("https://push/p", public),
        ("https://printer.local/p", public),
        ("https://push.corp.internal/p", public),
        ("https://router.home.arpa/p", public),
        ("https://push.example.net:8443/p", port),
        ("https://user:pass@push.example.net/p", port),
        (
            "https://push.example.net./p",
            "url must not end its host with a dot",
        ),
        ("http://push.example.net/p", "url must be an https URL"),
        ("mailto:a@b.example", "url must be an https URL"),
        ("not a url", "url must be an https URL"),
    ] {
        assert_eq!(
            check_push_url(endpoint, false, &HostList::Any),
            Err(want),
            "{endpoint}"
        );
    }
    // Endpoints are kept in one form: scheme and host lowercased, no
    // default port.
    for (endpoint, want) in [
        (
            "https://fcm.googleapis.com/fcm/send/x",
            "https://fcm.googleapis.com/fcm/send/x",
        ),
        (
            "HTTPS://FCM.GoogleAPIs.com:443/fcm/send/x",
            "https://fcm.googleapis.com/fcm/send/x",
        ),
        (
            "https://push.example.net/A?b=C",
            "https://push.example.net/A?b=C",
        ),
    ] {
        assert_eq!(
            check_push_url(endpoint, false, &HostList::Any),
            Ok(want.to_owned()),
            "{endpoint}"
        );
    }
    // allow_insecure, for tests, admits http, ports and internal hosts.
    assert_eq!(
        check_push_url("http://127.0.0.1:8080/p", true, &HostList::Any),
        Ok("http://127.0.0.1:8080/p".to_owned())
    );
}

/// `--push.hosts` (apron-server-cloudflare's `PUSH_HOSTS`): host names and
/// `*.` suffixes, or a standalone `*`; none gives the browsers' services.
#[test]
fn test_push_hosts_parse_and_match() {
    let default = parse_push_hosts(&[]).unwrap();
    assert_eq!(default, default_push_hosts(), "no --push.hosts");
    for (host, allowed) in [
        ("fcm.googleapis.com", true),
        ("updates.push.services.mozilla.com", true),
        ("web.push.apple.com", true),
        ("api.push.apple.com", true),
        ("wns2-by3p.notify.windows.com", true),
        ("push.apple.com", false),
        ("evilfcm.googleapis.com", false),
        ("service.example", false),
    ] {
        assert_eq!(default.allows(host), allowed, "default allows {host}");
    }
    assert_eq!(parse_push_hosts(&strs(&["*"])).unwrap(), HostList::Any);
    let listed = parse_push_hosts(&strs(&["Service.Example, *.push.example.net"])).unwrap();
    assert_eq!(
        listed,
        HostList::Listed(strs(&["service.example", "*.push.example.net"])),
        "comma-separated and lowercased"
    );
    assert!(listed.allows("service.example") && listed.allows("a.push.example.net"));
    assert!(
        !listed.allows("fcm.googleapis.com"),
        "a list replaces the default"
    );
    for bad in [
        "localhost",
        "*",
        "*.",
        "-a.example",
        "a_b.example",
        "https://service.example",
    ] {
        let entries = if bad == "*" {
            strs(&["*", "service.example"])
        } else {
            strs(&[bad])
        };
        assert!(
            parse_push_hosts(&entries).is_err(),
            "--push.hosts {entries:?} accepted"
        );
    }
}

/// A registration's host must be one `--push.hosts` allows, service or
/// webpush; a service is allowed once its host is listed.
#[test]
fn test_push_register_checks_hosts() {
    let server = new_test_server(default_config());
    let mut a = push_client(&server);
    let (_, keys) = test_subscription();
    let refused = reply(
        &mut a,
        "push_register",
        "relay",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://service.example/a"},
    );
    assert_eq!(
        refused["error"],
        Json::from(
            obj! {"code" => CODE_INVALID_PARAMS, "message" => "push service not allowed here"}
        ),
        "an unlisted push service"
    );
    a.expect_error(
        "push_register",
        "webpush",
        obj! {"kind" => "webpush", "url" => "https://push.example.net/x", "subscription_keys" => keys.clone()},
        CODE_INVALID_PARAMS,
    );
    a.result(
        "push_register",
        "fcm",
        obj! {"kind" => "webpush", "url" => "https://fcm.googleapis.com/fcm/send/x", "subscription_keys" => keys.clone()},
    );
    a.result(
        "push_unregister",
        "off",
        obj! {"url" => "https://fcm.googleapis.com/fcm/send/x"},
    );

    let mut config = default_config();
    config.push_hosts = parse_push_hosts(&strs(&["service.example"])).unwrap();
    let server = new_test_server(config);
    let mut b = push_client(&server);
    b.result(
        "push_register",
        "listed",
        obj! {"kind" => "webpush", "subscription_keys" => subscription_keys(), "url" => "https://service.example/b"},
    );
    assert!(has_push(&server, &b.user_id, "https://service.example/b"));
}

/// `--push.hosts` is checked again before each push: a registration kept
/// from a wider list is passed over.
#[test]
fn test_push_checks_hosts_again_before_each_push() {
    let service = new_push_service();
    let mut config = default_config();
    config.allow_insecure_push = true;
    config.push_hosts = parse_push_hosts(&strs(&["127.0.0.1"])).unwrap();
    config.push_delay = Duration::from_secs(0);
    let server = new_test_server(config);
    server.app.lock().badge_delay = Duration::from_secs(0);
    let mut a = push_client(&server);
    add_account(&server, "dora", &[&a]);
    let port = service.url.rsplit_once(':').unwrap().1.to_owned();
    add_push(
        &server,
        "dora",
        web_push(format!("http://localhost:{port}/retired"), Trigger::DEFAULT),
    );
    add_push(
        &server,
        "dora",
        web_push(format!("{}/kept", service.url), Trigger::DEFAULT),
    );
    save(
        &mut a,
        "mention",
        obj! {"body" => obj! {"text" => "@dora", "mentions" => list(&["dora"])}},
    );
    assert_eq!(
        paths(&service.pushes(&server, &mut a)),
        strs(&["/kept"]),
        "deliveries"
    );
}

/// A registration of an http url with a port, made under
/// --push.allow-insecure, is passed over after a restart without it, as
/// Cloudflare passes over a registration its endpoint check refuses now
/// (`allowed` in claimPushes): no delivery is attempted.
#[test]
fn test_insecure_registration_is_passed_over_without_allow_insecure() {
    let service = new_push_service();
    let dir = TempDir::new("apron-push-");
    let path = format!("{dir}/aprond.db");
    let start = |allow_insecure: bool| {
        let server = super::persist_test::start_with(
            Arc::new(crate::store::SQLite::open(&path).unwrap()),
            &format!("{dir}/uploads"),
            |c| {
                c.allow_insecure_push = allow_insecure;
                c.push_hosts = HostList::Any;
                c.push_delay = Duration::from_secs(0);
            },
        );
        server.app.lock().badge_delay = Duration::from_secs(0);
        server
    };
    let url = format!("{}/sub", service.url);
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    let mut server = start(true);
    let mut c = push_client(&server);
    let user_id = c.user_id.clone();
    c.result(
        "push_register",
        "push",
        obj! {"kind" => "webpush", "url" => url.as_str(), "subscription_keys" => subscription_keys(), "triggers" => list(&["unread"])},
    );
    drop(c);
    server.stop();

    let server = start(false);
    let mut poster = push_client(&server);
    save(&mut poster, "post", obj! {"body" => obj! {"text" => "hi"}});
    service.pushes(&server, &mut poster);
    let st = server.app.lock();
    let p = &st.pushes[&push_key(&user_id, &url)];
    assert!(
        p.sent == 0 && p.failing.is_none(),
        "deliveries {}, failing {:?}",
        p.sent,
        p.failing
    );
}
