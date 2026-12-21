//! The passkey page (§4.10.1), from apron-server-cloudflare's
//! sign-in-pages.integration.test.ts, its passkey page cases. The page is
//! served on a host that is the RP ID or under it: the suites' RP ID is
//! `localhost`, so these servers' public URL is https://localhost, whose
//! origin the page runs on, as Cloudflare's suite connects to it. Each test
//! names the mutation it catches.

use std::sync::Arc;

use rust_stdlib::encoding::base64::URL_SAFE_NO_PAD;
use rust_stdlib::net::http;
use rust_stdlib::net::url;
use rust_stdlib::regexp::Regexp;
use rust_stdlib::time;
use rust_stdlib_crypto::{rand, sha256};

use super::helpers::*;
use super::persist_test::start_with;
use super::webauthn_test::*;
use crate::obj;
use crate::server::config::Config;
use crate::server::protocol::*;
use crate::store::{self, Store};
use crate::webauthn::{self, WebAuthn};

const ORIGIN: &str = "https://localhost";
const APP: &str = "com.example.myapp";
const APP_REDIRECT: &str = "com.example.myapp:/signed-in";

fn page_config() -> Config {
    Config {
        web_authn: Some(test_web_authn()),
        public_url: ORIGIN.into(),
        ..default_config()
    }
}

fn page_server() -> TestServer {
    new_test_server(page_config())
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_b64(n: usize) -> String {
    let mut raw = vec![0u8; n];
    rand::read(&mut raw);
    b64(&raw)
}

/// A client's side of an authorization request (§4.12.2): PKCE, state, and
/// the query it adds to `external.url`.
struct App {
    verifier: String,
    challenge: String,
    state: String,
    redirect_uri: String,
    client_id: String,
}

fn app() -> App {
    app_for(APP_REDIRECT, APP)
}

fn app_for(redirect_uri: &str, client_id: &str) -> App {
    let verifier = random_b64(32);
    App {
        challenge: b64(&sha256::sum256(verifier.as_bytes())),
        verifier,
        state: random_b64(12),
        redirect_uri: redirect_uri.into(),
        client_id: client_id.into(),
    }
}

impl App {
    /// The query of `base` (an `external.url`) with the client's parameters
    /// added; `overrides` replaces one, or drops it with None.
    fn query(&self, base: &str, overrides: &[(&str, Option<&str>)]) -> String {
        let own = base.split_once('?').map_or("", |(_, q)| q);
        let (mut values, _) = url::parse_query(own);
        for (key, value) in [
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_challenge", self.challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", self.state.as_str()),
            ("resource", ORIGIN),
        ] {
            values.0.insert(key.into(), vec![value.into()]);
        }
        for (key, value) in overrides {
            match value {
                Some(value) => values.0.insert((*key).into(), vec![(*value).into()]),
                None => values.0.remove(*key),
            };
        }
        values.encode()
    }

    /// What `auth` sends to redeem a code.
    fn redeem(&self, code: &str) -> Object {
        obj! {
            "code" => code, "code_verifier" => self.verifier.as_str(),
            "redirect_uri" => self.redirect_uri.as_str(), "client_id" => self.client_id.as_str(),
        }
    }
}

fn page_get(server: &TestServer, query: &str) -> (u16, http::Header, String) {
    let (status, header, body) = http_do(
        "GET",
        &format!("{}/passkey?{query}", server.http.url),
        None,
        "",
    );
    (status, header, String::from_utf8(body).unwrap())
}

fn page_post_raw(
    server: &TestServer,
    path: &str,
    body: Vec<u8>,
    origin: Option<&str>,
) -> (u16, Object) {
    let mut request = http::Request::new("POST", &format!("{}{path}", server.http.url))
        .unwrap()
        .with_body(body);
    request.header.set("Content-Type", "application/json");
    if let Some(origin) = origin {
        request.header.set("Origin", origin);
    }
    let response = http::client::DEFAULT_CLIENT.do_request(request).unwrap();
    let data = response
        .body
        .as_ref()
        .map(|b| b.read_all().unwrap())
        .unwrap_or_default();
    (response.status_code, decode_frame(&data))
}

fn page_post(server: &TestServer, path: &str, body: &Object) -> (u16, Object) {
    page_post_raw(server, path, encode_json(body).unwrap(), Some(ORIGIN))
}

fn begin_on_page(server: &TestServer, query: &str) -> Object {
    let (status, begun) = page_post(
        server,
        "/passkey/begin",
        &obj! {"page" => "passkey", "query" => query},
    );
    assert_eq!(status, 200, "page begin: {begun:?}");
    begun
}

/// Changes a credential's client data, as a frame on another site would.
fn reframe(credential: &mut Object, change: &Object) {
    let response = match credential.get_mut("response") {
        Some(Json::Object(response)) => response,
        _ => panic!("credential: {credential:?}"),
    };
    let raw = URL_SAFE_NO_PAD
        .decode(response["clientDataJSON"].as_str().unwrap())
        .unwrap();
    let mut client = decode_frame(&raw);
    client.extend(change.clone());
    response.insert(
        "clientDataJSON".into(),
        b64(&encode_json(&client).unwrap()).into(),
    );
}

/// What the page's script does: begin, run the passkey on the server's
/// origin, finish. `change` adds to the client data.
fn ceremony(
    server: &TestServer,
    query: &str,
    a: &mut TestAuthenticator,
    change: Option<Object>,
) -> (u16, Object) {
    let begun = begin_on_page(server, query);
    let login = url::parse_query(query).0.get("action") == "login";
    let mut credential = if login {
        a.assertion(&begun, ORIGIN, "localhost", 0x05)
    } else {
        a.registration(&begun, ORIGIN)
    };
    if let Some(change) = change {
        reframe(&mut credential, &change);
    }
    page_post(
        server,
        "/passkey/finish",
        &obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential},
    )
}

/// The code and state the page sent back to the client's redirect.
fn returned(answer: &Object, to: &App) -> String {
    let redirect = str_of(answer, "redirect");
    let (base, query) = redirect.split_once('?').expect("a query");
    assert_eq!(base, to.redirect_uri, "redirect {redirect}");
    let (values, _) = url::parse_query(query);
    assert_eq!(values.get("state"), to.state);
    assert_eq!(values.get("iss"), ORIGIN);
    values.get("code").to_owned()
}

/// A request on `c`, and its response, past any notifications.
fn send(c: &mut TestClient, method: &str, params: Object) -> Object {
    let id = c.next_id("page");
    c.write(&obj! {"method" => method, "id" => id.as_str(), "params" => params});
    loop {
        let frame = c.read();
        if frame.get("id").and_then(Json::as_str) == Some(id.as_str()) {
            return frame;
        }
    }
}

fn webauthn(c: &mut TestClient, action: &str, step: &str, extra: Object) -> Object {
    let mut params = obj! {"scheme" => "webauthn", "action" => action, "step" => step};
    params.extend(extra);
    send(c, "auth", params)
}

fn result_of(frame: &Object) -> Object {
    frame
        .get("result")
        .and_then(Json::as_object)
        .unwrap_or_else(|| panic!("expected success: {frame:?}"))
        .clone()
}

fn error_of(frame: &Object) -> (i64, String) {
    let error = frame
        .get("error")
        .and_then(Json::as_object)
        .unwrap_or_else(|| panic!("expected an error: {frame:?}"));
    let code = match error.get("code") {
        Some(Json::Number(n)) => *n as i64,
        other => panic!("error code {other:?}"),
    };
    (code, str_of(error, "message").to_owned())
}

fn external_url(frame: &Object) -> String {
    let result = result_of(frame);
    let external = result
        .get("external")
        .and_then(Json::as_object)
        .unwrap_or_else(|| panic!("no external: {result:?}"));
    str_of(external, "url").to_owned()
}

/// A connection with no Origin, as a native app sends.
fn native(server: &TestServer) -> TestClient {
    dial_headers(server, &[]).0
}

struct Registered {
    peer: TestClient,
    passkey: TestAuthenticator,
    user_id: String,
    token: String,
}

/// Creates an account through the passkey page and signs a new native
/// connection in with its code.
fn register_through_page(server: &TestServer, name: &str) -> Registered {
    let mut peer = native(server);
    let url = external_url(&webauthn(
        &mut peer,
        "register",
        "begin",
        obj! {"name" => name},
    ));
    let client = app();
    let mut passkey = new_test_authenticator();
    let (status, done) = ceremony(server, &client.query(&url, &[]), &mut passkey, None);
    assert_eq!(status, 200, "{done:?}");
    assert_eq!(done.keys().collect::<Vec<_>>(), ["redirect"]);
    let finished = result_of(&webauthn(
        &mut peer,
        "register",
        "finish",
        client.redeem(&returned(&done, &client)),
    ));
    let you = you_of(&finished);
    assert_eq!(str_of(&you, "name"), name);
    Registered {
        peer,
        passkey,
        user_id: str_of(&you, "user_id").to_owned(),
        token: str_of(&finished, "token").to_owned(),
    }
}

fn login_code(server: &TestServer, passkey: &mut TestAuthenticator) -> (App, String) {
    let client = app();
    let (status, done) = ceremony(
        server,
        &client.query(&format!("{ORIGIN}/passkey?action=login"), &[]),
        passkey,
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    let code = returned(&done, &client);
    (client, code)
}

fn resume(server: &TestServer, origin: &str, token: &str) -> Object {
    let mut c = dial_origin(server, origin).0;
    send(&mut c, "auth", obj! {"scheme" => "token", "token" => token})
}

fn strings_of(frame: &Object, key: &str) -> Vec<String> {
    frame["params"].as_object().unwrap()[key]
        .as_list()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

/// Catches: a begin without `external` on a host under the RP ID, a
/// ceremony offered to a connection with no Origin, the hello lists without
/// webauthn there, or the page offered on a host that is not under it.
#[test]
fn test_offers_the_passkey_page_in_begin_results() {
    let server = page_server();
    // The local web client: a ceremony in the client, and the page besides.
    let (mut web, hello) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    assert_eq!(strings_of(&hello, "auth"), ["webauthn", "token", "guest"]);
    let local = webauthn(&mut web, "login", "begin", Object::new());
    let result = result_of(&local);
    assert!(result.contains_key("challenge_id"), "{result:?}");
    assert_eq!(passkey_public_key(&result)["rpId"], Json::from("localhost"));
    assert_eq!(
        external_url(&local),
        format!("{ORIGIN}/passkey?action=login")
    );
    guest_auth(&mut web);
    let named = webauthn(
        &mut web,
        "register",
        "begin",
        obj! {"name" => "Ada Lovelace"},
    );
    assert_eq!(
        external_url(&named),
        format!("{ORIGIN}/passkey?action=register&name=Ada%20Lovelace")
    );

    // A native app: no Origin, so no ceremony of its own; the page only.
    let (mut native, hello) = dial_headers(&server, &[]);
    assert_eq!(strings_of(&hello, "auth"), ["webauthn", "token", "guest"]);
    assert_eq!(strings_of(&hello, "signup"), ["webauthn", "token"]);
    let remote = webauthn(&mut native, "register", "begin", Object::new());
    assert_eq!(
        Json::from(result_of(&remote)),
        Json::from(
            obj! {"external" => obj! {"url" => format!("{ORIGIN}/passkey?action=register")}}
        )
    );
    // A credential finish still needs one of --webauthn.origin.
    let finish = webauthn(
        &mut native,
        "login",
        "finish",
        obj! {"challenge_id" => "x", "credential" => Object::new()},
    );
    assert_eq!(
        error_of(&finish),
        (
            CODE_DENIED,
            "This connection sends no Origin; use a code from the passkey page in external.url"
                .into()
        )
    );

    // Where the host is not under the RP ID, nothing changes.
    let elsewhere = passkey_test_server();
    let (mut app_elsewhere, hello) = dial_headers(&elsewhere, &[]);
    assert_eq!(strings_of(&hello, "auth"), ["token", "guest"]);
    assert_eq!(
        error_of(&webauthn(
            &mut app_elsewhere,
            "login",
            "begin",
            Object::new()
        )),
        (
            CODE_UNSUPPORTED,
            "Passkeys are not offered to a connection that sends no Origin".into()
        )
    );
}

/// Catches: a refusal that does not quote the origin, or offers the page
/// where it is not served.
#[test]
fn test_says_which_origin_it_refuses_passkeys_in_the_client_to() {
    let other = || {
        Arc::new(
            WebAuthn::new(webauthn::Config {
                rpid: "localhost".into(),
                rp_display_name: "Apron".into(),
                rp_origins: vec!["https://other.localhost".into()],
            })
            .unwrap(),
        )
    };
    let paged = new_test_server(Config {
        web_authn: Some(other()),
        ..page_config()
    });
    let elsewhere = new_test_server(Config {
        web_authn: Some(other()),
        ..default_config()
    });
    let mut on_page = dial_origin(&paged, TEST_PASSKEY_ORIGIN).0;
    let finish = webauthn(
        &mut on_page,
        "login",
        "finish",
        obj! {"challenge_id" => "x", "credential" => Object::new()},
    );
    assert_eq!(error_of(&finish).1, "Origin \"http://localhost:5173\" is not configured for passkeys; use a code from the passkey page in external.url");
    let mut off_page = dial_origin(&elsewhere, TEST_PASSKEY_ORIGIN).0;
    assert_eq!(
        error_of(&webauthn(&mut off_page, "login", "begin", Object::new())),
        (
            CODE_UNSUPPORTED,
            "Passkeys are not offered to origin \"http://localhost:5173\"".into()
        )
    );
}

/// Catches: `+` for a space in the page's query (form_encode), which a
/// client that decodes and encodes it again turns into a plus.
#[test]
fn test_writes_spaces_in_the_page_query_as_percent_20() {
    let server = page_server();
    let mut peer = native(&server);
    let url = external_url(&webauthn(
        &mut peer,
        "register",
        "begin",
        obj! {"name" => "Sim Passkey+1"},
    ));
    assert_eq!(
        url,
        format!("{ORIGIN}/passkey?action=register&name=Sim%20Passkey%2B1")
    );
    // A client that decodes each query item, with `+` as a plus, encodes it
    // again, and adds its own (§4.12.1), as Foundation's URLComponents does.
    let client = app();
    let (_, own) = url.split_once('?').unwrap();
    let mut items: Vec<String> = own
        .split('&')
        .map(|item| {
            let (k, v) = item.split_once('=').unwrap();
            let v = url::path_unescape(v).unwrap();
            format!("{k}={}", url::query_escape(&v).replace('+', "%20"))
        })
        .collect();
    items.push(client.query("", &[]));
    let query = items.join("&");
    assert_eq!(url::parse_query(&query).0.get("name"), "Sim Passkey+1");
    assert_eq!(page_get(&server, &query).0, 200);
    let (status, done) = ceremony(&server, &query, &mut new_test_authenticator(), None);
    assert_eq!(status, 200, "{done:?}");
    let finished = result_of(&webauthn(
        &mut peer,
        "register",
        "finish",
        client.redeem(&returned(&done, &client)),
    ));
    assert_eq!(str_of(&you_of(&finished), "name"), "Sim Passkey+1");
}

/// Catches: a code's token bound to an Origin (a resume from another fails),
/// or a credential finish's token unbound (a resume from another works).
#[test]
fn test_creates_an_account_through_the_page_with_an_unbound_token() {
    let server = page_server();
    let Registered {
        peer,
        mut passkey,
        user_id,
        token,
    } = register_through_page(&server, "Ada");
    drop(peer);
    assert!(
        Regexp::new(r"^ada_\d{4}$").unwrap().match_string(&user_id),
        "{user_id}"
    );
    assert!(token.starts_with("apron_session_"), "{token}");
    // Not bound to an origin (§4.10.1): no Origin, or the web client's.
    for origin in ["", TEST_PASSKEY_ORIGIN] {
        let resumed = result_of(&resume(&server, origin, &token));
        assert_eq!(str_of(&you_of(&resumed), "user_id"), user_id);
    }

    // Signing in: the page goes straight back with the code, which signs in
    // on any connection, a guest's included. `login_hint` and `rp_id_last`
    // are taken and ignored (§4.10.1).
    let (client, code) = login_code(&server, &mut passkey);
    let mut other = native(&server);
    guest_auth(&mut other);
    let mut redeem = client.redeem(&code);
    redeem.insert("login_hint".into(), user_id.as_str().into());
    redeem.insert("rp_id_last".into(), "localhost".into());
    let signed_in = result_of(&webauthn(&mut other, "login", "finish", redeem));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
    assert_eq!(str_of(&you_of(&signed_in), "name"), "Ada");
    let login_token = str_of(&signed_in, "token").to_owned();
    assert!(login_token.starts_with("apron_session_"));
    for origin in ["", TEST_PASSKEY_ORIGIN] {
        let resumed = result_of(&resume(&server, origin, &login_token));
        assert_eq!(str_of(&you_of(&resumed), "user_id"), user_id);
    }

    // A credential finish in the client keeps its token bound to its Origin.
    let (mut web, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let bound = register_test_passkey(&mut web, &mut new_test_authenticator());
    let bound_token = str_of(&bound, "token").to_owned();
    assert!(!bound_token.starts_with("apron_session_"), "{bound_token}");
    assert!(resume(&server, TEST_PASSKEY_ORIGIN, &bound_token).contains_key("result"));
    let elsewhere = resume(&server, "", &bound_token);
    assert!(
        elsewhere.contains_key("error"),
        "a bound token resumed with no Origin: {elsewhere:?}"
    );
}

/// Catches: a redirect for an invalid request (an open redirector), a page
/// that can be framed or cached, a script on an error page, a page POST
/// accepted from another origin, or the page served off the RP ID.
#[test]
fn test_validates_the_request_on_the_page_and_never_redirects_an_invalid_one() {
    let server = page_server();
    let title = server.app.lock().config.server.title.clone();
    let title = if title.is_empty() {
        "Apron".to_owned()
    } else {
        title
    };
    let client = app();
    let base = format!("{ORIGIN}/passkey?action=login");
    let refused = |overrides: &[(&str, Option<&str>)], text: &str| {
        let (status, header, body) = page_get(&server, &client.query(&base, overrides));
        assert_eq!(status, 400, "{overrides:?}: {body}");
        assert_eq!(header.get("Location"), None);
        assert!(header
            .get("Content-Security-Policy")
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert_eq!(header.get("X-Frame-Options"), Some("DENY"));
        assert!(header
            .get("Content-Security-Policy")
            .unwrap()
            .contains("script-src 'none'"));
        assert!(body.contains(text), "{overrides:?}: {body}");
        assert!(!body.contains("<script nonce"), "{body}");
    };
    refused(
        &[("redirect_uri", Some("http://evil.example/callback"))],
        "return address (redirect_uri) is not one",
    );
    refused(&[("redirect_uri", Some("myapp:/no-dot"))], "redirect_uri");
    refused(
        &[("redirect_uri", Some("https://chat.alice.dev/cb#fragment"))],
        "redirect_uri",
    );
    refused(
        &[("redirect_uri", Some("https:evil.example"))],
        "redirect_uri",
    );
    refused(&[("redirect_uri", None)], "no return address");
    refused(
        &[("resource", Some("https://other.example"))],
        "for another server (https://other.example)",
    );
    refused(&[("resource", None)], "must name this server");
    refused(&[("code_challenge", None)], "PKCE with S256");
    refused(
        &[("code_challenge_method", Some("plain"))],
        "PKCE with S256",
    );
    refused(&[("response_type", Some("token"))], "response_type=code");
    refused(&[("state", None)], "state");
    refused(&[("client_id", None)], "client_id");
    refused(&[("action", Some("switch"))], "action");
    refused(
        &[
            ("action", Some("register")),
            ("request", Some("rq_not-a-handle")),
        ],
        "add a passkey is not valid",
    );
    refused(
        &[("name", Some("Ada"))],
        "mixes a sign-in with a new passkey",
    );

    // A valid request: the page, which names the client and is never framed
    // or cached.
    let (status, header, html) = page_get(&server, &client.query(&base, &[]));
    assert_eq!(status, 200, "{html}");
    assert_eq!(header.get("Content-Type"), Some("text/html; charset=utf-8"));
    assert!(header
        .get("Content-Security-Policy")
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert_eq!(header.get("X-Frame-Options"), Some("DENY"));
    assert_eq!(header.get("Cache-Control"), Some("no-store"));
    assert_eq!(header.get("Referrer-Policy"), Some("no-referrer"));
    assert_eq!(header.get("Cross-Origin-Opener-Policy"), None);
    assert!(html.contains(&format!("<h1>Sign in to <span class=\"v\">{title}</span> on <span class=\"v\">an app on this device (com.example.myapp)</span>?</h1>\n<p>It can read and send messages as you.</p>")), "{html}");
    assert!(html.contains("<span class=\"warn\">Unverified app.</span>"));
    assert!(html.contains("Only continue if you started this sign-in."));
    assert!(html.contains("<button type=\"button\" class=\"primary\" data-passkey>Continue with passkey</button><button type=\"button\" data-cancel>Cancel</button>"));
    assert_eq!(html.matches("<h1>").count(), 1);
    // The nonce in the CSP is the one on the page's script and style.
    let csp = header.get("Content-Security-Policy").unwrap().to_owned();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert!(html.contains(&format!("<script nonce=\"{nonce}\">")));
    assert!(html.contains(&format!("<style nonce=\"{nonce}\">")));
    // Cancel goes back with access_denied, state, and iss.
    let config = html
        .split("<script type=\"application/json\" id=\"config\">")
        .nth(1)
        .unwrap()
        .split("</script>")
        .next()
        .unwrap();
    let config = decode_frame(config.as_bytes());
    let deny = str_of(&config, "deny");
    let (deny_base, deny_query) = deny.split_once('?').unwrap();
    assert_eq!(deny_base, APP_REDIRECT);
    let (values, _) = url::parse_query(deny_query);
    assert_eq!(values.0.len(), 3, "{deny}");
    assert_eq!(values.get("error"), "access_denied");
    assert_eq!(values.get("state"), client.state);
    assert_eq!(values.get("iss"), ORIGIN);

    // Who is asking, by the redirect: an https host; a loopback address.
    let web = app_for(
        "https://chat.alice.dev/callback",
        "https://chat.alice.dev/client.json",
    );
    let web_html = page_get(&server, &web.query(&base, &[])).2;
    assert!(web_html.contains(&format!(
        "<h1>Sign in to <span class=\"v\">{title}</span> on <span class=\"v\">chat.alice.dev</span>?</h1>"
    )));
    let loopback = app_for("http://127.0.0.1:53682/callback", APP);
    let loopback_html = page_get(&server, &loopback.query(&base, &[])).2;
    assert!(loopback_html.contains(&format!(
        "<h1>Sign in to <span class=\"v\">{title}</span> on <span class=\"v\">an app on this device</span>?</h1>"
    )));
    let register_html = page_get(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=register&name=Ada"), &[]),
    )
    .2;
    assert!(register_html.contains(&format!("<h1>Join <span class=\"v\">{title}</span> on <span class=\"v\">an app on this device (com.example.myapp)</span>?</h1>\n<p>It can read and send messages as you.</p>")));
    assert!(register_html.contains("<button type=\"button\" class=\"primary\" data-passkey>Create passkey</button><button type=\"button\" data-cancel>Cancel</button>"));

    // The page's own requests are checked again, and must come from the page.
    let query = client.query(&base, &[]);
    let body = encode_json(&obj! {"page" => "passkey", "query" => query.as_str()}).unwrap();
    let wrong = client.query(&base, &[("resource", Some("https://other.example"))]);
    assert_eq!(
        page_post(
            &server,
            "/passkey/begin",
            &obj! {"page" => "passkey", "query" => wrong}
        )
        .0,
        400
    );
    let (status, answer) = page_post_raw(
        &server,
        "/passkey/begin",
        body.clone(),
        Some("https://evil.example"),
    );
    assert_eq!(status, 403);
    assert_eq!(
        str_of(&answer, "error"),
        "This request must come from the sign-in page."
    );
    assert_eq!(page_post_raw(&server, "/passkey/begin", body, None).0, 403);
    assert_eq!(
        page_post_raw(&server, "/passkey/begin", b"[1]".to_vec(), Some(ORIGIN)),
        (400, obj! {"error" => "The request was not understood."})
    );
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert_eq!(
        page_post_raw(&server, "/passkey/begin", deep.into_bytes(), Some(ORIGIN)).0,
        400
    );
    assert_eq!(
        page_post_raw(
            &server,
            "/passkey/begin",
            vec![b' '; 40 * 1024],
            Some(ORIGIN)
        )
        .0,
        413
    );
    assert_eq!(
        page_post(
            &server,
            "/passkey/finish",
            &obj! {"challenge_id" => "missing", "credential" => Object::new()}
        )
        .0,
        400
    );
    assert_eq!(
        http_do("POST", &format!("{}/passkey", server.http.url), None, "").0,
        405
    );
    // Elsewhere (a host not under the RP ID), there is no page.
    let elsewhere = passkey_test_server();
    assert_eq!(
        http_do(
            "GET",
            &format!("{}/passkey?{query}", elsewhere.http.url),
            None,
            ""
        )
        .0,
        404
    );
}

/// Catches: a framed ceremony accepted (crossOrigin or topOrigin in the
/// client data, which go-webauthn's port refuses with no top origins
/// configured), or a refused ceremony that stays usable.
#[test]
fn test_refuses_a_ceremony_run_in_a_frame_on_another_site() {
    let server = page_server();
    let client = app();
    let query = client.query(
        &format!("{ORIGIN}/passkey?action=register&name=Framed"),
        &[],
    );
    let mut passkey = new_test_authenticator();
    for framed in [
        obj! {"crossOrigin" => true},
        obj! {"topOrigin" => "https://evil.example"},
        obj! {"crossOrigin" => false, "topOrigin" => ORIGIN},
    ] {
        let (status, done) = ceremony(&server, &query, &mut passkey, Some(framed.clone()));
        assert_eq!(status, 400, "{framed:?}: {done:?}");
        assert!(!done.contains_key("redirect"));
    }
    // The same passkey, not framed, works; crossOrigin: false alone is fine.
    let (status, done) = ceremony(
        &server,
        &query,
        &mut passkey,
        Some(obj! {"crossOrigin" => false}),
    );
    assert_eq!(status, 200, "{done:?}");
    // A ceremony refused is used up.
    let begun = begin_on_page(&server, &query);
    let mut again = new_test_authenticator();
    let mut framed = again.registration(&begun, ORIGIN);
    reframe(&mut framed, &obj! {"topOrigin" => "https://evil.example"});
    let finish = |credential: Object| {
        page_post(
            &server,
            "/passkey/finish",
            &obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential},
        )
    };
    assert_eq!(finish(framed).0, 400);
    let (status, answer) = finish(again.registration(&begun, ORIGIN));
    assert_eq!(status, 400);
    assert_eq!(
        str_of(&answer, "error"),
        "This passkey request expired. Try again."
    );
}

/// Catches, each alone: no PKCE check, no redirect_uri or client_id check,
/// a code that survives a mismatch or a use, an expired code accepted, or a
/// signed-in connection switching accounts with a code (or using it up).
#[test]
fn test_binds_codes_to_action_client_redirect_and_verifier_once_until_they_expire() {
    let server = page_server();
    let Registered {
        peer,
        mut passkey,
        user_id,
        ..
    } = register_through_page(&server, "Bea");
    drop(peer);
    let mut target = native(&server);
    let denied = |frame: &Object| assert_eq!(error_of(frame).0, CODE_DENIED, "{frame:?}");

    // Each mismatch is denied, and uses the code up.
    let (client, code) = login_code(&server, &mut passkey);
    denied(&webauthn(
        &mut target,
        "register",
        "finish",
        client.redeem(&code),
    ));
    denied(&webauthn(
        &mut target,
        "login",
        "finish",
        client.redeem(&code),
    ));
    for (key, wrong) in [
        ("code_verifier", random_b64(32)),
        ("redirect_uri", "com.example.other:/signed-in".to_owned()),
        ("client_id", "com.example.other".to_owned()),
    ] {
        let (client, code) = login_code(&server, &mut passkey);
        let mut params = client.redeem(&code);
        params.insert(key.into(), wrong.into());
        let (_, message) = error_of(&webauthn(&mut target, "login", "finish", params));
        assert_eq!(message, "Sign-in code is invalid or expired", "{key}");
        denied(&webauthn(
            &mut target,
            "login",
            "finish",
            client.redeem(&code),
        ));
    }
    // Expired.
    let (client, code) = login_code(&server, &mut passkey);
    {
        let mut st = server.app.lock();
        for record in st.sign_ins.codes.values_mut() {
            record.expires_ms = time::now().unix_milli() - 1;
        }
    }
    denied(&webauthn(
        &mut target,
        "login",
        "finish",
        client.redeem(&code),
    ));
    // Once only: the second use is denied, also on another connection.
    let (client, code) = login_code(&server, &mut passkey);
    let signed_in = result_of(&webauthn(
        &mut target,
        "login",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
    let mut second = native(&server);
    denied(&webauthn(
        &mut second,
        "login",
        "finish",
        client.redeem(&code),
    ));
    // A signed-in connection does not switch accounts with a code, which is
    // kept for one that can take it.
    let (client, code) = login_code(&server, &mut passkey);
    assert_eq!(
        error_of(&webauthn(
            &mut target,
            "login",
            "finish",
            client.redeem(&code)
        ))
        .1,
        "You are already signed in, reconnect to switch accounts"
    );
    let taken = result_of(&webauthn(
        &mut second,
        "login",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&taken), "user_id"), user_id);
}

/// Catches: an addition's code taken by another account's connection or by
/// one not signed in (or used up there), an addition that answers a token,
/// or the passkey not added.
#[test]
fn test_adds_a_passkey_through_the_page_only_to_the_account_that_began_it() {
    let server = page_server();
    let Registered {
        peer: mut owner,
        user_id,
        ..
    } = register_through_page(&server, "Cy");
    let Registered {
        peer: mut stranger, ..
    } = register_through_page(&server, "Dee");
    let url = external_url(&webauthn(&mut owner, "register", "begin", Object::new()));
    let (_, own) = url.split_once('?').unwrap();
    let (values, _) = url::parse_query(own);
    assert_eq!(values.get("action"), "register");
    assert!(
        Regexp::new(r"^rq_[A-Za-z0-9_-]{43}$")
            .unwrap()
            .match_string(values.get("request")),
        "{url}"
    );
    assert!(!values.has("name"));

    // The page names the account, on one screen.
    let client = app();
    let html = page_get(&server, &client.query(&url, &[])).2;
    assert!(html.contains(&format!("<span class=\"v\">An app on this device (com.example.myapp)</span> wants to add a passkey to <span class=\"v\">Cy (@{user_id})</span>.")), "{html}");
    assert!(html.contains("Create passkey"));

    let mut passkey = new_test_authenticator();
    let (status, done) = ceremony(&server, &client.query(&url, &[]), &mut passkey, None);
    assert_eq!(status, 200, "{done:?}");
    let code = returned(&done, &client);
    // Another account's connection, and one not signed in, are denied, and
    // the code is kept for the account's own connection.
    assert_eq!(
        error_of(&webauthn(
            &mut stranger,
            "register",
            "finish",
            client.redeem(&code)
        ))
        .1,
        "That passkey is for another account"
    );
    let mut anonymous = native(&server);
    assert_eq!(
        error_of(&webauthn(
            &mut anonymous,
            "register",
            "finish",
            client.redeem(&code)
        ))
        .0,
        CODE_DENIED
    );
    // The account's own connection adds it, and answers `you` only; then the
    // code is used up.
    let added = result_of(&webauthn(
        &mut owner,
        "register",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(added.keys().collect::<Vec<_>>(), ["you"]);
    assert_eq!(str_of(&you_of(&added), "user_id"), user_id);
    assert_eq!(
        error_of(&webauthn(
            &mut owner,
            "register",
            "finish",
            client.redeem(&code)
        ))
        .0,
        CODE_DENIED
    );
    let held = server.app.lock().users[&user_id]
        .passkey
        .as_ref()
        .unwrap()
        .credentials
        .len();
    assert_eq!(held, 2);
    // The new passkey signs in through the page, to that account.
    let (client, code) = login_code(&server, &mut passkey);
    let mut signing_in = native(&server);
    let signed_in = result_of(&webauthn(
        &mut signing_in,
        "login",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
}

/// Catches: an unknown passkey's answer telling it apart from a known one
/// that fails (Cloudflare's signalUnknownPasskeys, off by default, is not
/// ported).
#[test]
fn test_answers_an_unknown_passkey_as_any_failed_one() {
    let server = page_server();
    // A passkey made on the page whose code was never redeemed: no account
    // has it.
    let client = app();
    let mut orphan = new_test_authenticator();
    let query = client.query(
        &format!("{ORIGIN}/passkey?action=register&name=Orphan"),
        &[],
    );
    assert_eq!(ceremony(&server, &query, &mut orphan, None).0, 200);
    let (status, done) = ceremony(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=login"), &[]),
        &mut orphan,
        None,
    );
    assert_eq!(
        (status, done),
        (
            400,
            obj! {"error" => "That passkey didn't work here. Try again, or use another passkey."}
        )
    );
}

/// Catches: a finish whose answer was lost getting an error on retry, or a
/// retry with another credential getting the first one's code.
#[test]
fn test_answers_a_repeated_finish_with_the_same_redirect() {
    let server = page_server();
    let client = app();
    let query = client.query(&format!("{ORIGIN}/passkey?action=register&name=Eve"), &[]);
    let begun = begin_on_page(&server, &query);
    let credential = new_test_authenticator().registration(&begun, ORIGIN);
    let body = obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential};
    let (status, first) = page_post(&server, "/passkey/finish", &body);
    assert_eq!(status, 200, "{first:?}");
    assert_eq!(page_post(&server, "/passkey/finish", &body), (200, first));
    let other = new_test_authenticator().registration(&begun, ORIGIN);
    let (status, _) = page_post(
        &server,
        "/passkey/finish",
        &obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => other},
    );
    assert_eq!(status, 400);
}

/// Catches: expired codes, ceremonies or addition handles left behind by the
/// sweep.
#[test]
fn test_sweeps_expired_codes_ceremonies_and_addition_handles() {
    let server = page_server();
    let client = app();
    let Registered { mut peer, .. } = register_through_page(&server, "Swept");
    webauthn(&mut peer, "register", "begin", Object::new());
    begin_on_page(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=login"), &[]),
    );
    let (status, _) = ceremony(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=register&name=Swept"), &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200);
    let mut st = server.app.lock();
    let counts = |st: &crate::server::server::State| {
        (
            st.sign_ins.codes.len(),
            st.sign_ins.ceremonies.len(),
            st.sign_ins.requests.len(),
        )
    };
    assert_eq!(counts(&st), (1, 1, 1));
    st.periodic_sweep_locked(&time::now().add(time::Duration::from_mins(9)));
    assert_eq!(counts(&st), (0, 1, 1), "codes last 5 minutes");
    // Past the longest lifetime (10 minutes), every record goes.
    st.periodic_sweep_locked(&time::now().add(time::Duration::from_mins(11)));
    assert_eq!(counts(&st), (0, 0, 0));
}

/// Catches: the periodic sweep not scheduled, or not sweeping sign-in
/// records, so expired ones stay until the cap forces a sweep. The
/// server's own sweep thread runs it, every Config.sweep_interval.
#[test]
fn test_the_scheduled_sweep_drops_expired_sign_in_records() {
    let server = new_test_server(Config {
        sweep_interval: time::Duration::from_millis(20),
        ..page_config()
    });
    let client = app();
    let Registered { mut peer, .. } = register_through_page(&server, "Tick");
    webauthn(&mut peer, "register", "begin", Object::new());
    begin_on_page(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=login"), &[]),
    );
    let (status, _) = ceremony(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=register&name=Tock"), &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200);
    let counts = |server: &TestServer| {
        let st = server.app.lock();
        (
            st.sign_ins.codes.len(),
            st.sign_ins.ceremonies.len(),
            st.sign_ins.requests.len(),
        )
    };
    assert_eq!(counts(&server), (1, 1, 1));
    {
        let mut st = server.app.lock();
        let past = time::now().unix_milli() - 1;
        let s = &mut st.sign_ins;
        s.codes.values_mut().for_each(|r| r.expires_ms = past);
        s.ceremonies.values_mut().for_each(|r| r.expires_ms = past);
        s.requests.values_mut().for_each(|r| r.expires_ms = past);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while counts(&server) != (0, 0, 0) {
        assert!(
            std::time::Instant::now() < deadline,
            "not swept: {:?}",
            counts(&server)
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Catches: a code whose passkey another account took since the page
/// made it worded otherwise than Cloudflare's store (alreadyRegistered),
/// for a new account's code and for an addition's.
#[test]
fn test_a_code_for_a_registered_passkey_says_so() {
    let server = page_server();
    let Registered {
        peer: mut owner, ..
    } = register_through_page(&server, "Rae");
    let taken = |server: &TestServer| {
        let mut st = server.app.lock();
        let ids: Vec<Vec<u8>> = st
            .sign_ins
            .codes
            .values()
            .filter_map(|code| code.register.as_ref())
            .map(|created| created.credential.id.0.clone())
            .collect();
        for id in ids {
            st.credentials.insert(id, "someone_else".into());
        }
    };
    let message = (CODE_DENIED, "This passkey is already registered".to_owned());
    let client = app();
    let query = client.query(&format!("{ORIGIN}/passkey?action=register&name=Sid"), &[]);
    let (status, done) = ceremony(&server, &query, &mut new_test_authenticator(), None);
    assert_eq!(status, 200, "{done:?}");
    taken(&server);
    let mut fresh = native(&server);
    assert_eq!(
        error_of(&webauthn(
            &mut fresh,
            "register",
            "finish",
            client.redeem(&returned(&done, &client))
        )),
        message
    );
    let added = external_url(&webauthn(&mut owner, "register", "begin", Object::new()));
    let client = app();
    let (status, done) = ceremony(
        &server,
        &client.query(&added, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    taken(&server);
    assert_eq!(
        error_of(&webauthn(
            &mut owner,
            "register",
            "finish",
            client.redeem(&returned(&done, &client))
        )),
        message
    );
}

/// Catches: an addition's code whose passkey is already registered and
/// whose account is full answered with the cap, where Cloudflare's
/// addCredential names the duplicate first.
#[test]
fn test_an_addition_code_names_a_duplicate_before_the_cap() {
    use crate::server::webauthn::MAX_PASSKEYS;
    let server = page_server();
    let Registered {
        peer: mut owner,
        user_id,
        ..
    } = register_through_page(&server, "Ida");
    let added = external_url(&webauthn(&mut owner, "register", "begin", Object::new()));
    let client = app();
    let (status, done) = ceremony(
        &server,
        &client.query(&added, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    {
        let mut st = server.app.lock();
        let ids: Vec<Vec<u8>> = st
            .sign_ins
            .codes
            .values()
            .filter_map(|code| code.register.as_ref())
            .map(|created| created.credential.id.0.clone())
            .collect();
        for id in ids {
            st.credentials.insert(id, "someone_else".into());
        }
        let passkey = st
            .users
            .get_mut(&user_id)
            .unwrap()
            .passkey
            .as_mut()
            .unwrap();
        while passkey.credentials.len() < MAX_PASSKEYS {
            passkey.credentials.push(Default::default());
        }
    }
    assert_eq!(
        error_of(&webauthn(
            &mut owner,
            "register",
            "finish",
            client.redeem(&returned(&done, &client))
        )),
        (CODE_DENIED, "This passkey is already registered".to_owned())
    );
}

/// Catches: codes, ceremonies or addition handles not written to the store
/// (lost on restart), or expired ones restored.
#[test]
fn test_codes_ceremonies_and_handles_survive_a_restart() {
    let dir = TempDir::new("apron-passkey-page-");
    let path = format!("{dir}/aprond.db");
    let open = || -> Arc<dyn Store> { Arc::new(store::SQLite::open(&path).unwrap()) };
    let configure = |config: &mut Config| config.public_url = ORIGIN.into();
    let mut server = start_with(open(), &format!("{dir}/a"), configure);
    let Registered {
        peer: mut owner,
        mut passkey,
        user_id,
        token,
    } = register_through_page(&server, "Fay");
    let addition = external_url(&webauthn(&mut owner, "register", "begin", Object::new()));
    drop(owner);
    let (login, code) = login_code(&server, &mut passkey);
    let client = app();
    let pending = client.query(&format!("{ORIGIN}/passkey?action=register&name=Gus"), &[]);
    let begun = begin_on_page(&server, &pending);
    let (stale, stale_code) = login_code(&server, &mut passkey);
    {
        let mut st = server.app.lock();
        let key = crate::server::sign_ins::sign_in_key(&stale_code);
        st.sign_ins.codes.get_mut(&key).unwrap().expires_ms = time::now().unix_milli() - 1;
        st.touch_sign_in(crate::server::sign_ins::SignInKind::Code, key);
    }
    server.stop();

    let server = start_with(open(), &format!("{dir}/b"), configure);
    // The page's token still resumes from any origin.
    let resumed = result_of(&resume(&server, TEST_PASSKEY_ORIGIN, &token));
    assert_eq!(str_of(&you_of(&resumed), "user_id"), user_id);
    // The code redeems.
    let mut target = native(&server);
    let signed_in = result_of(&webauthn(
        &mut target,
        "login",
        "finish",
        login.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
    // The ceremony finishes.
    let credential = new_test_authenticator().registration(&begun, ORIGIN);
    let (status, done) = page_post(
        &server,
        "/passkey/finish",
        &obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential},
    );
    assert_eq!(status, 200, "{done:?}");
    // The addition's handle still shows the page.
    let (status, _, html) = page_get(&server, &app().query(&addition, &[]));
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("wants to add a passkey to"));
    // The expired code was not restored.
    assert_eq!(server.app.lock().sign_ins.codes.len(), 1);
    let mut late = native(&server);
    assert_eq!(
        error_of(&webauthn(
            &mut late,
            "login",
            "finish",
            stale.redeem(&stale_code)
        ))
        .0,
        CODE_DENIED
    );
}

/// Catches: a new account from a code on a guest connection that does not
/// retire the guest (no `user` {new, old} to those who share its rooms).
#[test]
fn test_a_register_code_on_a_guest_connection_retires_the_guest() {
    let server = page_server();
    let mut watcher = dial_test_client(&server);
    let mut guest = native(&server);
    let guest_id = str_of(&you_of(&guest_auth(&mut guest)), "user_id").to_owned();
    watcher.drain();
    let url = external_url(&webauthn(
        &mut guest,
        "register",
        "begin",
        obj! {"name" => "Hal"},
    ));
    let client = app();
    let (status, done) = ceremony(
        &server,
        &client.query(&url, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    let finished = result_of(&webauthn(
        &mut guest,
        "register",
        "finish",
        client.redeem(&returned(&done, &client)),
    ));
    let account = str_of(&you_of(&finished), "user_id").to_owned();
    assert_ne!(account, guest_id);
    let user = loop {
        let frame = watcher.read();
        if frame.get("method").and_then(Json::as_str) == Some("user") {
            break notification_params(&frame, "user");
        }
    };
    assert_eq!(
        str_of(user["old"].as_object().unwrap(), "user_id"),
        guest_id
    );
    assert_eq!(str_of(user["new"].as_object().unwrap(), "user_id"), account);
}

/// Catches: a code that creates an account past the registration limits
/// (charge_registration_locked left out of redemption).
#[test]
fn test_a_register_code_is_held_to_the_registration_limits() {
    let mut config = page_config();
    config.limits.identities = 1;
    let server = new_test_server(config);
    register_through_page(&server, "Ivy");
    let mut peer = native(&server);
    let url = external_url(&webauthn(&mut peer, "register", "begin", Object::new()));
    let client = app();
    let (status, done) = ceremony(
        &server,
        &client.query(&url, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    let refused = webauthn(
        &mut peer,
        "register",
        "finish",
        client.redeem(&returned(&done, &client)),
    );
    assert_eq!(
        error_of(&refused),
        (
            CODE_DENIED,
            "Registration closed: Server is not accepting more users at this time".into()
        )
    );
}

/// Catches: page begins and finishes not charged as `auth` attempts.
#[test]
fn test_charges_page_begins_and_finishes_as_auth_attempts() {
    let mut config = page_config();
    config.limits.auth_attempts_per_ip_minute = 2;
    let server = new_test_server(config);
    let client = app();
    let query = client.query(&format!("{ORIGIN}/passkey?action=register&name=Jo"), &[]);
    let begun = begin_on_page(&server, &query);
    let credential = new_test_authenticator().registration(&begun, ORIGIN);
    let finish =
        obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential};
    assert_eq!(page_post(&server, "/passkey/finish", &finish).0, 200);
    let body = obj! {"page" => "passkey", "query" => query.as_str()};
    assert_eq!(
        page_post(&server, "/passkey/begin", &body),
        (
            429,
            obj! {"error" => "Too many attempts. Wait a minute, then try again."}
        )
    );
}

/// Catches: sign-in records past MAX_SIGN_IN_RECORDS taken (the store would
/// grow without bound), or unexpired ones evicted to make room.
#[test]
fn test_refuses_sign_in_records_past_the_cap() {
    use crate::server::sign_ins::{
        StoredPageCeremony, StoredRequestHandle, StoredSignInCode, MAX_SIGN_IN_RECORDS,
    };
    let server = page_server();
    let Registered { mut peer, .. } = register_through_page(&server, "Kit");
    // A ceremony begun before the cap is reached, finished after it.
    let client = app();
    let begun = begin_on_page(
        &server,
        &client.query(&format!("{ORIGIN}/passkey?action=register&name=Late"), &[]),
    );
    {
        let mut st = server.app.lock();
        let expires_ms = time::now().unix_milli() + 60_000;
        for n in 0..MAX_SIGN_IN_RECORDS {
            let key = sha256::sum256(format!("filler {n}").as_bytes());
            st.sign_ins.ceremonies.insert(
                key,
                StoredPageCeremony {
                    expires_ms,
                    ..StoredPageCeremony::default()
                },
            );
            st.sign_ins.requests.insert(
                key,
                StoredRequestHandle {
                    expires_ms,
                    ..StoredRequestHandle::default()
                },
            );
            st.sign_ins.codes.insert(
                key,
                StoredSignInCode {
                    expires_ms,
                    ..StoredSignInCode::default()
                },
            );
        }
    }
    let credential = new_test_authenticator().registration(&begun, ORIGIN);
    assert_eq!(
        page_post(
            &server,
            "/passkey/finish",
            &obj! {"challenge_id" => str_of(&begun, "challenge_id"), "credential" => credential},
        ),
        (503, obj! {"error" => "Something went wrong. Try again."})
    );
    let body = obj! {"page" => "passkey", "query" => client.query(&format!("{ORIGIN}/passkey?action=login"), &[])};
    assert_eq!(
        page_post(&server, "/passkey/begin", &body),
        (503, obj! {"error" => "Something went wrong. Try again."})
    );
    let (code, message) = error_of(&webauthn(&mut peer, "register", "begin", Object::new()));
    assert_eq!(
        (code, message.as_str()),
        (CODE_RETRY_AFTER, "Too many sign-ins in progress")
    );
    let st = server.app.lock();
    assert_eq!(st.sign_ins.codes.len(), MAX_SIGN_IN_RECORDS);
    assert_eq!(st.sign_ins.ceremonies.len(), MAX_SIGN_IN_RECORDS);
    assert_eq!(st.sign_ins.requests.len(), MAX_SIGN_IN_RECORDS);
}

/// Catches: an addition's code from before `/invite-reset` that brings a
/// passkey back to the reset account.
#[test]
fn test_invite_reset_drops_the_accounts_passkey_page_codes() {
    let server = new_test_server(Config {
        admin_token: admin_config().admin_token,
        ..page_config()
    });
    let Registered {
        peer: mut owner,
        user_id,
        ..
    } = register_through_page(&server, "Lou");
    let url = external_url(&webauthn(&mut owner, "register", "begin", Object::new()));
    let client = app();
    let (status, done) = ceremony(
        &server,
        &client.query(&url, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    let code = returned(&done, &client);
    let mut admin = admin(&server);
    let invite = token_in(&private_reply(
        &mut admin,
        &format!("/invite-reset {user_id}"),
    ));
    let mut back = native(&server);
    assert_eq!(
        user_id_of(&passkey_result(&token_auth(&mut back, &invite))),
        user_id
    );
    assert_eq!(
        error_of(&webauthn(
            &mut back,
            "register",
            "finish",
            client.redeem(&code)
        ))
        .0,
        CODE_DENIED
    );
    assert!(server.app.lock().users[&user_id].passkey.is_none());
}

/// Catches: additions begun at once on an account with no passkey yet that
/// get different user handles, so the second redemption fails with "Your
/// account changed" (Cloudflare reserves one with `ensureHandle` at begin).
#[test]
fn test_concurrent_first_additions_share_one_user_handle() {
    let server = page_server();
    let mut owner = native(&server);
    let user_id = str_of(&you_of(&guest_auth(&mut owner)), "user_id").to_owned();
    make_account(&server, &user_id);
    let urls: Vec<String> = (0..2)
        .map(|_| external_url(&webauthn(&mut owner, "register", "begin", Object::new())))
        .collect();
    let mut codes = Vec::new();
    for url in &urls {
        let client = app();
        let (status, done) = ceremony(
            &server,
            &client.query(url, &[]),
            &mut new_test_authenticator(),
            None,
        );
        assert_eq!(status, 200, "{done:?}");
        let code = returned(&done, &client);
        codes.push((client, code));
    }
    for (client, code) in &codes {
        let added = result_of(&webauthn(
            &mut owner,
            "register",
            "finish",
            client.redeem(code),
        ));
        assert_eq!(added.keys().collect::<Vec<_>>(), ["you"]);
    }
    let held = server.app.lock().users[&user_id]
        .passkey
        .as_ref()
        .unwrap()
        .credentials
        .len();
    assert_eq!(held, 2);
}

/// Catches: an origin that keeps an explicit default port from
/// `--public-url`, which no browser sends, so the page's own requests and
/// every `resource` would be refused.
#[test]
fn test_a_public_url_with_the_default_port_serves_the_browser_origin() {
    let server = new_test_server(Config {
        public_url: "https://localhost:443".into(),
        ..page_config()
    });
    let mut peer = native(&server);
    let url = external_url(&webauthn(&mut peer, "login", "begin", Object::new()));
    assert_eq!(url, format!("{ORIGIN}/passkey?action=login"));
    let client = app();
    assert_eq!(page_get(&server, &client.query(&url, &[])).0, 200);
    begin_on_page(&server, &client.query(&url, &[]));
}

/// Catches: an empty or missing redemption field taken as a wrong one
/// (`denied`, and the code used up) instead of `invalid_params` before the
/// code is read, as Cloudflare's requiredString refuses it.
#[test]
fn test_an_empty_redemption_field_is_invalid_params_and_keeps_the_code() {
    let server = page_server();
    let Registered {
        peer,
        mut passkey,
        user_id,
        ..
    } = register_through_page(&server, "Mo");
    drop(peer);
    let (client, code) = login_code(&server, &mut passkey);
    let mut target = native(&server);
    for key in ["code_verifier", "redirect_uri", "client_id"] {
        let mut params = client.redeem(&code);
        params.insert(key.into(), "".into());
        assert_eq!(
            error_of(&webauthn(&mut target, "login", "finish", params)),
            (
                CODE_INVALID_PARAMS,
                format!("{key} must be a non-empty string")
            )
        );
        let mut params = client.redeem(&code);
        params.remove(key);
        assert_eq!(
            error_of(&webauthn(&mut target, "login", "finish", params)).0,
            CODE_INVALID_PARAMS
        );
    }
    let signed_in = result_of(&webauthn(
        &mut target,
        "login",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
}

/// Catches: an empty `code` taken for no code (a ceremony's finish) or for
/// a wrong one, instead of `invalid_params` before any code is read, as
/// Cloudflare's requiredString refuses it.
#[test]
fn test_an_empty_code_is_invalid_params_and_keeps_the_code() {
    let server = page_server();
    let Registered {
        peer,
        mut passkey,
        user_id,
        ..
    } = register_through_page(&server, "Lu");
    drop(peer);
    let (client, code) = login_code(&server, &mut passkey);
    let mut target = native(&server);
    assert_eq!(
        error_of(&webauthn(&mut target, "login", "finish", client.redeem(""))),
        (
            CODE_INVALID_PARAMS,
            "code must be a non-empty string".to_owned()
        )
    );
    let signed_in = result_of(&webauthn(
        &mut target,
        "login",
        "finish",
        client.redeem(&code),
    ));
    assert_eq!(str_of(&you_of(&signed_in), "user_id"), user_id);
}

/// Catches: the cap's text without "and other sign-ins", as Cloudflare
/// words it, where passkeys and external sign-ins share the cap: at a
/// begin in the client, at the page's begin for an addition (a sentence,
/// as the page shows it), and at an addition code's redemption.
#[test]
fn test_names_the_shared_cap_on_passkeys_and_other_sign_ins() {
    use crate::server::webauthn::MAX_PASSKEYS;
    let server = page_server();
    let Registered {
        mut peer, user_id, ..
    } = register_through_page(&server, "Ned");
    let client = app();
    let added = external_url(&webauthn(&mut peer, "register", "begin", Object::new()));
    let (status, done) = ceremony(
        &server,
        &client.query(&added, &[]),
        &mut new_test_authenticator(),
        None,
    );
    assert_eq!(status, 200, "{done:?}");
    let code = returned(&done, &client);
    let unbegun = external_url(&webauthn(&mut peer, "register", "begin", Object::new()));
    {
        let mut st = server.app.lock();
        let passkey = st
            .users
            .get_mut(&user_id)
            .unwrap()
            .passkey
            .as_mut()
            .unwrap();
        while passkey.credentials.len() < MAX_PASSKEYS {
            passkey.credentials.push(Default::default());
        }
    }
    let message = format!("Accounts hold at most {MAX_PASSKEYS} passkeys and other sign-ins");
    assert_eq!(
        error_of(&webauthn(&mut peer, "register", "begin", Object::new())),
        (CODE_DENIED, message.clone())
    );
    assert_eq!(
        page_post(
            &server,
            "/passkey/begin",
            &obj! {"page" => "passkey", "query" => client.query(&unbegun, &[])},
        ),
        (400, obj! {"error" => format!("{message}.")})
    );
    assert_eq!(
        error_of(&webauthn(
            &mut peer,
            "register",
            "finish",
            client.redeem(&code)
        )),
        (CODE_DENIED, message)
    );
}
