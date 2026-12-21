//! The authorization server pieces of the passkey page (§4.10.1, §4.12.3):
//! apron-server-cloudflare's `oauth.ts`, for the passkey page only. The page
//! takes an OAuth 2.1 authorization request with PKCE from any client and
//! ends in a code that the client redeems on its connection. Pure helpers
//! only: what is kept, and when, is `passkey_page.rs`'s.

use rust_stdlib::encoding::base64::URL_SAFE_NO_PAD;
use rust_stdlib::net::netip::Addr;
use rust_stdlib::net::url::{self, Url, Values};
use rust_stdlib::time::Duration;
use rust_stdlib_crypto::sha256;

/// How long a code is good for, from when the page issues it.
pub const CODE_TTL: Duration = Duration::from_mins(5);
/// How long an addition's `request` handle is good for, from begin: long
/// enough to open the page, read it, and create the passkey, after which the
/// code it leads to has its own CODE_TTL.
pub const REQUEST_HANDLE_TTL: Duration = Duration::from_mins(10);
/// How long a page ceremony lasts on the server. The page begins one as it
/// shows, before the tap, and the browser's `timeout` only starts at the
/// tap, so the server's lifetime is the longer one.
pub const PAGE_CHALLENGE_TTL: Duration = Duration::from_mins(10);
/// How long the page uses a ceremony it began ahead of the tap: long enough
/// before expiry for the browser's whole `timeout`.
pub const PAGE_PREPARED_FRESH: Duration = Duration::from_mins(6);

pub const PASSKEY_PAGE_PATH: &str = "/passkey";
pub const PAGE_BEGIN_PATH: &str = "/passkey/begin";
pub const PAGE_FINISH_PATH: &str = "/passkey/finish";

const MAX_CLIENT_ID_CHARS: usize = 512;
const MAX_REDIRECT_URI_CHARS: usize = 2_048;
const MAX_STATE_CHARS: usize = 1_024;
const MAX_NAME_CHARS: usize = 256;

/// The page's action, which its begin put in `external.url`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyAction {
    Login,
    Register,
}

impl PasskeyAction {
    pub fn parse(value: &str) -> Option<PasskeyAction> {
        match value {
            "login" => Some(PasskeyAction::Login),
            "register" => Some(PasskeyAction::Register),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PasskeyAction::Login => "login",
            PasskeyAction::Register => "register",
        }
    }
}

/// An authorization request as the page takes it (§4.12.2), validated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
    pub resource: String,
}

/// The passkey page's request: its own parameters (`action`, `name`,
/// `request`) besides the client's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyPageRequest {
    pub client: AuthorizationRequest,
    pub action: PasskeyAction,
    pub name: Option<String>,
    pub request: Option<String>,
}

/// A `redirect_uri` that the page may send a code to (§4.12.3): `https` with
/// a host; `http` on a loopback address, any port; or a private-use scheme
/// with a `.`, such as `com.example.app:/signed-in` (RFC 8252 §7.1). Never a
/// fragment or credentials (RFC 6749 §3.1.2).
pub fn redirect_target(value: &str) -> Option<Url> {
    if value.is_empty()
        || value.encode_utf16().count() > MAX_REDIRECT_URI_CHARS
        || value.contains('#')
    {
        return None;
    }
    let parsed = url::parse(value).ok()?;
    if parsed.user.is_some() {
        return None;
    }
    match parsed.scheme.as_str() {
        "https" => (!parsed.hostname().is_empty()).then_some(parsed),
        "http" => is_loopback(&parsed.hostname()).then_some(parsed),
        scheme => {
            let mut chars = scheme.chars();
            let shaped = chars.next().is_some_and(|c| c.is_ascii_lowercase())
                && chars.all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-')
                });
            (shaped && scheme.contains('.')).then_some(parsed)
        }
    }
}

fn is_loopback(hostname: &str) -> bool {
    matches!(hostname, "127.0.0.1" | "::1" | "localhost")
}

/// An `https` URL's host as a browser's `URL.host` gives it: lowercased,
/// without the default port.
fn https_host(redirect: &Url) -> String {
    let host = redirect.host.to_ascii_lowercase();
    host.strip_suffix(":443").map(str::to_owned).unwrap_or(host)
}

/// Who is asking, in the page's words (§4.12.3): an `https` redirect's host;
/// an app scheme as "An app on this device (com.example.myapp)"; a loopback
/// address as "An app on this device". `who` starts a sentence and `client`
/// is the same within one.
pub fn client_label(redirect: &Url) -> (String, String) {
    match redirect.scheme.as_str() {
        "https" => {
            let host = https_host(redirect);
            (host.clone(), host)
        }
        "http" => (
            "An app on this device".into(),
            "an app on this device".into(),
        ),
        scheme => (
            format!("An app on this device ({scheme})"),
            format!("an app on this device ({scheme})"),
        ),
    }
}

/// Whether the server recognises the client, so the page leaves out
/// "Unverified app.": only an `https` redirect on one of the server's own
/// passkey origins (`--webauthn.origin`), its first-party clients.
pub fn recognised_client(redirect: &Url, first_party: &[String]) -> bool {
    redirect.scheme == "https"
        && first_party
            .iter()
            .any(|origin| *origin == format!("https://{}", https_host(redirect)))
}

/// Whether a page on `origin` can run a ceremony for `rp_id`: its host is
/// the RP ID or under it, over `https`, or `http` on `localhost` for local
/// development (a secure context).
pub fn page_origin_serves(origin: &str, rp_id: &str) -> bool {
    let Ok(parsed) = url::parse(origin) else {
        return false;
    };
    let canonical = format!("{}://{}", parsed.scheme, parsed.host.to_ascii_lowercase());
    if canonical != origin || parsed.user.is_some() || !parsed.opaque.is_empty() {
        return false;
    }
    let host = parsed.hostname();
    match parsed.scheme.as_str() {
        "https" => {}
        "http" if host == "localhost" => {}
        _ => return false,
    }
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

/// The server's origin from the WebSocket address a connection reached
/// (§4.12.1): `https://` and its host and port, or `http://` for a `ws://`
/// address on a loopback host, which only local development uses. A `ws://`
/// address on any other host has an `https://` origin too, as clients work
/// it out. None for anything else.
pub fn origin_of_endpoint(endpoint: &str) -> Option<String> {
    let parsed = url::parse(endpoint).ok()?;
    // The host as a browser's `URL.host` gives it (canonical_host), the
    // port as a number without the scheme's default, so an explicit `:443`
    // or `:0443` names the same origin. Go's parser keeps the port's digits
    // as written and takes any number of them, where `new URL` throws past
    // 65535.
    let default_port = match parsed.scheme.as_str() {
        "ws" => 80,
        "wss" => 443,
        _ => return None,
    };
    let port = parsed.port();
    let bare = &parsed.host[..parsed.host.len() - port.len()];
    let hostname = canonical_host(bare.strip_suffix(':').unwrap_or(bare))?;
    let mut host = hostname.clone();
    if !port.is_empty() {
        let digits = port.trim_start_matches('0');
        let number = if digits.is_empty() {
            0
        } else {
            digits.parse::<u16>().ok()?
        };
        if number != default_port {
            host = format!("{host}:{number}");
        }
    }
    match parsed.scheme.as_str() {
        "ws" if is_loopback_host(&hostname) => Some(format!("http://{host}")),
        _ => Some(format!("https://{host}")),
    }
}

/// A host, as Go's parser leaves it (percent-decoded, IPv6 in brackets), as
/// `new URL` serializes it for a special scheme, or None where `new URL`
/// throws (WHATWG URL, host parsing): IPv4 in any of its number forms
/// written out in dotted decimal, IPv6 compressed (RFC 5952), and names
/// lowercased. rust-stdlib has no IDNA, so a host that is not ASCII is
/// None rather than a wrong origin, and an `xn--` label is not checked
/// (docs/DEVIATIONS.md).
fn canonical_host(host: &str) -> Option<String> {
    if let Some(inner) = host.strip_prefix('[') {
        let addr: Addr = inner.strip_suffix(']')?.parse().ok()?;
        if !addr.is6() || !addr.zone().is_empty() {
            return None;
        }
        return Some(format!("[{}]", ipv6_text(addr.as16())));
    }
    if host.is_empty() || !host.is_ascii() {
        return None;
    }
    let host = host.to_ascii_lowercase();
    // The forbidden domain code points.
    if host
        .bytes()
        .any(|b| b.is_ascii_control() || b" #%/:<>?@[\\]^|".contains(&b))
    {
        return None;
    }
    if !ends_in_number(&host) {
        return Some(host);
    }
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.len() > 4 {
        return None;
    }
    let numbers = parts
        .iter()
        .map(|part| ipv4_number(part))
        .collect::<Option<Vec<u64>>>()?;
    let (last, leading) = numbers.split_last()?;
    if leading.iter().any(|&n| n > 255) || *last >= 1 << (8 * (5 - numbers.len())) {
        return None;
    }
    let address = leading
        .iter()
        .enumerate()
        .fold(*last, |sum, (i, &n)| sum + (n << (8 * (3 - i))));
    Some(std::net::Ipv4Addr::from(address as u32).to_string())
}

/// WHATWG's "ends in a number": the last label, past one trailing dot, is
/// decimal digits or another IPv4 number, so the host must be an IPv4
/// address.
fn ends_in_number(host: &str) -> bool {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() == 1 {
            return false;
        }
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or("");
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())) || ipv4_number(last).is_some()
}

/// One part of an IPv4 address: decimal, `0x` hexadecimal, or octal after
/// a leading zero. Past u64 it saturates, which every caller refuses.
fn ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (radix, digits) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (16, hex)
        } else if part.len() > 1 && part.starts_with('0') {
            (8, &part[1..])
        } else {
            (10, part)
        };
    digits.chars().try_fold(0u64, |n, c| {
        let digit = c.to_digit(radix)?;
        Some(
            n.saturating_mul(u64::from(radix))
                .saturating_add(u64::from(digit)),
        )
    })
}

/// An IPv6 address as WHATWG serializes it: lowercase hex pieces without
/// leading zeros, the first longest run of two or more zero pieces written
/// `::`, and no dotted IPv4 tail.
fn ipv6_text(bytes: [u8; 16]) -> String {
    let pieces: Vec<u16> = bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    let (mut run_start, mut run_len) = (8, 1);
    let mut i = 0;
    while i < 8 {
        let start = i;
        while i < 8 && pieces[i] == 0 {
            i += 1;
        }
        if i - start > run_len {
            (run_start, run_len) = (start, i - start);
        }
        i += 1;
    }
    let mut text = String::new();
    let mut i = 0;
    while i < 8 {
        if i == run_start {
            text.push_str(if i == 0 { "::" } else { ":" });
            i += run_len;
            continue;
        }
        text.push_str(&format!("{:x}", pieces[i]));
        if i < 7 {
            text.push(':');
        }
        i += 1;
    }
    text
}

/// Whether a canonical host (canonical_host) is a loopback host for the
/// server's origin: `localhost` and names under it, 127.0.0.0/8, and
/// `[::1]`, as clients treat them. Wider than `redirect_target`'s loopback,
/// which the page keeps narrow.
fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host == "[::1]" {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts[1..]
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// One value of a parameter that must appear at most once (RFC 6749 §3.1):
/// `Err` when repeated.
fn single<'a>(query: &'a Values, name: &str) -> Result<Option<&'a str>, ()> {
    match query.0.get(name).map(Vec::as_slice) {
        None | Some([]) => Ok(None),
        Some([value]) => Ok(Some(value)),
        Some(_) => Err(()),
    }
}

fn s256_shaped(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The client's part of an authorization request (§4.12.2, §4.12.3),
/// checked in the order a reader would fix it: where the code goes first,
/// so every error before it is known to be safe stays on the page. Errors
/// are worded for the person looking at the page.
pub fn parse_authorization_request(
    query: &Values,
    origin: &str,
) -> Result<AuthorizationRequest, String> {
    let Ok(redirect_uri) = single(query, "redirect_uri") else {
        return Err(
            "The sign-in request names more than one return address (redirect_uri).".into(),
        );
    };
    let Some(redirect_uri) = redirect_uri.filter(|v| !v.is_empty()) else {
        return Err("The sign-in request has no return address (redirect_uri).".into());
    };
    if redirect_target(redirect_uri).is_none() {
        return Err("The sign-in request's return address (redirect_uri) is not one this server sends sign-ins to: it must be https, an app's own scheme with a dot in it, or http on this device (127.0.0.1, [::1] or localhost).".into());
    }
    let client_id = single(query, "client_id").ok().flatten().unwrap_or("");
    if client_id.is_empty() || client_id.encode_utf16().count() > MAX_CLIENT_ID_CHARS {
        return Err("The sign-in request has no valid client_id.".into());
    }
    if single(query, "response_type") != Ok(Some("code")) {
        return Err("The sign-in request must ask for a code (response_type=code).".into());
    }
    let method = single(query, "code_challenge_method");
    let code_challenge = single(query, "code_challenge").ok().flatten().unwrap_or("");
    if method != Ok(Some("S256")) || !s256_shaped(code_challenge) {
        return Err("The sign-in request must use PKCE with S256 (code_challenge and code_challenge_method=S256).".into());
    }
    let state = single(query, "state").ok().flatten().unwrap_or("");
    if state.is_empty() || state.encode_utf16().count() > MAX_STATE_CHARS {
        return Err("The sign-in request has no valid state.".into());
    }
    let resource = single(query, "resource");
    if resource != Ok(Some(origin)) {
        return Err(match resource {
            Ok(Some(other)) if !other.is_empty() => {
                format!("The sign-in request is for another server ({other}), not {origin}.")
            }
            _ => format!("The sign-in request must name this server (resource={origin})."),
        });
    }
    Ok(AuthorizationRequest {
        client_id: client_id.into(),
        redirect_uri: redirect_uri.into(),
        code_challenge: code_challenge.into(),
        state: state.into(),
        resource: origin.into(),
    })
}

/// An addition's handle: `rq_` and 32 random bytes, base64url.
pub fn request_handle_shaped(value: &str) -> bool {
    value.strip_prefix("rq_").is_some_and(s256_shaped)
}

/// The passkey page's request: the client's part, then the server's own
/// query that begin put in `external.url` (`action`, and `name` for a new
/// account or `request` for an addition).
pub fn parse_passkey_page_request(
    query: &Values,
    origin: &str,
) -> Result<PasskeyPageRequest, String> {
    let client = parse_authorization_request(query, origin)?;
    let Some(action) = single(query, "action")
        .ok()
        .flatten()
        .and_then(PasskeyAction::parse)
    else {
        return Err(
            "The sign-in request does not say whether to sign in or create a passkey (action)."
                .into(),
        );
    };
    let (Ok(name), Ok(request)) = (single(query, "name"), single(query, "request")) else {
        return Err("The sign-in request repeats a parameter.".into());
    };
    if action == PasskeyAction::Login && (name.is_some() || request.is_some()) {
        return Err("The sign-in request mixes a sign-in with a new passkey.".into());
    }
    if request.is_some_and(|r| !request_handle_shaped(r) || name.is_some()) {
        return Err("This link to add a passkey is not valid. Start again from the app.".into());
    }
    if name.is_some_and(|n| n.trim().is_empty() || n.encode_utf16().count() > MAX_NAME_CHARS) {
        return Err("The name for the new account is not valid.".into());
    }
    Ok(PasskeyPageRequest {
        client,
        action,
        name: name.map(|n| n.trim().to_owned()),
        request: request.map(str::to_owned),
    })
}

/// application/x-www-form-urlencoded as a browser's URLSearchParams writes
/// it, with spaces as `%20`, not `+`: clients add their parameters to the
/// page's query (§4.12.1), and some decode it and encode it again, which
/// keeps a `+` as a plus.
fn form_encode(pairs: &[(&str, &str)]) -> String {
    let escape = |text: &str| {
        let mut out = String::new();
        for b in text.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", escape(k), escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The page's URL, for `external.url`, with `params` as its query.
pub fn page_url(origin: &str, params: &[(&str, &str)]) -> String {
    let query = form_encode(params);
    if query.is_empty() {
        format!("{origin}{PASSKEY_PAGE_PATH}")
    } else {
        format!("{origin}{PASSKEY_PAGE_PATH}?{query}")
    }
}

/// `uri` with `params` added to its query, replacing any of the same name,
/// as a code or an error goes back (RFC 6749 §4.1.2).
pub fn redirect_with(uri: &str, params: &[(&str, &str)]) -> String {
    let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |s: &str| url::query_unescape(s).unwrap_or_else(|_| s.to_owned());
            (decode(k), decode(v))
        })
        .filter(|(k, _)| !params.iter().any(|(name, _)| name == k))
        .collect();
    pairs.extend(
        params
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    format!("{base}?{}", form_encode(&borrowed))
}

/// Whether `verifier` answers an S256 `challenge` (RFC 7636 §4.6).
pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let shaped = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
    shaped && URL_SAFE_NO_PAD.encode(sha256::sum256(verifier.as_bytes())) == challenge
}

#[cfg(test)]
mod tests {
    use super::*;

    /// oauth.test.ts. Each case fails if `origin_of_endpoint` loses the
    /// branch it names: wss to https, ws on loopback to http, ws elsewhere
    /// to https, and anything else to None.
    #[test]
    fn origin_of_endpoint_is_https_for_wss() {
        assert_eq!(
            origin_of_endpoint("wss://chat.example/ws").as_deref(),
            Some("https://chat.example")
        );
        assert_eq!(
            origin_of_endpoint("wss://chat.example:8443/apron/ws").as_deref(),
            Some("https://chat.example:8443")
        );
        assert_eq!(
            origin_of_endpoint("wss://localhost:8787/").as_deref(),
            Some("https://localhost:8787")
        );
    }

    /// Fails if an explicit default port or an uppercase host is kept: a
    /// browser's origin has neither, so the page's origin and `resource`
    /// would not match what clients send (oauth.ts, `new URL`).
    #[test]
    fn origin_of_endpoint_drops_the_default_port_and_lowercases() {
        for (endpoint, origin) in [
            ("wss://Chat.Example:443/ws", "https://chat.example"),
            ("ws://localhost:80/ws", "http://localhost"),
            ("ws://chat.example:80/", "https://chat.example"),
            ("ws://chat.example:443/", "https://chat.example:443"),
            ("wss://chat.example:80/", "https://chat.example:80"),
            ("wss://[::1]:443/", "https://[::1]"),
        ] {
            assert_eq!(
                origin_of_endpoint(endpoint).as_deref(),
                Some(origin),
                "{endpoint}"
            );
        }
    }

    /// Fails if a port keeps its leading zeros, keeps a zero-padded default,
    /// or is taken past 65535: each case is what `new URL(endpoint).host`
    /// gives in Bun, or None where it throws.
    #[test]
    fn origin_of_endpoint_reads_the_port_as_a_number() {
        for (endpoint, origin) in [
            ("wss://chat.example:0443/", Some("https://chat.example")),
            (
                "wss://chat.example:0000000000000000000000443/",
                Some("https://chat.example"),
            ),
            ("wss://chat.example:00080/", Some("https://chat.example:80")),
            ("ws://chat.example:00080/", Some("https://chat.example")),
            (
                "wss://chat.example:08443/",
                Some("https://chat.example:8443"),
            ),
            ("wss://chat.example:0/", Some("https://chat.example:0")),
            ("wss://chat.example:000/", Some("https://chat.example:0")),
            (
                "wss://chat.example:65535/",
                Some("https://chat.example:65535"),
            ),
            ("wss://chat.example:/", Some("https://chat.example")),
            ("wss://[::1]:0443/", Some("https://[::1]")),
            ("ws://[::1]:0080/", Some("http://[::1]")),
            ("ws://localhost:08787/", Some("http://localhost:8787")),
            ("wss://chat.example:65536/", None),
            ("wss://chat.example:99999999999999999999/", None),
            ("wss://chat.example:+443/", None),
        ] {
            assert_eq!(
                origin_of_endpoint(endpoint).as_deref(),
                origin,
                "{endpoint}"
            );
        }
    }

    /// Fails if a host is left as written where `new URL` rewrites it, or
    /// gives an origin where `new URL` throws: each case is what
    /// `new URL(endpoint).host` gives in Bun, with loopback judged on that
    /// host, or None where it throws or is not ASCII (docs/DEVIATIONS.md).
    #[test]
    fn origin_of_endpoint_canonicalizes_the_host_as_new_url() {
        for (endpoint, origin) in [
            ("ws://127.1:0080/", Some("http://127.0.0.1")),
            ("ws://0x7f.1/", Some("http://127.0.0.1")),
            ("ws://0177.0.0.1/", Some("http://127.0.0.1")),
            ("ws://2130706433/", Some("http://127.0.0.1")),
            ("ws://127.0.0.1./", Some("http://127.0.0.1")),
            ("ws://0x/", Some("https://0.0.0.0")),
            ("ws://1.2.65535/", Some("https://1.2.255.255")),
            ("ws://127.0.0.256/", None),
            ("ws://1.2.3.4.5/", None),
            ("ws://chat.example.123/", None),
            ("ws://09.1.1.1/", None),
            ("ws://4294967296/", None),
            ("ws://1.256.1.1/", None),
            ("ws://1.2.65536/", None),
            ("ws://[0:0:0:0:0:0:0:1]:0080/", Some("http://[::1]")),
            ("ws://[::ffff:127.0.0.1]/", Some("https://[::ffff:7f00:1]")),
            ("ws://[::127.0.0.1]/", Some("https://[::7f00:1]")),
            ("ws://[1:0:0:2:0:0:0:3]/", Some("https://[1:0:0:2::3]")),
            ("ws://[1:0:0:2:0:0:3:4]/", Some("https://[1::2:0:0:3:4]")),
            ("ws://[1:0:2:3:4:5:6:7]/", Some("https://[1:0:2:3:4:5:6:7]")),
            ("ws://[FE80::1]/", Some("https://[fe80::1]")),
            ("ws://[::]/", Some("https://[::]")),
            ("ws://[fe80::1%25eth0]/", None),
            ("ws://APP.LOCALHOST/", Some("http://app.localhost")),
            ("ws://localhost./", Some("https://localhost.")),
            ("ws://a%25b/", None),
            ("wss://:443/", None),
            ("wss://chat.example::443/", None),
            ("wss://bücher.example:0443/", None),
        ] {
            assert_eq!(
                origin_of_endpoint(endpoint).as_deref(),
                origin,
                "{endpoint}"
            );
        }
        // Where `new URL` gives an origin but Go's parser refuses the host
        // first (an ASCII percent-escape, `{` or a backquote), or splits
        // the address with no host (docs/DEVIATIONS.md).
        for endpoint in [
            "ws://ch%41t.example/",
            "ws://a{b/",
            "ws://a`b/",
            "ws:example.org",
            "ws:///example.org",
        ] {
            assert_eq!(origin_of_endpoint(endpoint), None, "{endpoint}");
        }
    }

    #[test]
    fn origin_of_endpoint_is_http_for_ws_on_loopback() {
        for (endpoint, origin) in [
            ("ws://localhost:8787/", "http://localhost:8787"),
            ("ws://app.localhost:8787/", "http://app.localhost:8787"),
            ("ws://127.0.0.1:8787/", "http://127.0.0.1:8787"),
            ("ws://127.0.0.2/ws", "http://127.0.0.2"),
            ("ws://[::1]:8787/", "http://[::1]:8787"),
        ] {
            assert_eq!(
                origin_of_endpoint(endpoint).as_deref(),
                Some(origin),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn origin_of_endpoint_is_https_for_ws_elsewhere() {
        for (endpoint, origin) in [
            ("ws://chat.example/ws", "https://chat.example"),
            ("ws://chat.example:8080/", "https://chat.example:8080"),
            (
                "ws://localhost.chat.example/",
                "https://localhost.chat.example",
            ),
            (
                "ws://127.0.0.1.chat.example/",
                "https://127.0.0.1.chat.example",
            ),
            ("ws://10.0.0.5:8787/", "https://10.0.0.5:8787"),
            ("ws://[::2]/", "https://[::2]"),
        ] {
            assert_eq!(
                origin_of_endpoint(endpoint).as_deref(),
                Some(origin),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn origin_of_endpoint_is_none_for_anything_else() {
        for endpoint in ["", "https://chat.example/ws", "not a url"] {
            assert_eq!(origin_of_endpoint(endpoint), None, "{endpoint}");
        }
    }

    /// Fails if any refused shape gets through: a non-loopback http, a
    /// scheme without a dot, a fragment, credentials, `javascript:`, `data:`,
    /// or an https URL without a host.
    #[test]
    fn redirect_target_takes_https_app_schemes_and_loopback_only() {
        for good in [
            "https://chat.alice.dev/callback",
            "com.example.myapp:/signed-in",
            "http://127.0.0.1:53682/callback",
            "http://[::1]:8080/cb",
            "http://localhost/cb",
            "HTTPS://Chat.Alice.dev/cb",
        ] {
            assert!(redirect_target(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "http://evil.example/callback",
            "myapp:/no-dot",
            "https://chat.alice.dev/cb#fragment",
            "https://user:pass@chat.alice.dev/cb",
            "https://user@chat.alice.dev/cb",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https:evil.example",
            "https:///path",
            "http://127.0.0.2/cb",
        ] {
            assert!(redirect_target(bad).is_none(), "{bad}");
        }
        assert!(redirect_target(&format!("https://a.example/{}", "x".repeat(2_048))).is_none());
    }

    /// Fails if a label is swapped or loses its scheme or host.
    #[test]
    fn client_label_names_the_host_or_the_scheme() {
        let label = |uri: &str| client_label(&redirect_target(uri).unwrap());
        assert_eq!(
            label("https://Chat.Alice.dev:443/cb"),
            ("chat.alice.dev".into(), "chat.alice.dev".into())
        );
        assert_eq!(
            label("https://chat.alice.dev:8443/cb").0,
            "chat.alice.dev:8443"
        );
        assert_eq!(
            label("http://127.0.0.1:1/cb"),
            (
                "An app on this device".into(),
                "an app on this device".into()
            )
        );
        assert_eq!(
            label("com.example.myapp:/signed-in"),
            (
                "An app on this device (com.example.myapp)".into(),
                "an app on this device (com.example.myapp)".into()
            )
        );
    }

    /// Fails if an app scheme, a loopback client or another site counts as
    /// first party.
    #[test]
    fn recognised_client_is_an_https_first_party_origin_only() {
        let first = vec!["https://chat.example".to_owned()];
        let recognised = |uri: &str| recognised_client(&redirect_target(uri).unwrap(), &first);
        assert!(recognised("https://chat.example/cb"));
        assert!(recognised("https://CHAT.example:443/cb"));
        assert!(!recognised("https://other.example/cb"));
        assert!(!recognised("https://chat.example:8443/cb"));
        assert!(!recognised("http://localhost/cb"));
    }

    /// Fails if a page is served off the RP ID, over http elsewhere than
    /// localhost, or for an origin that is not exactly an origin.
    #[test]
    fn page_origin_serves_the_rp_id_and_hosts_under_it() {
        assert!(page_origin_serves("https://chat.example", "chat.example"));
        assert!(page_origin_serves("https://a.chat.example", "chat.example"));
        assert!(page_origin_serves(
            "https://chat.example:8443",
            "chat.example"
        ));
        assert!(page_origin_serves("http://localhost", "localhost"));
        assert!(page_origin_serves("http://localhost:8080", "localhost"));
        assert!(page_origin_serves("https://localhost", "localhost"));
        for (origin, rp_id) in [
            ("http://chat.example", "chat.example"),
            ("https://evilchat.example", "chat.example"),
            ("https://chat.example/", "chat.example"),
            ("https://CHAT.example", "chat.example"),
            ("https://example", "chat.example"),
            ("http://127.0.0.1:8080", "localhost"),
            ("ftp://chat.example", "chat.example"),
            ("not a url", "chat.example"),
        ] {
            assert!(!page_origin_serves(origin, rp_id), "{origin} for {rp_id}");
        }
    }

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// RFC 7636 Appendix B. Fails if the digest, the encoding, or the
    /// verifier's shape check changes.
    #[test]
    fn pkce_matches_rfc_7636_appendix_b() {
        assert!(pkce_matches(VERIFIER, CHALLENGE));
        assert!(!pkce_matches(&VERIFIER.replace('d', "e"), CHALLENGE));
        assert!(!pkce_matches("short", CHALLENGE));
        assert!(!pkce_matches(&format!("{VERIFIER}!"), CHALLENGE));
    }

    fn query(pairs: &[(&str, &str)]) -> Values {
        let mut values = Values::new();
        for (k, v) in pairs {
            values.add(k, v);
        }
        values
    }

    fn valid() -> Vec<(&'static str, &'static str)> {
        vec![
            ("response_type", "code"),
            ("client_id", "com.example.myapp"),
            ("redirect_uri", "com.example.myapp:/signed-in"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "q8Rz"),
            ("resource", "https://chat.example"),
            ("action", "login"),
        ]
    }

    fn parse_with(
        change: &[(&'static str, Option<&'static str>)],
    ) -> Result<PasskeyPageRequest, String> {
        let mut pairs = valid();
        for (key, value) in change {
            pairs.retain(|(k, _)| k != key);
            if let Some(value) = value {
                pairs.push((key, value));
            }
        }
        parse_passkey_page_request(&query(&pairs), "https://chat.example")
    }

    /// Fails if a limit counts characters: Cloudflare's `.length` counts
    /// UTF-16 code units, which an emoji takes two of.
    #[test]
    fn limits_count_utf16_code_units() {
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let emoji = |n: usize| leak("\u{1F600}".repeat(n));
        let state = emoji(MAX_STATE_CHARS / 2 + 1);
        assert!(parse_with(&[("state", Some(state))])
            .unwrap_err()
            .contains("no valid state"));
        let client = emoji(MAX_CLIENT_ID_CHARS / 2 + 1);
        assert!(parse_with(&[("client_id", Some(client))])
            .unwrap_err()
            .contains("no valid client_id"));
        let name = emoji(MAX_NAME_CHARS / 2 + 1);
        assert!(
            parse_with(&[("action", Some("register")), ("name", Some(name))])
                .unwrap_err()
                .contains("name for the new account is not valid")
        );
        let redirect = leak(format!(
            "https://chat.example/{}",
            "\u{1F600}".repeat(MAX_REDIRECT_URI_CHARS / 2)
        ));
        assert!(redirect_target(redirect).is_none());
        assert!(parse_with(&[("state", Some(emoji(MAX_STATE_CHARS / 2)))]).is_ok());
    }

    /// Fails if a check is dropped, or its text no longer names what to
    /// fix: each case breaks one parameter of a valid request.
    #[test]
    fn parse_passkey_page_request_refuses_each_broken_parameter() {
        let parsed = parse_with(&[]).unwrap();
        assert_eq!(parsed.action, PasskeyAction::Login);
        assert_eq!(parsed.client.resource, "https://chat.example");
        for (change, text) in [
            (
                vec![("redirect_uri", Some("http://evil.example/cb"))],
                "is not one this server sends sign-ins to",
            ),
            (vec![("redirect_uri", None)], "no return address"),
            (
                vec![("resource", Some("https://other.example"))],
                "for another server (https://other.example), not https://chat.example.",
            ),
            (
                vec![("resource", None)],
                "must name this server (resource=https://chat.example).",
            ),
            (vec![("code_challenge", None)], "PKCE with S256"),
            (
                vec![("code_challenge_method", Some("plain"))],
                "PKCE with S256",
            ),
            (vec![("response_type", Some("token"))], "response_type=code"),
            (vec![("state", None)], "no valid state"),
            (vec![("client_id", None)], "no valid client_id"),
            (vec![("action", Some("switch"))], "(action)"),
            (
                vec![
                    ("action", Some("register")),
                    ("request", Some("rq_not-a-handle")),
                ],
                "add a passkey is not valid",
            ),
            (
                vec![("name", Some("Ada"))],
                "mixes a sign-in with a new passkey",
            ),
            (
                vec![("action", Some("register")), ("name", Some("   "))],
                "name for the new account is not valid",
            ),
        ] {
            let error = parse_with(&change).unwrap_err();
            assert!(error.contains(text), "{change:?}: {error}");
        }
        let mut repeated = valid();
        repeated.push(("redirect_uri", "com.example.myapp:/other"));
        assert!(
            parse_passkey_page_request(&query(&repeated), "https://chat.example")
                .unwrap_err()
                .contains("more than one return address")
        );
        let handle = format!("rq_{}", "A".repeat(43));
        let mut addition = valid();
        addition.retain(|(k, _)| *k != "action");
        addition.push(("action", "register"));
        addition.push(("request", &handle));
        let parsed = parse_passkey_page_request(&query(&addition), "https://chat.example").unwrap();
        assert_eq!(parsed.request.as_deref(), Some(handle.as_str()));
        let named = parse_with(&[("action", Some("register")), ("name", Some("  Ada  "))]).unwrap();
        assert_eq!(named.name.as_deref(), Some("Ada"));
    }

    /// Fails if a space is written as `+`, or a `+` is not escaped.
    #[test]
    fn page_url_writes_spaces_as_percent_20() {
        assert_eq!(
            page_url(
                "https://localhost",
                &[("action", "register"), ("name", "Sim Passkey+1")]
            ),
            "https://localhost/passkey?action=register&name=Sim%20Passkey%2B1"
        );
        assert_eq!(
            page_url("https://localhost", &[("action", "login")]),
            "https://localhost/passkey?action=login"
        );
    }

    /// Fails if the code is not added, an existing parameter is kept twice,
    /// or the issuer is not escaped.
    #[test]
    fn redirect_with_adds_and_replaces_parameters() {
        assert_eq!(
            redirect_with(
                "com.example.myapp:/signed-in",
                &[("code", "c"), ("state", "s"), ("iss", "https://localhost")]
            ),
            "com.example.myapp:/signed-in?code=c&state=s&iss=https%3A%2F%2Flocalhost"
        );
        assert_eq!(
            redirect_with("https://a.example/cb?keep=1&state=old", &[("state", "new")]),
            "https://a.example/cb?keep=1&state=new"
        );
    }
}
