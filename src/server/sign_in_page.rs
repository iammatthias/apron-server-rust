//! The passkey page's HTML (§4.10.1): apron-server-cloudflare's
//! `sign-in-page.ts`, its passkey page only. One server-rendered page with a
//! small inline script that runs `navigator.credentials` on the server's own
//! origin, so the passkey's RP ID always fits. The wording is Cloudflare's,
//! on one screen: who is asking and what they get, before the passkey. A
//! verified passkey goes straight back to the client with its code.

use super::oauth::{PAGE_BEGIN_PATH, PAGE_FINISH_PATH, PAGE_PREPARED_FRESH};
use super::protocol::{encode_json, Json};
use crate::obj;

/// The page's first screen: a sign-in, a new account, or an addition to
/// `account`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Login,
    Register,
    Add,
}

impl Start {
    fn as_str(self) -> &'static str {
        match self {
            Start::Login => "login",
            Start::Register => "register",
            Start::Add => "add",
        }
    }
}

/// What the page shows: everything is text, escaped here.
pub struct PageView<'a> {
    pub start: Start,
    /// The server's title, as in the `server` frame.
    pub title: &'a str,
    /// The server's host, such as `chat.example`.
    pub host: &'a str,
    /// Who is asking, at the start of a sentence and within one
    /// (`oauth::client_label`).
    pub who: &'a str,
    pub client: &'a str,
    /// Whether the server recognises the client, which drops "Unverified
    /// app."
    pub recognised: bool,
    /// The account an addition adds to: its user_id and name.
    pub account: Option<(&'a str, &'a str)>,
    /// The page's own query, which its script sends back with begin.
    pub query: &'a str,
    /// Where Cancel goes: the redirect with `error=access_denied`.
    pub deny: &'a str,
}

/// The headers every page response carries: never framed, never cached, no
/// referrer to the client, and no Cross-Origin-Opener-Policy (§4.12.3: web
/// clients open the page in a popup and lose it if it is cut off). An
/// error page runs no script.
pub fn page_headers(nonce: &str, script: bool) -> [(&'static str, String); 6] {
    let style = format!("'nonce-{nonce}'");
    let script = if script {
        style.clone()
    } else {
        "'none'".to_owned()
    };
    [
        ("Content-Type", "text/html; charset=utf-8".into()),
        ("Cache-Control", "no-store".into()),
        ("Content-Security-Policy", format!("default-src 'none'; script-src {script}; style-src {style}; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")),
        ("X-Frame-Options", "DENY".into()),
        ("X-Content-Type-Options", "nosniff".into()),
        ("Referrer-Policy", "no-referrer".into()),
    ]
}

pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// JSON inside a `<script type="application/json">`: no `<` can close the
/// element.
fn script_json(value: &Json) -> String {
    let encoded = String::from_utf8(encode_json(value).unwrap_or_default()).unwrap_or_default();
    encoded
        .replace('<', "\\u003c")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The page's styles: Cloudflare's, for the elements the passkey page uses.
const STYLE: &str = r#"
:root { color-scheme: light dark; --bg: #faf8f4; --chip: #ffffff; --text: #161a23; --muted: #5b6170; --line: #dfd9cf; --accent: #a63d17; --on-accent: #ffffff; --ok: #2d6a45; --err: #a3261b; --focus: #161a23; }
@media (prefers-color-scheme: dark) { :root { --bg: #121316; --chip: #1c1e23; --text: #eceae6; --muted: #a5a6ac; --line: #34363d; --accent: #ec8a5f; --on-accent: #1a0c05; --ok: #86cf9e; --err: #f4907f; --focus: #eceae6; } }
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; min-height: 100vh; padding: 72px 16px 32px; background: var(--bg); color: var(--text); font: 17px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 26rem; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.brand { display: flex; align-items: center; gap: 8px; margin: 0 0 16px; font-size: 0.875rem; color: var(--muted); }
.brand b { color: var(--text); }
.mark { width: 24px; height: 24px; flex: none; }
.mark rect { fill: var(--accent); }
.mark path { fill: var(--bg); }
h1 { font-size: 1.875rem; line-height: 1.15; letter-spacing: -0.02em; margin: 0; }
p { margin: 0; }
h1 + p { margin-top: -8px; }
.muted { color: var(--muted); font-size: 0.9375rem; }
.warn { color: var(--err); font-weight: 600; }
.i { width: 22px; height: 22px; }
.actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
button { font: inherit; font-size: 1rem; font-weight: 600; border-radius: 999px; padding: 12px 22px; min-height: 48px; cursor: pointer; border: 1px solid var(--line); background: transparent; color: var(--text); }
button.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
button:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; }
button:disabled { opacity: 0.6; cursor: default; }
.toast { position: fixed; z-index: 1; top: 12px; left: 50%; translate: -50% 0; width: min(26rem, calc(100% - 32px)); pointer-events: none; }
.status { margin: 0; min-height: 48px; padding: 12px 16px; font-size: 0.9375rem; border: 1px solid var(--line); border-radius: 14px; background: var(--chip); box-shadow: 0 8px 24px rgb(0 0 0 / 0.2); pointer-events: auto; transition: opacity 0.15s, translate 0.15s; }
.status:empty { opacity: 0; translate: 0 -8px; pointer-events: none; box-shadow: none; }
.status.error { padding-right: 52px; border-color: var(--err); color: var(--err); font-weight: 600; }
.toast > button { position: absolute; top: 2px; right: 2px; width: 44px; min-height: 44px; padding: 0; border: 0; border-radius: 12px; color: var(--muted); pointer-events: auto; }
.status:not(.error) + button { display: none; }
.toast > button > .i { width: 18px; height: 18px; }
@media (prefers-reduced-motion: reduce) { .status { transition: none; } }
.v { color: var(--accent); }
@media (max-width: 30rem) { h1 { font-size: 1.625rem; } .actions button { flex: 1 1 100%; } }
"#;

const ICON_X: &str = r#"<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>"#;

/// The line at the top of every page: the server's mark, its title and its
/// host (both already escaped).
fn brand(title: &str, host: &str) -> String {
    format!(
        r#"<header class="brand"><svg class="mark" viewBox="0 0 28 28" aria-hidden="true"><rect width="28" height="28" rx="8"/><path d="M8.5 8h11a2.5 2.5 0 0 1 2.5 2.5v6a2.5 2.5 0 0 1-2.5 2.5H14l-4.5 3.5V19h-1A2.5 2.5 0 0 1 6 16.5v-6A2.5 2.5 0 0 1 8.5 8z"/></svg><span><b>{title}</b> {host}</span></header>"#
    )
}

/// What the page script shares with Cloudflare's: `$`, `status`, the option
/// parsers, `credentialJson`, `post` (same origin, JSON, no cookies),
/// `finish`, which sends a finish again while the server can't be reached,
/// and `busy`.
const PAGE_HELPERS: &str = r#"
const $ = (id) => document.getElementById(id);
const say = (text, kind) => { $("status").className = text ? "status " + kind : "status"; $("status").textContent = text; };
const status = (text) => say(text, "error");
const hint = (text) => say(text, "hint");
const fromB64 = (text) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
const isBinary = (value) => ArrayBuffer.isView(value) || Object.prototype.toString.call(value) === "[object ArrayBuffer]";
const toB64 = (value) => {
	const bytes = ArrayBuffer.isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};
function requestOptions(json) {
	if (PublicKeyCredential.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(json);
	return { ...json, challenge: fromB64(json.challenge), allowCredentials: (json.allowCredentials || []).map((c) => ({ ...c, id: fromB64(c.id) })) };
}
function creationOptions(json) {
	if (PublicKeyCredential.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(json);
	return { ...json, challenge: fromB64(json.challenge), user: { ...json.user, id: fromB64(json.user.id) }, excludeCredentials: (json.excludeCredentials || []).map((c) => ({ ...c, id: fromB64(c.id) })) };
}
function readCredential(credential) {
	const read = (property, getter) => {
		try { const value = property(); if (value !== undefined && value !== null) return value; } catch {}
		try { const value = getter ? getter() : undefined; return value === null ? undefined : value; } catch { return undefined; }
	};
	const r = read(() => credential.response) || {};
	const response = {};
	const put = (key, value) => { if (isBinary(value)) response[key] = toB64(value); };
	put("clientDataJSON", read(() => r.clientDataJSON));
	put("attestationObject", read(() => r.attestationObject));
	put("authenticatorData", read(() => r.authenticatorData, () => r.getAuthenticatorData()));
	put("signature", read(() => r.signature));
	put("userHandle", read(() => r.userHandle));
	put("publicKey", read(() => undefined, () => r.getPublicKey()));
	const algorithm = read(() => undefined, () => r.getPublicKeyAlgorithm());
	if (typeof algorithm === "number") response.publicKeyAlgorithm = algorithm;
	const transports = read(() => undefined, () => r.getTransports());
	if (Array.isArray(transports)) response.transports = [...transports];
	const rawId = read(() => credential.rawId);
	const id = read(() => credential.id) || (isBinary(rawId) ? toB64(rawId) : "");
	const attachment = read(() => credential.authenticatorAttachment);
	const extensions = read(() => credential.getClientExtensionResults());
	const convert = (entry) => isBinary(entry) ? toB64(entry) : Array.isArray(entry) ? entry.map(convert) : entry && typeof entry === "object" ? Object.fromEntries(Object.entries(entry).map(([key, inner]) => [key, convert(inner)])) : entry;
	return { id, rawId: isBinary(rawId) ? toB64(rawId) : id, type: "public-key", response, clientExtensionResults: extensions && typeof extensions === "object" ? convert(extensions) : {}, ...(attachment ? { authenticatorAttachment: attachment } : {}) };
}
function credentialJson(credential) {
	const fields = readCredential(credential);
	let json;
	try {
		if (typeof credential.toJSON !== "function") return fields;
		json = credential.toJSON();
	} catch { return fields; }
	if (!json || typeof json !== "object" || !json.response || typeof json.response !== "object") return fields;
	for (const key of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
		if (typeof fields.response[key] === "string" && json.response[key] !== fields.response[key]) return fields;
	}
	if (fields.rawId && json.rawId !== fields.rawId) return fields;
	if (!json.clientExtensionResults || typeof json.clientExtensionResults !== "object") return { ...json, clientExtensionResults: fields.clientExtensionResults };
	return json;
}

async function post(path, body) {
	try {
		const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), credentials: "omit" });
		const json = await response.json().catch(() => ({}));
		if (!response.ok) return { error: json.error || "Something went wrong. Try again." };
		return json;
	} catch {
		return { error: "Could not reach the server. Check your connection and try again.", network: true };
	}
}
async function finish(body) {
	let result = await post(FINISH_PATH, body);
	for (let wait = 1_000; result.network && wait <= 4_000; wait *= 2) {
		await new Promise((resolve) => setTimeout(resolve, wait));
		result = await post(FINISH_PATH, body);
	}
	return result;
}
function busy(on) { for (const button of document.querySelectorAll("button:not([data-dismiss])")) button.disabled = on; }
"#;

/// The page's script: prepares the screen's ceremony as it shows (so the
/// click that the browser needs goes straight to the passkey prompt), runs
/// it, sends the credential to the server, and goes back to the client with
/// the code. Cancel goes back with `error=access_denied`.
const SCRIPT: &str = r#"
const primary = config.start === "login" ? "login" : "register";
let prepared = null;
let preparing = null;
let refreshes = 0;

function prepare(action) {
	prepared = null;
	const mine = { action };
	preparing = mine;
	mine.done = post(BEGIN_PATH, { page: "passkey", query: config.query, action }).then((result) => {
		if (preparing !== mine) return;
		preparing = null;
		if (result.error) { status(result.error); return; }
		const held = { action, options: result, at: Date.now() };
		prepared = held;
		if (refreshes < 5) setTimeout(() => { if (prepared === held) { refreshes++; prepare(action); } }, PREPARED_FRESH_MS);
	});
	return mine.done;
}

async function passkey(action) {
	status("");
	if (!window.PublicKeyCredential || !navigator.credentials) { status("This browser cannot use passkeys."); return; }
	if (prepared && Date.now() - prepared.at > PREPARED_FRESH_MS) prepared = null;
	if (!prepared || prepared.action !== action) {
		busy(true);
		await (preparing && preparing.action === action ? preparing.done : prepare(action));
		busy(false);
		if (!prepared || prepared.action !== action) return;
	}
	const options = prepared.options;
	prepared = null;
	busy(true);
	let credential;
	try {
		credential = action === "login"
			? await navigator.credentials.get({ publicKey: requestOptions(options.public_key) })
			: await navigator.credentials.create({ publicKey: creationOptions(options.public_key) });
	} catch (error) {
		busy(false);
		status(error && error.name === "NotAllowedError" ? "No passkey was used. Try again when you're ready." : "Your browser could not use a passkey" + (error && error.message ? ": " + error.message : "."));
		prepare(primary);
		return;
	}
	const result = await finish({ challenge_id: options.challenge_id, credential: credentialJson(credential) });
	if (result.error) { busy(false); status(result.error); prepare(primary); return; }
	location.assign(result.redirect);
}

for (const button of document.querySelectorAll("[data-passkey]")) button.addEventListener("click", () => passkey(button.dataset.passkey || primary));
for (const button of document.querySelectorAll("[data-cancel]")) button.addEventListener("click", () => { busy(true); location.assign(config.deny); });
prepare(primary);
for (const button of document.querySelectorAll("[data-dismiss]")) button.addEventListener("click", () => {
	status("");
	const next = [...document.querySelectorAll("main input, main button")].find((control) => control.offsetParent !== null && !control.disabled);
	if (next) next.focus();
});
"#;

/// The whole script, with the page's paths and its freshness window.
fn script() -> String {
    format!(
        "\n\"use strict\";\nconst config = JSON.parse(document.getElementById(\"config\").textContent);\nconst BEGIN_PATH = {begin:?};\nconst FINISH_PATH = {finish:?};\nconst PREPARED_FRESH_MS = {fresh};\n{PAGE_HELPERS}{SCRIPT}",
        begin = PAGE_BEGIN_PATH,
        finish = PAGE_FINISH_PATH,
        fresh = PAGE_PREPARED_FRESH.milliseconds(),
    )
}

/// The passkey page for a request already checked.
pub fn render_sign_in_page(view: &PageView, nonce: &str) -> String {
    let e = escape_html;
    let v = |text: &str| format!(r#"<span class="v">{}</span>"#, e(text));
    let only_continue = "Only continue if you started this sign-in.";
    let caution = if view.recognised {
        format!(r#"<p class="muted" data-only-continue>{only_continue}</p>"#)
    } else {
        format!(
            r#"<p class="muted"><span class="warn">Unverified app.</span> <span data-only-continue>{only_continue}</span></p>"#
        )
    };
    let cancel = r#"<button type="button" data-cancel>Cancel</button>"#;
    let toast = format!(
        r#"<div class="toast"><p id="status" class="status" role="status" aria-live="polite"></p><button type="button" data-dismiss aria-label="Dismiss">{ICON_X}</button></div>"#
    );
    let screen = match view.start {
        Start::Login => format!(
            "<h1>Sign in to {} on {}?</h1>\n<p>It can read and send messages as you.</p>\n{caution}\n\n<div class=\"actions\"><button type=\"button\" class=\"primary\" data-passkey>Continue with passkey</button>{cancel}</div>",
            v(view.title),
            v(view.client)
        ),
        Start::Register => format!(
            "<h1>Join {} on {}?</h1>\n<p>It can read and send messages as you.</p>\n{caution}\n<div class=\"actions\"><button type=\"button\" class=\"primary\" data-passkey>Create passkey</button>{cancel}</div>",
            v(view.title),
            v(view.client)
        ),
        Start::Add => {
            let account = view
                .account
                .map(|(user_id, name)| format!("{name} (@{user_id})"))
                .unwrap_or_default();
            format!(
                "<h1>Add a passkey</h1>\n<p>{} wants to add a passkey to {}.</p>\n{caution}\n<div class=\"actions\"><button type=\"button\" class=\"primary\" data-passkey>Create passkey</button>{cancel}</div>",
                v(view.who),
                v(&account)
            )
        }
    };
    let page_title = match view.start {
        Start::Add => "Add a passkey".to_owned(),
        Start::Register => format!("Join {}", view.title),
        Start::Login => format!("Sign in to {}", view.title),
    };
    let config = obj! {
        "page" => "passkey", "start" => view.start.as_str(), "query" => view.query, "deny" => view.deny,
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<title>{title}</title>\n<style nonce=\"{nonce}\">{STYLE}</style>\n</head>\n<body>\n<main>\n{brand}\n{screen}\n\n\n<noscript><p>This page needs JavaScript to sign you in.</p></noscript>\n</main>\n{toast}\n<script type=\"application/json\" id=\"config\">{config}</script>\n<script nonce=\"{nonce}\">{script}</script>\n\n\n</body>\n</html>",
        title = e(&page_title),
        brand = brand(&e(view.title), &e(view.host)),
        config = script_json(&config.into()),
        script = script(),
    )
}

/// A page for a request that cannot go on: shown here, never redirected
/// (the return address may not be safe).
pub fn render_error_page(
    title: &str,
    message: &str,
    nonce: &str,
    server: Option<(&str, &str)>,
) -> String {
    let e = escape_html;
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{title}</title>\n<style nonce=\"{nonce}\">{STYLE}</style>\n</head>\n<body>\n<main>\n{brand}\n<h1>{title}</h1>\n<p>{message}</p>\n<p class=\"muted\">Close this window and start again from the app.</p>\n</main>\n</body>\n</html>",
        title = e(title),
        message = e(message),
        brand = server.map_or(String::new(), |(t, h)| brand(&e(t), &e(h))),
    )
}
