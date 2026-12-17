//! Push kind `webhook` (§4.9.4): the Standard Webhooks pieces, as
//! apron-server-cloudflare's `src/webhook.ts` has them. Calls and endpoint
//! verifications are signed with the asymmetric scheme `v2a`, Ed25519 over
//! the SHA-256 of `endpoint_id.msg_id.timestamp.body`, with each
//! `--push.webhook-key`, a `whsk_` secret key (the 32-byte Ed25519 seed in
//! standard base64), whose public key `server.push.webhook` advertises as a
//! `whpk_` key. The endpoint verification extension's answer is `v2a,` and
//! the base64 HMAC-SHA256 of the challenge under HMAC-SHA256(public key
//! bytes + "." + endpoint_id, "wev-v1"). A call's short-lived
//! `apron_webhook_` token is signed with an HMAC key derived from the same
//! secret keys, so it needs no storage; it names the rooms of the call by
//! short tags under the same key.
//!
//! References: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
//! and its spec/extensions/endpoint-verification.md.

use rust_stdlib::encoding::base64::{STANDARD, URL_SAFE_NO_PAD};
use rust_stdlib::time::Duration;
use rust_stdlib_crypto::{ed25519, hmac, rand, sha256, subtle};

pub const SECRET_KEY_PREFIX: &str = "whsk_";
pub const PUBLIC_KEY_PREFIX: &str = "whpk_";
/// A call's bearer token (§4.9.4 `token`), told from other tokens by its
/// prefix.
pub const TOKEN_PREFIX: &str = "apron_webhook_";
/// How long a call's token signs in: 15 minutes, as Cloudflare's
/// WEBHOOK_TOKEN_TTL_MS.
pub const TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
const VERIFICATION_LABEL: &[u8] = b"wev-v1";
const TOKEN_LABEL: &[u8] = b"apron-webhook-token-v1";
/// The signing keys `--push.webhook-key` may list: the current one and
/// those being rotated out.
pub const MAX_SIGNING_KEYS: usize = 3;

/// Cloudflare's WEBHOOK_LIMITS.
pub mod limits {
    use rust_stdlib::time::Duration;

    /// Webhook registrations one account may hold.
    pub const PER_USER: usize = 2;
    /// Webhook registrations the server may hold.
    pub const PER_SERVER: usize = 32;
    /// Calls one account gets a UTC day; past it calls are skipped and
    /// counted in the next call's `skipped`.
    pub const CALLS_PER_USER_DAY: i64 = 1_000;
    /// Calls the server makes a UTC day.
    pub const CALLS_PER_DAY: i64 = 5_000;
    /// Records one call carries at most; past it while a call is out, a
    /// record is left out.
    pub const MESSAGES_PER_CALL: usize = 20;
    /// The largest call body, as a frame (§1).
    pub const CALL_BYTES: usize = 256 * 1024;
    /// Frames of a response the server runs at least (frames_allowed).
    pub const FRAMES_PER_RESPONSE: usize = 40;
    /// Error replies an error call carries at most.
    pub const ERRORS_PER_CALL: usize = 100;
    /// The largest response body read; the frames past it, and the line it
    /// cuts, are ignored.
    pub const RESPONSE_BYTES: usize = 256 * 1024;
    /// How long a call or verification may take to answer (§4.9.4).
    pub const TIMEOUT: Duration = Duration::from_secs(30);
    /// The waits before each retry of a call or verification that timed
    /// out, could not connect, or got 429 or 5xx.
    pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
    /// The longest `Retry-After` honoured; a longer one gives up.
    pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
    /// Calls given up in a row after which a webhook is stopped, reported
    /// `paused`, until registered again.
    pub const FAILING_AFTER: u32 = 5;
}

/// The frames a response to a call may run, for `records` records that
/// called the webhook (§4.9.4: at least two for each).
pub fn frames_allowed(records: usize) -> usize {
    limits::FRAMES_PER_RESPONSE.max(2 * records)
}

/// One signing key: its private key, its public key as raw bytes and as
/// `whpk_` text, and the HMAC key call tokens are signed with.
#[derive(Clone)]
pub struct SigningKey {
    private: ed25519::PrivateKey,
    pub secret_text: String,
    pub public: Vec<u8>,
    pub public_text: String,
    token_key: Vec<u8>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public_text)
            .finish_non_exhaustive()
    }
}

fn hmac256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = hmac::new(sha256::new, key).expect("SHA-256 HMAC");
    mac.update(message);
    let mut out = Vec::new();
    mac.sum(&mut out);
    out
}

/// Standard base64, padded, refusing anything Cloudflare's `base64Decode`
/// refuses: other characters, or a length that is not a multiple of 4.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let valid = text.len().is_multiple_of(4)
        && text
            .trim_end_matches('=')
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && text.len() - text.trim_end_matches('=').len() <= 2;
    valid.then(|| STANDARD.decode(text).ok()).flatten()
}

impl SigningKey {
    /// Reads one `whsk_` key.
    pub fn parse(text: &str) -> Result<SigningKey, String> {
        let seed = text
            .strip_prefix(SECRET_KEY_PREFIX)
            .and_then(base64_decode)
            .filter(|seed| seed.len() == ed25519::SEED_SIZE)
            .ok_or("must be a whsk_ key, a 32-byte Ed25519 seed in base64")?;
        let private = ed25519::PrivateKey::from_seed(&seed).map_err(|e| e.to_string())?;
        let public = private.public_key().0;
        Ok(SigningKey {
            private,
            secret_text: text.to_owned(),
            public_text: format!("{PUBLIC_KEY_PREFIX}{}", STANDARD.encode(&public)),
            public,
            token_key: hmac256(&seed, TOKEN_LABEL),
        })
    }

    /// A new key from the system's random source.
    pub fn generate() -> SigningKey {
        let mut seed = [0u8; ed25519::SEED_SIZE];
        rand::read(&mut seed);
        SigningKey::parse(&format!("{SECRET_KEY_PREFIX}{}", STANDARD.encode(seed)))
            .expect("a fresh seed")
    }
}

/// Reads `--push.webhook-key`'s values, current first: `whsk_` keys, each
/// value one or several separated by spaces or commas, at most
/// MAX_SIGNING_KEYS and none twice.
pub fn parse_signing_keys(values: &[String]) -> Result<Vec<SigningKey>, String> {
    let texts: Vec<&str> = values
        .iter()
        .flat_map(|v| v.split(|c: char| c.is_whitespace() || c == ','))
        .filter(|t| !t.is_empty())
        .collect();
    if texts.len() > MAX_SIGNING_KEYS {
        return Err(format!("lists at most {MAX_SIGNING_KEYS} keys"));
    }
    let mut keys: Vec<SigningKey> = Vec::new();
    for text in texts {
        if keys.iter().any(|k| k.secret_text == text) {
            return Err("lists a key twice".into());
        }
        keys.push(SigningKey::parse(text)?);
    }
    Ok(keys)
}

/// What `v2a` signs: the SHA-256 of `endpoint_id.msg_id.timestamp.body`.
fn signed_digest(endpoint_id: &str, msg_id: &str, timestamp: i64, body: &[u8]) -> [u8; 32] {
    let mut content = format!("{endpoint_id}.{msg_id}.{timestamp}.").into_bytes();
    content.extend_from_slice(body);
    sha256::sum256(&content)
}

/// The `webhook-signature` header: one `v2a,<base64>` for each key, space
/// separated, so a consumer still trusting a key being rotated out
/// verifies. Neither ID may hold `.`, which joins the signed content.
pub fn sign(
    keys: &[SigningKey],
    endpoint_id: &str,
    msg_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, String> {
    if endpoint_id.contains('.') || msg_id.contains('.') {
        return Err("endpoint and message IDs have no '.'".into());
    }
    let digest = signed_digest(endpoint_id, msg_id, timestamp, body);
    let mut signatures = Vec::new();
    for key in keys {
        let signature = ed25519::sign(&key.private, &digest).map_err(|e| e.to_string())?;
        signatures.push(format!("v2a,{}", STANDARD.encode(signature)));
    }
    Ok(signatures.join(" "))
}

/// Whether a `webhook-signature` header holds a `v2a` signature that one of
/// `public_keys` (raw Ed25519 bytes) verifies: what a consumer checks.
pub fn verify_signature(
    public_keys: &[Vec<u8>],
    endpoint_id: &str,
    msg_id: &str,
    timestamp: i64,
    body: &[u8],
    header: &str,
) -> bool {
    let digest = signed_digest(endpoint_id, msg_id, timestamp, body);
    header.split(' ').any(|entry| {
        let Some(("v2a", encoded)) = entry.split_once(',') else {
            return false;
        };
        let Some(signature) = base64_decode(encoded).filter(|s| s.len() == 64) else {
            return false;
        };
        public_keys.iter().any(|public| {
            ed25519::verify(&ed25519::PublicKey(public.clone()), &digest, &signature)
                .unwrap_or(false)
        })
    })
}

/// The endpoint verification answer for one key
/// (`webhook-challenge-response`).
pub fn verification_response(public: &[u8], endpoint_id: &str, challenge: &str) -> String {
    let mut endpoint_key = public.to_vec();
    endpoint_key.extend_from_slice(format!(".{endpoint_id}").as_bytes());
    let verification_key = hmac256(&endpoint_key, VERIFICATION_LABEL);
    format!(
        "v2a,{}",
        STANDARD.encode(hmac256(&verification_key, challenge.as_bytes()))
    )
}

/// Whether an endpoint's `webhook-challenge-response` answers `challenge`
/// for one of the keys: the whole header, one signature, compared in
/// constant time.
pub fn check_verification_response(
    keys: &[SigningKey],
    endpoint_id: &str,
    challenge: &str,
    header: Option<&str>,
) -> bool {
    let Some(header) = header else {
        return false;
    };
    let mut matched = false;
    for key in keys {
        let expected = verification_response(&key.public, endpoint_id, challenge);
        if subtle::constant_time_compare(header.trim().as_bytes(), expected.as_bytes()) == 1 {
            matched = true;
        }
    }
    matched
}

/// A fresh 32-byte challenge, in base64.
pub fn new_challenge() -> String {
    let mut bytes = [0u8; 32];
    rand::read(&mut bytes);
    STANDARD.encode(bytes)
}

/// A fresh ID with no `.`: an endpoint's `endpoint_id` (`wh_`) or a call's
/// `webhook-id` (`msg_`), each with 96 random bits.
pub fn new_webhook_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    rand::read(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The rooms a call's token may act in besides the account's own.
pub const MAX_TOKEN_ROOMS: usize = limits::MESSAGES_PER_CALL;
const ROOM_TAG_BYTES: usize = 6;
pub const TOKEN_MAX_CHARS: usize = 512;

/// What a call's token grants: the account, when it was made (so a
/// recreated account is another), the expiry, and the rooms of its call as
/// tags (room_tag).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenGrant {
    pub user_id: String,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub room_tags: Vec<Vec<u8>>,
}

/// A room's tag in a call's token: the first ROOM_TAG_BYTES of the HMAC
/// under the key's token key of `room:` and the room ID.
pub fn room_tag(key: &SigningKey, room_id: &str) -> Vec<u8> {
    hmac256(&key.token_key, format!("room:{room_id}").as_bytes())[..ROOM_TAG_BYTES].to_vec()
}

/// Whether a token's room tags name `room_id` under one of the keys.
pub fn token_names_room(keys: &[SigningKey], room_tags: &[Vec<u8>], room_id: &str) -> bool {
    !room_tags.is_empty()
        && keys
            .iter()
            .any(|key| room_tags.contains(&room_tag(key, room_id)))
}

fn token_payload(grant: &TokenGrant) -> String {
    format!(
        "{}.{}.{}.{}",
        URL_SAFE_NO_PAD.encode(grant.user_id.as_bytes()),
        grant.created_ms.max(0),
        grant.expires_ms,
        URL_SAFE_NO_PAD.encode(grant.room_tags.concat())
    )
}

/// A call's token, signed with the current key, naming the rooms of the
/// call, each once, at most MAX_TOKEN_ROOMS.
pub fn sign_token(
    key: &SigningKey,
    user_id: &str,
    created_ms: i64,
    expires_ms: i64,
    room_ids: &[String],
) -> Result<String, String> {
    let mut room_tags: Vec<Vec<u8>> = Vec::new();
    for room_id in room_ids {
        let tag = room_tag(key, room_id);
        if !room_tags.contains(&tag) {
            room_tags.push(tag);
        }
    }
    if room_tags.len() > MAX_TOKEN_ROOMS {
        return Err(format!(
            "a call's token names at most {MAX_TOKEN_ROOMS} rooms"
        ));
    }
    let payload = token_payload(&TokenGrant {
        user_id: user_id.to_owned(),
        created_ms,
        expires_ms,
        room_tags,
    });
    let signature = hmac256(&key.token_key, payload.as_bytes());
    Ok(format!(
        "{TOKEN_PREFIX}{payload}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Canonical unpadded base64url only, so one grant has one token.
fn canonical_base64_url(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

/// The grant a token carries if one of the keys signed it and it has not
/// expired at now_ms.
pub fn verify_token(keys: &[SigningKey], token: &str, now_ms: i64) -> Option<TokenGrant> {
    if token.len() > TOKEN_MAX_CHARS {
        return None;
    }
    let parts: Vec<&str> = token.strip_prefix(TOKEN_PREFIX)?.split('.').collect();
    let [user, created, expires, rooms, signature] = parts[..] else {
        return None;
    };
    let number = |text: &str| -> Option<i64> {
        (1..=16)
            .contains(&text.len())
            .then_some(())
            .filter(|_| text.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|_| text.parse().ok())
    };
    let (created_ms, expires_ms) = (number(created)?, number(expires)?);
    let user_bytes = canonical_base64_url(user).filter(|b| !b.is_empty())?;
    let room_bytes = canonical_base64_url(rooms).filter(|b| {
        b.len().is_multiple_of(ROOM_TAG_BYTES) && b.len() <= MAX_TOKEN_ROOMS * ROOM_TAG_BYTES
    })?;
    let signature = canonical_base64_url(signature).filter(|s| s.len() == 32)?;
    let signed = parts[..4].join(".");
    let valid = keys
        .iter()
        .any(|key| hmac::equal(&hmac256(&key.token_key, signed.as_bytes()), &signature));
    if !valid || expires_ms <= now_ms {
        return None;
    }
    Some(TokenGrant {
        user_id: String::from_utf8(user_bytes).ok()?,
        created_ms,
        expires_ms,
        room_tags: room_bytes
            .chunks(ROOM_TAG_BYTES)
            .map(<[u8]>::to_vec)
            .collect(),
    })
}

/// What one webhook POST came back with.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// The HTTP status, 0 when nothing answered.
    pub status: u16,
    pub retry_after: Option<Duration>,
    /// `webhook-challenge-response`, for a verification.
    pub challenge_response: Option<String>,
    /// A 2xx call's body, cut to its whole lines within
    /// limits::RESPONSE_BYTES.
    pub body: Vec<u8>,
    /// Why nothing answered.
    pub error: String,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Worth retrying: no answer, 429, or 5xx.
    pub fn retryable(&self) -> bool {
        self.status == 0 || self.status == 429 || self.status >= 500
    }

    /// An outcome in a few words, for a registration's `reason` (§4.9.1):
    /// what failed, then `: ` and why.
    pub fn describe(&self, what: &str) -> String {
        match self.status {
            0 if self.error.is_empty() => format!("{what}: no answer"),
            0 => format!("{what}: {}", self.error),
            300..=399 => format!(
                "{what}: HTTP {} from the URL, a redirect, which is not followed",
                self.status
            ),
            status => format!("{what}: HTTP {status} from the URL"),
        }
    }
}

/// The wait before retry `index` (0 for the first) from the schedule
/// `delays`, or None to give up: at least Retry-After, when that is within
/// limits::MAX_RETRY_AFTER.
pub fn retry_delay(outcome: &Outcome, index: usize, delays: &[Duration]) -> Option<Duration> {
    let base = *delays.get(index)?;
    match outcome.retry_after {
        None => Some(base),
        Some(after) if after > limits::MAX_RETRY_AFTER => None,
        Some(after) => Some(if after > base { after } else { base }),
    }
}

/// A `Retry-After` value: seconds, or an HTTP date.
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<i64>().ok().map(Duration::from_secs);
    }
    let date = rust_stdlib::net::http::header::parse_time(value).ok()?;
    let wait = date.sub(&rust_stdlib::time::now());
    Some(if wait.as_nanos() > 0 {
        wait
    } else {
        Duration::from_secs(0)
    })
}

/// A body read up to one byte past limits::RESPONSE_BYTES, cut to the
/// limit: a longer one ends after its last whole line within the limit, as
/// the line the cut runs through is not the bot's frame.
pub fn bounded_body(mut body: Vec<u8>) -> Vec<u8> {
    if body.len() > limits::RESPONSE_BYTES {
        body.truncate(limits::RESPONSE_BYTES);
        let end = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        body.truncate(end);
    }
    body
}
