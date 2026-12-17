//! The Standard Webhooks pieces of push kind `webhook` (§4.9.4), from
//! apron-server-cloudflare's test/webhook.test.ts.

use rust_stdlib::encoding::base64::STANDARD;
use rust_stdlib::time::Duration;

use crate::server::webhook::*;

// The asymmetric (`v2a`) test vectors of the Standard Webhooks spec and of
// its endpoint verification extension.
pub(super) const SECRET: &str = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY=";
const PUBLIC: &str = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=";
const ENDPOINT: &str = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb";
const MSG: &str = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
const TIMESTAMP: i64 = 1674087231;
const PAYLOAD: &str = r#"{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}"#;
const SIGNATURE: &str =
    "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==";
const CHALLENGE: &str = "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM=";
const CHALLENGE_RESPONSE: &str = "v2a,t0RDFhzk7OtVzgvMsjuXnodSWuby2BVX+zPqw2/ksUk=";

fn other() -> String {
    format!("whsk_{}", STANDARD.encode([7u8; 32]))
}

#[test]
fn derives_the_spec_public_key_and_signs_its_vector() {
    let key = SigningKey::parse(SECRET).unwrap();
    assert_eq!(key.public_text, PUBLIC);
    let body = PAYLOAD.as_bytes();
    assert_eq!(
        sign(std::slice::from_ref(&key), ENDPOINT, MSG, TIMESTAMP, body).unwrap(),
        SIGNATURE
    );
    let public = [key.public.clone()];
    assert!(verify_signature(
        &public, ENDPOINT, MSG, TIMESTAMP, body, SIGNATURE
    ));
    // Another endpoint, message, time or body fails.
    assert!(!verify_signature(
        &public, "ep_other", MSG, TIMESTAMP, body, SIGNATURE
    ));
    assert!(!verify_signature(
        &public,
        ENDPOINT,
        MSG,
        TIMESTAMP + 1,
        body,
        SIGNATURE
    ));
    let longer = format!("{PAYLOAD} ");
    assert!(!verify_signature(
        &public,
        ENDPOINT,
        MSG,
        TIMESTAMP,
        longer.as_bytes(),
        SIGNATURE
    ));
}

#[test]
fn signs_with_each_key_while_they_rotate() {
    let current = SigningKey::parse(&other()).unwrap();
    let previous = SigningKey::parse(SECRET).unwrap();
    let body = PAYLOAD.as_bytes();
    let header = sign(
        &[current.clone(), previous.clone()],
        ENDPOINT,
        MSG,
        TIMESTAMP,
        body,
    )
    .unwrap();
    let parts: Vec<&str> = header.split(' ').collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1], SIGNATURE);
    assert!(verify_signature(
        &[previous.public],
        ENDPOINT,
        MSG,
        TIMESTAMP,
        body,
        &header
    ));
    assert!(verify_signature(
        std::slice::from_ref(&current.public),
        ENDPOINT,
        MSG,
        TIMESTAMP,
        body,
        &header
    ));
    assert!(sign(&[current], "ep.dot", MSG, TIMESTAMP, body).is_err());
}

#[test]
fn answers_and_checks_the_endpoint_verification_vector() {
    let key = SigningKey::parse(SECRET).unwrap();
    let public = base64_decode(&PUBLIC[5..]).unwrap();
    assert_eq!(
        verification_response(&public, ENDPOINT, CHALLENGE),
        CHALLENGE_RESPONSE
    );
    let check = |keys: &[SigningKey], endpoint: &str, header: Option<&str>| {
        check_verification_response(keys, endpoint, CHALLENGE, header)
    };
    assert!(check(
        std::slice::from_ref(&key),
        ENDPOINT,
        Some(CHALLENGE_RESPONSE)
    ));
    let other = SigningKey::parse(&other()).unwrap();
    // Any active key passes; a wrong endpoint, a list, an echo, or none fails.
    assert!(check(
        &[other, key.clone()],
        ENDPOINT,
        Some(CHALLENGE_RESPONSE)
    ));
    let keys = [key];
    assert!(!check(&keys, "ep_other", Some(CHALLENGE_RESPONSE)));
    let list = format!("{CHALLENGE_RESPONSE} {CHALLENGE_RESPONSE}");
    assert!(!check(&keys, ENDPOINT, Some(&list)));
    assert!(!check(&keys, ENDPOINT, Some(CHALLENGE)));
    assert!(!check(&keys, ENDPOINT, None));
}

#[test]
fn parses_signing_keys_as_whsk_keys_only() {
    let texts = |keys: Vec<SigningKey>| -> Vec<String> {
        keys.into_iter().map(|k| k.secret_text).collect()
    };
    let listed = parse_signing_keys(&[format!(" {SECRET}, {} ", other())]).unwrap();
    assert_eq!(texts(listed), [SECRET.to_owned(), other()]);
    let repeated = parse_signing_keys(&[SECRET.to_owned(), other()]).unwrap();
    assert_eq!(texts(repeated), [SECRET.to_owned(), other()]);
    let short = format!("whsk_{}", STANDARD.encode([0u8; 31]));
    let bad_last = format!(
        "{SECRET} {} {}x= {}",
        other(),
        &SECRET[..SECRET.len() - 2],
        other()
    );
    for raw in [
        "whsk_",
        &short,
        PUBLIC,
        &format!("{SECRET} {SECRET}"),
        &bad_last,
    ] {
        assert!(
            parse_signing_keys(&[raw.to_owned()]).is_err(),
            "{raw} accepted"
        );
    }
}

#[test]
fn makes_ids_without_a_dot() {
    for _ in 0..50 {
        for prefix in ["wh_", "msg_"] {
            let id = new_webhook_id(prefix);
            let rest = id.strip_prefix(prefix).unwrap();
            assert_eq!(rest.len(), 16, "{id}");
            assert!(rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
        }
    }
}

#[test]
fn honours_retry_after_within_bounds_only() {
    let outcome = |status: u16, after: Option<i64>| Outcome {
        status,
        retry_after: after.map(Duration::from_secs),
        ..Outcome::default()
    };
    let delays = limits::RETRY_DELAYS;
    assert_eq!(
        retry_delay(&outcome(503, None), 0, &delays),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        retry_delay(&outcome(503, Some(20)), 0, &delays),
        Some(Duration::from_secs(20))
    );
    assert_eq!(retry_delay(&outcome(429, Some(3600)), 0, &delays), None);
    assert_eq!(retry_delay(&outcome(503, None), 2, &delays), None);
    assert_eq!(parse_retry_after(" 7 "), Some(Duration::from_secs(7)));
}

#[test]
fn signs_a_grant_checks_it_until_it_expires_and_refuses_any_change() {
    let key = SigningKey::parse(SECRET).unwrap();
    let other = SigningKey::parse(&other()).unwrap();
    let now = 1_800_000_000_000;
    let grant = TokenGrant {
        user_id: "bot_ada".into(),
        created_ms: 1_700_000_000_123,
        expires_ms: now + 900_000,
        room_tags: Vec::new(),
    };
    let token = sign_token(
        &key,
        &grant.user_id,
        grant.created_ms,
        grant.expires_ms,
        &[],
    )
    .unwrap();
    assert!(token.starts_with(TOKEN_PREFIX));
    assert!(token.len() <= 256);
    let keys = [key.clone()];
    assert_eq!(verify_token(&keys, &token, now), Some(grant.clone()));
    // A rotated-out key still checks it; an unknown key does not.
    assert_eq!(
        verify_token(&[other.clone(), key.clone()], &token, now),
        Some(grant.clone())
    );
    assert_eq!(
        verify_token(std::slice::from_ref(&other), &token, now),
        None
    );
    assert_eq!(verify_token(&keys, &token, grant.expires_ms), None);
    let parts: Vec<&str> = token[TOKEN_PREFIX.len()..].split('.').collect();
    assert_eq!(parts.len(), 5);
    let mut forged = parts.clone();
    let eve = STANDARD.encode("bot_eve").trim_end_matches('=').to_owned();
    forged[0] = &eve;
    assert_eq!(
        verify_token(&keys, &format!("{TOKEN_PREFIX}{}", forged.join(".")), now),
        None
    );
    let later_expiry = (grant.expires_ms + 1).to_string();
    let mut later = parts.clone();
    later[2] = &later_expiry;
    assert_eq!(
        verify_token(&keys, &format!("{TOKEN_PREFIX}{}", later.join(".")), now),
        None
    );
    assert_eq!(
        verify_token(&keys, &format!("apron_bot_{}", parts.join(".")), now),
        None
    );
    // A user_id with other characters round-trips.
    let odd = "bot_ünïcode-π";
    let token = sign_token(&key, odd, grant.created_ms, grant.expires_ms, &[]).unwrap();
    assert_eq!(verify_token(&keys, &token, now).unwrap().user_id, odd);
}

#[test]
fn names_the_rooms_of_the_call_each_in_a_short_tag_and_no_other_room() {
    let key = SigningKey::parse(SECRET).unwrap();
    let other = SigningKey::parse(&other()).unwrap();
    let now = 1_800_000_000_000;
    let user = format!("bot_{}", "a".repeat(60));
    let (created, expires) = (1_700_000_000_123, now + 900_000);
    let room_ids: Vec<String> = (0..20)
        .map(|i| format!("{i:02}{}", "r".repeat(62)))
        .collect();
    let mut with_repeat = room_ids.clone();
    with_repeat.push(room_ids[0].clone());
    let token = sign_token(&key, &user, created, expires, &with_repeat).unwrap();
    assert!(token.len() <= TOKEN_MAX_CHARS);
    let keys = [key.clone()];
    let grant = verify_token(&keys, &token, now).unwrap();
    assert_eq!(grant.room_tags.len(), 20);
    let tags: Vec<Vec<u8>> = room_ids.iter().map(|r| room_tag(&key, r)).collect();
    assert_eq!(grant.room_tags, tags);
    for room_id in &room_ids {
        assert!(token_names_room(&keys, &grant.room_tags, room_id));
    }
    assert!(!token_names_room(&keys, &grant.room_tags, "general"));
    // Another key's tags are other tags.
    assert!(!token_names_room(
        std::slice::from_ref(&other),
        &grant.room_tags,
        &room_ids[0]
    ));
    assert!(token_names_room(
        &[other, key.clone()],
        &grant.room_tags,
        &room_ids[0]
    ));
    // The tags are signed: one changed, added or dropped does not verify.
    let parts: Vec<&str> = token[TOKEN_PREFIX.len()..].split('.').collect();
    let general = rust_stdlib::encoding::base64::URL_SAFE_NO_PAD.encode(room_tag(&key, "general"));
    for rooms in [
        format!("{general}{}", &parts[3][8..]),
        format!("{}{general}", parts[3]),
        parts[3][8..].to_owned(),
        String::new(),
        "AAAA".to_owned(),
    ] {
        let changed = format!(
            "{TOKEN_PREFIX}{}.{rooms}.{}",
            parts[..3].join("."),
            parts[4]
        );
        assert_eq!(verify_token(&keys, &changed, now), None, "{rooms}");
    }
    // Past MAX_TOKEN_ROOMS rooms, no token.
    let mut many = room_ids.clone();
    many.push("one_more".into());
    assert!(sign_token(&key, &user, created, expires, &many).is_err());
}

#[test]
fn says_what_failed_then_why() {
    let outcome = |status: u16, error: &str| Outcome {
        status,
        error: error.into(),
        ..Outcome::default()
    };
    assert_eq!(
        outcome(503, "").describe("delivery"),
        "delivery: HTTP 503 from the URL"
    );
    assert_eq!(
        outcome(0, "no answer within 30 seconds").describe("verification"),
        "verification: no answer within 30 seconds"
    );
    assert_eq!(
        outcome(302, "").describe("delivery"),
        "delivery: HTTP 302 from the URL, a redirect, which is not followed"
    );
}

#[test]
fn frames_allowed_are_at_least_40_and_two_for_each_record() {
    assert_eq!(frames_allowed(0), 40);
    assert_eq!(frames_allowed(1), 40);
    assert_eq!(frames_allowed(20), 40);
    assert_eq!(frames_allowed(21), 42);
}

#[test]
fn drops_the_line_a_cut_at_its_size_limit_runs_through() {
    let line = format!("{{\"method\":\"ping\",\"pad\":\"{}\"}}\n", "x".repeat(1000));
    let mut body = line
        .repeat(limits::RESPONSE_BYTES / line.len() + 2)
        .into_bytes();
    body.truncate(limits::RESPONSE_BYTES + 1);
    let kept = bounded_body(body);
    assert!(kept.len() <= limits::RESPONSE_BYTES);
    assert!(kept.ends_with(b"\n"));
    assert_eq!(kept.len() % line.len(), 0);
    // One within the limit is kept whole.
    assert_eq!(bounded_body(b"{}\nhalf".to_vec()), b"{}\nhalf");
}
