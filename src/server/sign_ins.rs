//! The passkey page's short-lived records (§4.10.1): codes, ceremonies on
//! the page, and additions' `request` handles, each under the SHA-256 of its
//! secret, as apron-server-cloudflare keeps them in key-value storage. They
//! are written to the store like sessions, so a code issued before a restart
//! redeems after it, and swept once expired.

use std::collections::BTreeMap;

use rust_stdlib::encoding::json::Bytes;
use rust_stdlib_crypto::sha256;
use rust_stdlib_derive::{MarshalTo, UnmarshalFrom};

use super::remap::Remap;
use super::server::State;
use crate::webauthn::Credential;

/// The SHA-256 of a code, a ceremony's challenge_id, or a request handle.
pub type SignInKey = [u8; 32];

/// Records of one kind a server holds at once. A page begin is charged as an
/// auth attempt, so this is reached only by many addresses at once; past it,
/// new records are refused rather than old ones dropped, so nobody's code
/// can be pushed out by someone else's.
pub const MAX_SIGN_IN_RECORDS: usize = 10_000;

pub fn sign_in_key(secret: &str) -> SignInKey {
    sha256::sum256(secret.as_bytes())
}

/// A client's authorization request as a code and a ceremony keep it.
#[derive(Clone, Debug, Default, PartialEq, MarshalTo, UnmarshalFrom)]
pub struct StoredRequest {
    #[json("client_id")]
    pub client_id: String,
    #[json("redirect_uri")]
    pub redirect_uri: String,
    #[json("code_challenge")]
    pub code_challenge: String,
    #[json("state")]
    pub state: String,
    #[json("resource")]
    pub resource: String,
}

/// A new passkey a code holds: the account it makes, or for an addition the
/// passkey to add, when the code is redeemed.
#[derive(Clone, Debug, Default, PartialEq, MarshalTo, UnmarshalFrom)]
pub struct StoredRegistration {
    #[json("name")]
    pub name: String,
    #[json("handle")]
    pub handle: Bytes,
    #[json("credential")]
    pub credential: Credential,
}

/// A code the page issued, bound to its action and the client's request
/// (§4.12.3, §4.10.1): the account it signs in to and the passkey it
/// signed in with, or the passkey for a new account, or for an addition
/// the passkey to add to `user_id`.
#[derive(Clone, Debug, Default, PartialEq, MarshalTo, UnmarshalFrom)]
pub struct StoredSignInCode {
    #[json("action")]
    pub action: String,
    #[json("request")]
    pub request: StoredRequest,
    #[json("user_id")]
    pub user_id: String,
    #[json("credential_id,omitzero")]
    pub credential_id: Bytes,
    #[json("register,omitzero")]
    pub register: Option<StoredRegistration>,
    #[json("adds,omitzero")]
    pub adds: bool,
    #[json("expires_ms")]
    pub expires_ms: i64,
}

/// A ceremony on the page, from its begin to its finish, with the request
/// it is for.
#[derive(Clone, Debug, Default, PartialEq, MarshalTo, UnmarshalFrom)]
pub struct StoredPageCeremony {
    #[json("action")]
    pub action: String,
    #[json("challenge")]
    pub challenge: String,
    #[json("origin")]
    pub origin: String,
    /// The user handle a registration's passkey gets.
    #[json("handle,omitzero")]
    pub handle: Bytes,
    /// A new account's user_id and name, or an addition's account.
    #[json("user_id,omitzero")]
    pub user_id: String,
    #[json("name,omitzero")]
    pub name: String,
    #[json("adds,omitzero")]
    pub adds: bool,
    #[json("request")]
    pub request: StoredRequest,
    #[json("expires_ms")]
    pub expires_ms: i64,
}

/// An addition's `request` handle: the account it adds a passkey to, under
/// its user handle then.
#[derive(Clone, Debug, Default, PartialEq, MarshalTo, UnmarshalFrom)]
pub struct StoredRequestHandle {
    #[json("user_id")]
    pub user_id: String,
    #[json("handle")]
    pub handle: Bytes,
    #[json("expires_ms")]
    pub expires_ms: i64,
}

/// A page finish's answer, for a retry of the same finish whose answer was
/// lost on the way: kept in memory only, under the challenge, with the
/// SHA-256 of the credential as sent.
#[derive(Clone, Debug)]
pub struct FinishedAnswer {
    pub origin: String,
    pub check: [u8; 32],
    pub redirect: String,
    pub expires_ms: i64,
}

#[derive(Default)]
pub struct SignIns {
    pub codes: BTreeMap<SignInKey, StoredSignInCode>,
    pub ceremonies: BTreeMap<SignInKey, StoredPageCeremony>,
    pub requests: BTreeMap<SignInKey, StoredRequestHandle>,
    pub finished: BTreeMap<SignInKey, FinishedAnswer>,
}

/// One of the stored kinds, for the dirty set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignInKind {
    Code,
    Ceremony,
    Request,
}

/// Removes each record of `map` that `names` a user in `sources`, and
/// returns their keys.
fn drop_naming<T>(
    map: &mut BTreeMap<SignInKey, T>,
    sources: &[&str],
    names: impl Fn(&T) -> &str,
) -> Vec<SignInKey> {
    let gone: Vec<SignInKey> = map
        .iter()
        .filter(|(_, v)| sources.contains(&names(v)))
        .map(|(k, _)| *k)
        .collect();
    for key in &gone {
        map.remove(key);
    }
    gone
}

impl SignIns {
    /// Removes the records naming a user `remap` drops or renames, and
    /// returns their kinds and keys.
    pub(super) fn remap(&mut self, remap: &Remap) -> Vec<(SignInKind, SignInKey)> {
        self.drop_users(&remap.sources())
    }

    /// Removes the records naming any of `sources`, and returns their kinds
    /// and keys.
    pub(super) fn drop_users(&mut self, sources: &[&str]) -> Vec<(SignInKind, SignInKey)> {
        let mut gone: Vec<(SignInKind, SignInKey)> = Vec::new();
        let codes = drop_naming(&mut self.codes, sources, |v| &v.user_id);
        gone.extend(codes.into_iter().map(|k| (SignInKind::Code, k)));
        let ceremonies = drop_naming(&mut self.ceremonies, sources, |v| &v.user_id);
        gone.extend(ceremonies.into_iter().map(|k| (SignInKind::Ceremony, k)));
        let requests = drop_naming(&mut self.requests, sources, |v| &v.user_id);
        gone.extend(requests.into_iter().map(|k| (SignInKind::Request, k)));
        gone
    }
}

/// Removes each record of `map` that expired at `now_ms`, and returns their
/// keys.
fn expire<T>(
    map: &mut BTreeMap<SignInKey, T>,
    now_ms: i64,
    expires: impl Fn(&T) -> i64,
) -> Vec<SignInKey> {
    let gone: Vec<SignInKey> = map
        .iter()
        .filter(|(_, v)| expires(v) <= now_ms)
        .map(|(k, _)| *k)
        .collect();
    for key in &gone {
        map.remove(key);
    }
    gone
}

impl State {
    pub fn touch_sign_in(&mut self, kind: SignInKind, key: SignInKey) {
        self.dirty.sign_ins.insert((kind, key));
    }

    /// Forgets every sign-in record expired at `now_ms`.
    pub fn sweep_sign_ins_locked(&mut self, now_ms: i64) {
        let s = &mut self.sign_ins;
        let codes = expire(&mut s.codes, now_ms, |v| v.expires_ms);
        let ceremonies = expire(&mut s.ceremonies, now_ms, |v| v.expires_ms);
        let requests = expire(&mut s.requests, now_ms, |v| v.expires_ms);
        expire(&mut s.finished, now_ms, |v| v.expires_ms);
        for key in codes {
            self.touch_sign_in(SignInKind::Code, key);
        }
        for key in ceremonies {
            self.touch_sign_in(SignInKind::Ceremony, key);
        }
        for key in requests {
            self.touch_sign_in(SignInKind::Request, key);
        }
    }

    /// Whether a record of `kind` fits under MAX_SIGN_IN_RECORDS, after a
    /// sweep at the cap.
    pub fn sign_in_room_locked(&mut self, kind: SignInKind, now_ms: i64) -> bool {
        let held = |s: &SignIns| match kind {
            SignInKind::Code => s.codes.len(),
            SignInKind::Ceremony => s.ceremonies.len(),
            SignInKind::Request => s.requests.len(),
        };
        if held(&self.sign_ins) >= MAX_SIGN_IN_RECORDS {
            self.sweep_sign_ins_locked(now_ms);
        }
        held(&self.sign_ins) < MAX_SIGN_IN_RECORDS
    }
}
