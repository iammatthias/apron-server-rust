//! `/list-dormant`, following apron-server-cloudflare's (its SPEC.md,
//! section 5, Admins; `listDormant` and `SqliteStore.dormantMembers`).

use super::commands::{private_notice, usage, CommandCtx};
use super::protocol::*;
use super::server::State;

/// Dormant members `/list-dormant` lists at most, and the most UTF-8 bytes of
/// text each of its notices holds (whole lines).
pub const LIST_DORMANT_MAX: usize = 500;
const LIST_DORMANT_NOTICE_BYTES: usize = 16 * 1024;

const DAY_MS: i64 = 86_400_000;

/// A dormant member of a room as `/list-dormant` lists it: since when it is
/// dormant and its last activity (what dormancy reads), in Unix
/// milliseconds.
#[derive(Debug, PartialEq)]
pub struct DormantMember {
    pub user_id: String,
    pub dormant_at: i64,
    pub active: i64,
}

/// Text shown on one line of a markdown notice as written: each run of
/// control, line separator and bidirectional override characters becomes a
/// space, and markdown's punctuation (`&` included, so no entity decodes to a
/// newline) is escaped, so a user's name can't start a line, a markdown link
/// or emphasis. A client that links bare URLs still may.
pub fn plain_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for ch in text.chars() {
        let hidden = matches!(ch,
            '\u{0}'..='\u{1f}' | '\u{7f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if hidden {
            if !in_run {
                out.push(' ');
            }
            in_run = true;
            continue;
        }
        in_run = false;
        if "\\`*_[]<>#~|&".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// `<n> day` or `<n> days` since `ms`, whole days, never below 0.
fn days_since(now: i64, ms: i64) -> String {
    let count = ((now - ms) / DAY_MS).max(0);
    format!("{count} day{}", if count == 1 { "" } else { "s" })
}

impl State {
    /// A room's dormant members, longest dormant first, then longest unseen,
    /// then by user_id, at most `limit`, and how many there are in all.
    /// Dormant by the account, so a member added while dormant, whose
    /// membership is not marked until it sleeps again, is listed too.
    pub(super) fn dormant_members_locked(
        &self,
        room_id: &str,
        limit: usize,
    ) -> (Vec<DormantMember>, usize) {
        let Some(r) = self.rooms.get(room_id) else {
            return (Vec::new(), 0);
        };
        let mut members: Vec<DormantMember> = r
            .members
            .iter()
            .filter_map(|id| self.users.get(id))
            .filter(|u| u.dormant())
            .map(|u| DormantMember {
                user_id: u.id.clone(),
                dormant_at: u.dormant_at,
                active: u.active.max(u.seen),
            })
            .collect();
        let total = members.len();
        members.sort_by(|a, b| {
            (a.dormant_at, a.active, &a.user_id).cmp(&(b.dormant_at, b.active, &b.user_id))
        });
        members.truncate(limit);
        (members, total)
    }

    /// How the account signs in, for `/list-dormant`: `passkey` for each
    /// passkey, `email` for an email address, `token` for an `/invite-token`
    /// token (not an expired one-time `/invite-reset` token), and `device`
    /// for each device token.
    fn sign_ins_locked(&self, user_id: &str, now: i64) -> Vec<&'static str> {
        let u = &self.users[user_id];
        let mut auth = Vec::new();
        let passkeys = u.passkey.as_ref().map_or(0, |p| p.credentials.len());
        auth.extend(std::iter::repeat_n("passkey", passkeys));
        if !u.email.is_empty() {
            auth.push("email");
        }
        if self.invites.of(user_id).any(|(_, t)| !t.expired(now)) {
            auth.push("token");
        }
        auth.extend(self.devices.of(user_id).map(|_| "device"));
        auth
    }

    /// `/list-dormant`, sent with room_id, taking no words: lists the
    /// dormant members of the room of the command in ~private notices of
    /// whole lines, at most LIST_DORMANT_NOTICE_BYTES of text each: a header
    /// with how many there are, then a line each, at most LIST_DORMANT_MAX,
    /// and past them a paragraph of its own saying how many more.
    pub(super) fn list_dormant_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        if !cx.args.is_empty() {
            return Err(usage("list-dormant"));
        }
        let r = &self.rooms[cx.room_id];
        let (members, total) = self.dormant_members_locked(cx.room_id, LIST_DORMANT_MAX);
        if members.is_empty() {
            cx.client
                .enqueue(&private_notice(r, "No one in this room is dormant."));
            return Ok(Object::new());
        }
        let now = rust_stdlib::time::now().unix_milli();
        let lines = members.iter().map(|m| {
            let u = &self.users[&m.user_id];
            let name = if u.name.is_empty() { &u.id } else { &u.name };
            let auth = self.sign_ins_locked(&m.user_id, now);
            format!(
                "- {} (`@{}`): dormant {}, seen {} ago, auth: {}",
                plain_markdown(name),
                m.user_id,
                days_since(now, m.dormant_at),
                days_since(now, m.active),
                if auth.is_empty() {
                    "none".to_owned()
                } else {
                    auth.join(", ")
                }
            )
        });
        let header = format!(
            "**{total} dormant member{} in this room**, longest dormant first:",
            if total == 1 { "" } else { "s" }
        );
        // A paragraph of its own, not a continuation of the last member's line.
        let more = if total > members.len() {
            vec![
                String::new(),
                format!("…and {} more not listed.", total - members.len()),
            ]
        } else {
            Vec::new()
        };
        let mut notice: Vec<String> = Vec::new();
        let mut bytes = 0;
        for line in std::iter::once(header).chain(lines).chain(more) {
            if !notice.is_empty() && bytes + 1 + line.len() > LIST_DORMANT_NOTICE_BYTES {
                cx.client.enqueue(&private_notice(r, &notice.join("\n")));
                notice.clear();
                bytes = 0;
            }
            bytes += usize::from(!notice.is_empty()) + line.len();
            notice.push(line);
        }
        cx.client.enqueue(&private_notice(r, &notice.join("\n")));
        Ok(Object::new())
    }
}
