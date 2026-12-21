//! `/users dormant` and `/users online`, following apron-server-cloudflare's
//! (its SPEC.md, section 5, Admins; `listDormant`, `listOnline`,
//! `SqliteStore.dormantMembers` and `PushModule.pushCounts`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use rust_stdlib::time::Time;

use super::admin::ADMIN_USER_ID;
use super::client::{Conn, TokenKind};
use super::commands::{js_words, private_notice, target, usage, CommandCtx};
use super::protocol::*;
use super::push::MAX_PUSHES_PER_USER;
use super::server::State;
use super::users::Identity;

/// Users `/users dormant` and `/users online` list at most, and the most
/// UTF-8 bytes of text each of their notices holds (whole lines).
pub const USERS_LIST_MAX: usize = 500;
const USERS_NOTICE_BYTES: usize = 16 * 1024;
/// The most UTF-8 bytes a connection keeps of its auth request's `agent`.
pub const MAX_AGENT_BYTES: usize = 128;
/// The most UTF-8 bytes of a connection's `Origin` that `/users online`
/// shows: the origin check reads only its scheme and host.
const MAX_SHOWN_ORIGIN_BYTES: usize = 256;

const DAY_MS: i64 = 86_400_000;

/// A dormant member of a room as `/users dormant` lists it: since when it is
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

/// A string a client chose, as a connection keeps it for `/users online`:
/// one line (each control, line separator and bidirectional override
/// character becomes a space, runs not collapsed), whole code points within
/// `max_bytes` of UTF-8, trimmed as JavaScript trims; None for none.
/// Cloudflare first cuts at `max_bytes` UTF-16 units, which never keeps
/// less than the byte cap does.
pub fn client_string(value: &str, max_bytes: usize) -> Option<String> {
    let mut text = String::new();
    for ch in value.chars() {
        let ch = match ch {
            '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => ' ',
            other => other,
        };
        if text.len() + ch.len_utf8() > max_bytes {
            break;
        }
        text.push(ch);
    }
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    (!text.is_empty()).then(|| text.to_owned())
}

/// A client's string as a markdown code span, so no markdown in it renders
/// and no URL in it links: a backtick in it, which would end it, becomes `'`.
fn code_span(text: &str) -> String {
    format!("`{}`", text.replace('`', "'"))
}

/// How long ago `ms` was at `now`, as `/users online` says it: `2d 3h`,
/// `4h 5m`, `5m` or `12s`.
fn ago(now: i64, ms: i64) -> String {
    let seconds = ((now - ms) / 1_000).max(0);
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3_600 % 24, seconds / 60 % 60);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{seconds}s")
    }
}

/// `<count> <noun>`, plural unless one.
fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// How a connection signed in, as `/users online` says it: a webhook call's
/// token, the kind of token it presented, or else the scheme that proved it.
fn sign_in_label(conn: &Conn) -> Option<&'static str> {
    if conn.webhook.is_some() {
        return Some("webhook token");
    }
    let scheme = conn.sign_in.scheme.as_str();
    if scheme != "token" {
        return match scheme {
            "guest" => Some("guest"),
            "webauthn" => Some("webauthn"),
            "email" => Some("email"),
            "external" => Some("external"),
            _ => None,
        };
    }
    Some(match conn.sign_in.token {
        Some(TokenKind::Session) => "session token",
        Some(TokenKind::Bot) => "bot token",
        Some(TokenKind::Invite) => "invite token",
        Some(TokenKind::Device) => "device token",
        Some(TokenKind::Email) => "email",
        None if conn.user.as_deref() == Some(ADMIN_USER_ID) => "admin token",
        None => "token",
    })
}

/// Splits lines into ~private notices of at most USERS_NOTICE_BYTES of
/// text each, whole lines, and queues them on the command's connection.
fn send_lines(cx: &CommandCtx, st: &State, lines: impl IntoIterator<Item = String>) {
    let r = &st.rooms[cx.room_id];
    let mut notice: Vec<String> = Vec::new();
    let mut bytes = 0;
    for line in lines {
        if !notice.is_empty() && bytes + 1 + line.len() > USERS_NOTICE_BYTES {
            cx.client.enqueue(&private_notice(r, &notice.join("\n")));
            notice.clear();
            bytes = 0;
        }
        bytes += usize::from(!notice.is_empty()) + line.len();
        notice.push(line);
    }
    cx.client.enqueue(&private_notice(r, &notice.join("\n")));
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

    /// How the account signs in, for `/users dormant`: `passkey` for each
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

    /// `/users dormant` and `/users online`, sent with room_id: one word,
    /// a leading `@` taken off as for a user_id, matched exactly.
    pub(super) fn users_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        match js_words(cx.args).collect::<Vec<_>>().as_slice() {
            [word] if target(word) == "dormant" => self.list_dormant(cx),
            [word] if target(word) == "online" => self.list_online(cx),
            _ => Err(usage("users")),
        }
    }

    /// `/users dormant`: lists the dormant members of the room of the
    /// command in ~private notices (send_lines): a header with how many
    /// there are, then a line each, at most USERS_LIST_MAX, and past them a
    /// paragraph of its own saying how many more.
    fn list_dormant(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let (members, total) = self.dormant_members_locked(cx.room_id, USERS_LIST_MAX);
        if members.is_empty() {
            cx.client.enqueue(&private_notice(
                &self.rooms[cx.room_id],
                "No one in this room is dormant.",
            ));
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
            "**{} in this room**, longest dormant first:",
            plural(total, "dormant member")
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
        let lines: Vec<String> = std::iter::once(header).chain(lines).chain(more).collect();
        send_lines(cx, self, lines);
        Ok(Object::new())
    }

    /// How many live registrations (not past PUSH_EXPIRY) each of
    /// `user_ids` holds, at most MAX_PUSHES_PER_USER as pushes reach; a
    /// user with none is absent.
    pub(super) fn push_counts_locked(
        &self,
        user_ids: &[&str],
        now: &Time,
    ) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for user_id in user_ids {
            let count = self
                .sorted_pushes(user_id)
                .iter()
                .filter(|key| self.pushes[*key].live(now))
                .take(MAX_PUSHES_PER_USER)
                .count();
            if count > 0 {
                counts.insert((*user_id).to_owned(), count);
            }
        }
        counts
    }

    /// `/users online`: the room's members connected now (by the members'
    /// connections, as delivery reads them), by user_id, at most
    /// USERS_LIST_MAX, each with their kind and roles, their device
    /// tokens' names, and how many live push registrations and webhooks
    /// they hold, then a line for each of their connections, oldest first:
    /// the `agent` its sign-in named, its `Origin`, how it signed in
    /// (sign_in_label, naming its device token), how long ago it opened
    /// and last sent a frame other than a ping, and `idle` while
    /// unattended (§4.5). A closing or stale connection is left out.
    /// Writes nothing.
    fn list_online(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let now = rust_stdlib::time::now();
        let now_ms = now.unix_milli();
        let mut by_user: Vec<(&str, Vec<&Conn>)> = Vec::new();
        for user_id in &self.rooms[cx.room_id].members {
            let Some(u) = self.users.get(user_id) else {
                continue;
            };
            let mut conns: Vec<&Conn> = u
                .clients
                .iter()
                .filter_map(|id| self.clients.get(id))
                .filter(|conn| !conn.client.is_closing() && !conn.client.is_stale())
                .collect();
            if conns.is_empty() {
                continue;
            }
            conns.sort_by_key(|conn| (conn.client.opened, conn.client.id));
            by_user.push((user_id, conns));
        }
        if by_user.is_empty() {
            cx.client.enqueue(&private_notice(
                &self.rooms[cx.room_id],
                "No one in this room is online.",
            ));
            return Ok(Object::new());
        }
        let connections: usize = by_user.iter().map(|(_, conns)| conns.len()).sum();
        let listed = &by_user[..by_user.len().min(USERS_LIST_MAX)];
        // Guests have no devices or push registrations: only registered users are read.
        let registered: Vec<&str> = listed
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| self.users[*id].persists())
            .collect();
        let pushes = self.push_counts_locked(&registered, &now);
        let mut lines = vec![format!(
            "**{} of this room online**, {}:",
            plural(by_user.len(), "member"),
            plural(connections, "connection")
        )];
        for (user_id, conns) in listed {
            let u = &self.users[*user_id];
            let devices: Vec<(_, &str)> = if u.persists() {
                self.devices
                    .of(user_id)
                    .map(|(key, token)| (key, token.name.as_str()))
                    .collect()
            } else {
                Vec::new()
            };
            let webhooks = self.hooks.of_user(user_id).len();
            let mut about: Vec<String> = Vec::new();
            if u.kind() == Identity::Guest {
                about.push("guest".into());
            }
            about.extend(u.roles.iter().map(|role| plain_markdown(role)));
            if !devices.is_empty() {
                let names: Vec<String> = devices.iter().map(|(_, n)| plain_markdown(n)).collect();
                about.push(format!("devices: {}", names.join(", ")));
            }
            if let Some(count) = pushes.get(*user_id) {
                about.push(format!("push: {count}"));
            }
            if webhooks > 0 {
                about.push(format!("webhooks: {webhooks}"));
            }
            let name = if u.name.is_empty() { &u.id } else { &u.name };
            lines.push(format!(
                "- {} (`@{user_id}`){}",
                plain_markdown(name),
                if about.is_empty() {
                    String::new()
                } else {
                    format!(", {}", about.join(", "))
                }
            ));
            for conn in conns {
                let device = (conn.sign_in.token == Some(TokenKind::Device))
                    .then(|| devices.iter().find(|(key, _)| *key == conn.device))
                    .flatten()
                    .map(|(_, name)| *name);
                let mut parts = vec![match &conn.sign_in.agent {
                    Some(agent) => format!("agent: {}", code_span(agent)),
                    None => "no agent".to_owned(),
                }];
                if let Some(origin) = client_string(&conn.client.origin, MAX_SHOWN_ORIGIN_BYTES) {
                    parts.push(format!("from {}", code_span(&origin)));
                }
                if let Some(method) = sign_in_label(conn) {
                    parts.push(match device {
                        Some(name) => format!("via {method} ({})", plain_markdown(name)),
                        None => format!("via {method}"),
                    });
                }
                parts.push(format!(
                    "connected {} ago",
                    ago(now_ms, conn.client.opened / 1_000_000)
                ));
                let request = conn.client.last_request.load(Ordering::Relaxed);
                if request > 0 {
                    parts.push(format!(
                        "last request {} ago",
                        ago(now_ms, request / 1_000_000)
                    ));
                }
                if conn.idle_since.is_some() {
                    parts.push("idle".into());
                }
                lines.push(format!("  - {}", parts.join(", ")));
            }
        }
        // A paragraph of its own, not a continuation of the last connection's line.
        if by_user.len() > USERS_LIST_MAX {
            lines.push(String::new());
            lines.push(format!(
                "…and {} more not listed.",
                by_user.len() - USERS_LIST_MAX
            ));
        }
        send_lines(cx, self, lines);
        Ok(Object::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_strings_are_one_trimmed_line_within_their_bytes() {
        // Each hidden character becomes its own space, C1 controls too.
        assert_eq!(
            client_string(" a\n\n\u{85}\u{202e}b\u{2028} ", 128).as_deref(),
            Some("a    b")
        );
        // Whole code points within the bytes, counted after the spaces.
        assert_eq!(client_string(&"é".repeat(70), 128), Some("é".repeat(64)));
        assert_eq!(
            client_string(&format!("{}\u{2028}x", "a".repeat(126)), 128),
            Some(format!("{} x", "a".repeat(126)))
        );
        assert_eq!(
            client_string(&format!("{}😀", "a".repeat(125)), 128),
            Some("a".repeat(125))
        );
        // Trimmed as JavaScript trims, a byte order mark included.
        assert_eq!(
            client_string("\u{feff}\u{a0}x\u{3000}", 128).as_deref(),
            Some("x")
        );
        assert_eq!(client_string(" \t\u{feff} ", 128), None);
        assert_eq!(client_string("", 128), None);
    }

    #[test]
    fn code_spans_turn_a_backtick_into_a_quote() {
        assert_eq!(code_span("a`b`"), "`a'b'`");
    }

    #[test]
    fn ages_say_the_two_largest_units() {
        let now = 1_000_000_000_000;
        let at = |seconds: i64| ago(now, now - seconds * 1_000);
        assert_eq!(at(2 * 86_400 + 3 * 3_600 + 59), "2d 3h");
        assert_eq!(at(86_400), "1d 0h");
        assert_eq!(at(4 * 3_600 + 5 * 60 + 9), "4h 5m");
        assert_eq!(at(5 * 60 + 59), "5m");
        assert_eq!(at(12), "12s");
        assert_eq!(ago(now, now - 999), "0s");
        // A time after now is no time ago.
        assert_eq!(ago(now, now + 5_000), "0s");
    }
}
