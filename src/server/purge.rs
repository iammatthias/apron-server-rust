//! `/purge <user_id>`, following
//! apron-server-cloudflare's `/purge` (its SPEC.md, section 5, Admins, and
//! store.ts `purgeUsers`).

use std::collections::BTreeSet;

use super::admin::ADMIN_USER_ID;
use super::commands::{no_user, private_notice, user_id_args, CommandCtx};
use super::embeds::{EmbedPurpose, EmbedState};
use super::live_text::LiveKind;
use super::protocol::*;
use super::remap::Remap;
use super::server::State;

/// Why the connections of a purged user close.
pub(super) const PURGED: &str = "Removed by an admin";

/// What a purge removed, for the sender's notice.
struct Purged {
    messages: usize,
    reactions: usize,
    uploads: usize,
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

use super::client::Frame;
use crate::obj;
fn removal(id: &str) -> Frame {
    Frame::from(notification(
        "user",
        obj! {"old"=>obj!{"user_id"=>id},"new"=>Object::new()},
    ))
}
impl State {
    pub(super) fn mark_change(&mut self, id: &str, to: &str) {
        self.changes.insert(
            id.into(),
            super::persist::IdentityChange {
                at: self.last_id,
                to: to.into(),
            },
        );
        self.dirty.changes.push(id.into());
    }

    fn announce_removed(&self, ids: &BTreeSet<String>) {
        let aliases = self
            .changes
            .iter()
            .take(4096)
            .filter(|(from, ch)| !ch.to.is_empty() && ids.contains(self.successor(from)))
            .map(|(id, _)| id)
            .take(256);
        for id in ids.iter().chain(aliases) {
            let frame = removal(id);
            for conn in self.clients.values().filter(|c| c.user.is_some()) {
                conn.client.enqueue_frame(frame.clone());
            }
        }
    }
    fn successor<'a>(&'a self, mut id: &'a str) -> &'a str {
        for _ in 0..8 {
            let Some(ch) = self.changes.get(id).filter(|ch| !ch.to.is_empty()) else {
                break;
            };
            id = &ch.to;
        }
        id
    }
    pub(super) fn replay_changes(&self, user: &str, since: i64) -> Vec<Frame> {
        let mut changes: Vec<_> = self
            .changes
            .iter()
            .filter(|(id, ch)| ch.at >= since && id.as_str() != user)
            .collect();
        changes.sort_by_key(|(_, ch)| std::cmp::Reverse(ch.at));
        let mut frames: Vec<_> = changes
            .iter()
            .filter(|(_, ch)| ch.to.is_empty())
            .take(256)
            .map(|(id, _)| removal(id))
            .collect();
        for (id, _) in changes
            .into_iter()
            .filter(|(_, ch)| !ch.to.is_empty())
            .take(64)
        {
            let to = self.successor(id);
            if let Some(u) = self.users.get(to) {
                if to == user || !u.joined.is_disjoint(&self.users[user].joined) {
                    frames.push(Frame::from(notification(
                        "user",
                        obj! {"new"=>u.profile(),"old"=>obj!{"user_id"=>id.as_str()}},
                    )));
                }
            } else if self.changes.get(to).is_some_and(|ch| ch.to.is_empty()) {
                frames.push(removal(id));
            }
        }
        frames
    }

    /// `/purge <user_id>` (a leading `@` is allowed): closes the connections
    /// of a user and the bots they own, then deletes them and
    /// everything they posted, reacted or uploaded, silently: no record
    /// announces it. Threads it leaves empty are removed. The user_id stays
    /// used, so it is never issued again. The sender gets a ~private notice
    /// with the counts before the result (§1).
    pub(super) fn purge_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c,
            room_id,
            args,
            ..
        } = *cx;
        let [user_id] = user_id_args(args, "Usage: /purge <user_id>")?;
        if cx.user_id == user_id {
            return Err(RpcError::new(CODE_DENIED, "You can't purge yourself"));
        }
        if user_id == ADMIN_USER_ID {
            return Err(RpcError::new(CODE_DENIED, "The admin user can't be purged"));
        }
        if !self.users.contains_key(user_id) {
            if self.changes.get(user_id).is_some_and(|ch| ch.to.is_empty()) {
                let ids = [user_id.to_owned(), format!("bot_{user_id}")]
                    .into_iter()
                    .filter(|id| {
                        self.changes.get(id).is_some_and(|ch| ch.to.is_empty())
                            && !self.users.contains_key(id)
                    })
                    .collect();
                self.announce_removed(&ids);
                c.enqueue(&private_notice(
                    &self.rooms[room_id],
                    &format!("Purged `{user_id}` already: told every connection again."),
                ));
                return Ok(Object::new());
            }
            return Err(no_user(user_id, "a user here"));
        }
        let mut ids = BTreeSet::from([user_id.to_owned()]);
        let mut orphaned = Vec::new();
        for bot in self.bots_of(user_id) {
            if bot == format!("bot_{user_id}") {
                ids.insert(bot);
                continue;
            }
            for client in self.users[&bot].clients.clone() {
                self.revoke_connection_locked(
                    client,
                    RpcError::new(CODE_DENIED, "Bot token revoked: its owner was removed"),
                );
            }
            self.users.get_mut(&bot).unwrap().owner = Some(String::new());
            self.touch_user(&bot);
            orphaned.push(format!("`{bot}`"));
        }
        let rooms: BTreeSet<String> = ids
            .iter()
            .flat_map(|id| self.users[id].joined.iter().cloned())
            .collect();
        let purged = self.erase_users_locked(&ids);
        for id in &ids {
            self.mark_change(id, "");
        }
        self.announce_removed(&ids);
        for room in rooms {
            self.remove_if_empty_locked(&room);
        }
        let mut text = format!(
            "Purged `{user_id}`: {}, {}, {}.",
            plural(purged.messages, "message"),
            plural(purged.reactions, "reaction set"),
            plural(purged.uploads, "upload"),
        );
        if !orphaned.is_empty() {
            text.push_str(&format!(" Their other bots stay, signed out and with no owner, until a mod runs /invite-bot for them: {}.",orphaned.join(", ")));
        }
        c.enqueue(&private_notice(&self.rooms[room_id], &text));
        Ok(Object::new())
    }

    /// Deletes users and what they left (`remap_users_locked`), and
    /// counts it.
    fn erase_users_locked(&mut self, ids: &BTreeSet<String>) -> Purged {
        let gone: BTreeSet<String> = self
            .messages
            .values()
            .filter(|m| ids.contains(&m.owner))
            .map(|m| m.id.clone())
            .collect();
        let hosted = |e: &EmbedState| !e.is_link() && LiveKind::parse(&e.kind).is_none();
        let purged = Purged {
            messages: gone.len(),
            reactions: self
                .messages
                .values()
                .map(|m| m.reactions.keys().filter(|id| ids.contains(*id)).count())
                .sum(),
            uploads: self
                .embeds
                .values()
                .filter(|e| match &e.purpose {
                    EmbedPurpose::Message => gone.contains(&e.message_id) && hosted(e),
                    EmbedPurpose::Avatar(id) => ids.contains(id),
                    _ => false,
                })
                .count(),
        };
        self.remap_users_locked(&Remap::Drop(ids), &gone);
        // Unread counts read the log, which changed under them.
        for u in self.users.values_mut() {
            u.unread = None;
        }
        purged
    }
}
