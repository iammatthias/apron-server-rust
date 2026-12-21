//! `/rename <old_user_id> <new_user_id>`, following apron-server-cloudflare's `/rename` (its
//! SPEC.md, section 5, Admins, and store.ts `renameIdentity`).

use std::collections::BTreeSet;

use super::admin::ADMIN_USER_ID;
use super::client::Frame;
use super::commands::{no_user, private_notice, user_id_args, CommandCtx};
use super::invites::{issuable, NOT_ISSUABLE};
use super::protocol::*;
use super::remap::Remap;
use super::server::State;
use crate::obj;

impl State {
    /// `/rename <old_user_id> <new_user_id>` (a leading `@` is allowed on
    /// either) gives an account a new user_id. Everything kept under the old
    /// one moves, and what they left in the log is rewritten to the new one
    /// without notifications, so it stays theirs. The old user_id stays used,
    /// never reissued. Their sessions go, so a client resuming one signs in
    /// with its passkey again; their default bot moves too. Their
    /// connections get `user` `you`, and those who share a room with them
    /// `user` `new` with `old` (§3.3). The sender gets a ~private notice
    /// before the result (§1).
    pub(super) fn rename_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c,
            room_id,
            args,
            ..
        } = *cx;
        let [from, to] = user_id_args(args, "Usage: /rename <old_user_id> <new_user_id>")?;
        if from == ADMIN_USER_ID {
            return Err(RpcError::new(
                CODE_DENIED,
                "The admin user's user_id is fixed",
            ));
        }
        let taken = invalid_params(format!("The user_id {to} is taken"));
        if to.eq_ignore_ascii_case(ADMIN_USER_ID) {
            return Err(taken);
        }
        if !issuable(to) {
            return Err(invalid_params(NOT_ISSUABLE));
        }
        let Some(u) = self.users.get(from).filter(|u| u.persists()) else {
            return Err(no_user(from, "a registered user"));
        };
        if u.bot() {
            return Err(RpcError::new(CODE_DENIED, "A bot's user_id is fixed"));
        }
        // A user_id --role grants is free for an admin to give, as for
        // /invite-token.
        if self.used_ids.contains(&to.to_lowercase())
            || self
                .used_ids
                .contains(&format!("bot_{}", to.to_lowercase()))
            || self.room_named_locked(to)
        {
            return Err(taken);
        }
        let bot = format!("bot_{from}");
        let mut extra = String::new();
        if self.users.get(&bot).and_then(|u| u.owner.as_deref()) == Some(from) {
            let next = format!("bot_{to}");
            if self.user_id_taken_locked(&next) {
                return Err(taken);
            }
            self.move_and_notify(&bot, &next);
            extra = format!(" and `{bot}` to `{next}`");
        }
        self.move_and_notify(from, to);
        c.enqueue(&private_notice(
            &self.rooms[room_id],
            &format!("Renamed `{from}` to `{to}`{extra}."),
        ));
        Ok(Object::new())
    }
    pub(super) fn move_and_notify(&mut self, from: &str, to: &str) {
        let dest = self.users.get(to);
        let merging = dest.is_some();
        let rooms = dest
            .map(|u| {
                self.users[from]
                    .joined
                    .difference(&u.joined)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let old = self.users[from].from();
        self.move_user_locked(from, to);
        self.wake_account(to);
        if !merging {
            self.grant_roles_locked(to);
        }
        for room in rooms {
            self.send_to_user(to, &self.joined_update_locked(&room, None));
        }
        let u = &self.users[to];
        let you = Frame::from(notification("user", obj! {"you" => self.you_locked(u)}));
        for id in &u.clients {
            if let Some(conn) = self.clients.get(id) {
                conn.client.enqueue_frame(you.clone());
            }
        }
        self.mark_change(from, to);
        self.notify_user_id_change_locked(to, old.clone());
        self.send_to_user(
            to,
            &Frame::from(notification(
                "user",
                obj! {"new"=>self.users[to].profile(),"old"=>old},
            )),
        );
    }

    /// Moves everything kept under `from` to `to` (`remap_users_locked`)
    /// and marks `to` used.
    fn move_user_locked(&mut self, from: &str, to: &str) {
        let lower = to.to_lowercase();
        self.used_ids.insert(lower.clone());
        self.touch_used_id(&lower);
        self.remap_users_locked(&Remap::Rename { from, to }, &BTreeSet::new());
    }
}
