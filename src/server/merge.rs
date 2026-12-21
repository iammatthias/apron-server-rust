//! /merge-accounts shares the log and identity rewrite with /rename.
use super::{
    admin::ADMIN_USER_ID,
    commands::{no_user, private_notice, usage, user_id_args, CommandCtx},
    devices::{DeviceToken, MAX_DEVICE_TOKENS},
    embeds::EmbedPurpose,
    protocol::*,
    server::State,
    users::UserState,
    webauthn::SessionKey,
};
use crate::obj;
use std::collections::{BTreeMap, BTreeSet};

/// What a merge does with the source's invite token (`State::source_invite`).
enum SourceInvite {
    /// Moves to the destination, or there is none.
    Moves,
    /// A one-time token is revoked: spending it would replace the
    /// destination's own.
    Revoked(SessionKey),
    /// A permanent token is listed with the destination's device tokens.
    Listed(SessionKey),
}

const CLOSED: &str = "Merged into another account by an admin";
fn denied(text: impl Into<String>) -> RpcError {
    RpcError::new(CODE_DENIED, text.into())
}

impl State {
    pub(super) fn merge_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let [from, to] = user_id_args(cx.args, &usage("merge-accounts").message)?;
        if from == to {
            return Err(invalid_params("Accounts can't be merged into themselves"));
        }
        if [from, to].contains(&ADMIN_USER_ID) {
            return Err(denied("Admin user can't be merged"));
        }
        if from.contains('@') || to.contains('@') {
            return Err(denied("Links and remote users can't be merged"));
        }
        self.check_merge(from, to)?;
        let mut notices = Vec::new();
        let bot = format!("bot_{from}");
        if self.users.get(&bot).and_then(|u| u.owner.as_deref()) == Some(from) {
            let next = format!("bot_{to}");
            if self.users.contains_key(&next) {
                self.check_merge(&bot, &next)?;
                notices.push(self.merge_pair(&bot, &next, cx));
            } else {
                if self.user_id_taken_locked(&next) {
                    return Err(denied(format!(
                        "{next} is retired, so {bot} can't move there"
                    )));
                }
                self.move_and_notify(&bot, &next);
                notices.push(format!("Moved `{bot}` to `{next}`."));
            }
        }
        notices.push(self.merge_pair(from, to, cx));
        notices.reverse();
        cx.client.enqueue(&private_notice(
            &self.rooms[cx.room_id],
            &notices.join("\n\n"),
        ));
        Ok(Object::new())
    }

    fn check_merge(&self, from: &str, to: &str) -> Result<(), RpcError> {
        let account = |id: &str| {
            self.users
                .get(id)
                .filter(|u| u.persists())
                .ok_or_else(|| no_user(id, "a registered user"))
        };
        let (a, b) = (account(from)?, account(to)?);
        if a.bot() != b.bot() || a.owner.is_some() != b.owner.is_some() {
            return Err(denied(
                "Bots merge only into bots of their kind, and people only into people",
            ));
        }
        if !a.email.is_empty() && !b.email.is_empty() {
            return Err(denied("Both accounts have an email address"));
        }
        let count = |u: &UserState| {
            u.passkey.as_ref().map_or(0, |p| p.credentials.len()) + usize::from(!u.email.is_empty())
        };
        // Cloudflare's StoreError texts for a merge past a cap.
        let over = |what: String, total: usize| {
            denied(format!(
                "{what}: merging {from} into {to} would make {total}"
            ))
        };
        let max = super::webauthn::MAX_PASSKEYS;
        let sign_ins = count(a) + count(b);
        if sign_ins > max {
            return Err(over(
                format!("Accounts can hold at most {max} passkeys and other sign-ins"),
                sign_ins,
            ));
        }
        let now = rust_stdlib::time::now().unix_milli();
        let devices = self.devices.of(from).count()
            + self.devices.of(to).count()
            + usize::from(matches!(
                self.source_invite(from, to, now),
                SourceInvite::Listed(_)
            ));
        if devices > MAX_DEVICE_TOKENS {
            return Err(denied(format!("Users can hold at most {MAX_DEVICE_TOKENS} device tokens: merging {from} into {to} would make {devices}")));
        }
        let max = super::status::MAX_ROOM_MUTES;
        let mutes = a
            .room_mutes
            .keys()
            .chain(b.room_mutes.keys())
            .collect::<BTreeSet<_>>()
            .len();
        if mutes > max {
            return Err(over(format!("Users can mute at most {max} rooms"), mutes));
        }
        // Top-level private rooms only, as private_rooms counts for a join.
        let max = self.config.max_private_rooms;
        let private = a
            .joined
            .union(&b.joined)
            .filter_map(|id| self.rooms.get(id))
            .filter(|r| r.private && r.parent.is_none())
            .count();
        if max > 0 && private > max {
            return Err(over(
                format!("Users can be in at most {max} private rooms"),
                private,
            ));
        }
        // A url both hold is one: `to`'s registration of it is kept. Those
        // --push.disable parked count too, as they come back with push.
        let max = super::webhook::limits::PER_USER;
        let parked = self
            .parked_pushes
            .values()
            .filter(|p| p.kind == "webhook" && (p.user == from || p.user == to))
            .map(|p| p.url.as_str());
        let urls = self
            .hooks
            .of_user(from)
            .into_iter()
            .chain(self.hooks.of_user(to))
            .map(|h| h.url.as_str())
            .chain(parked)
            .collect::<BTreeSet<_>>()
            .len();
        if urls > max {
            return Err(over(
                format!("Accounts can hold at most {max} webhooks"),
                urls,
            ));
        }
        let live = |id: &str| {
            self.embeds
                .values()
                .any(|e| e.live.as_ref().is_some_and(|l| l.owner == id))
        };
        if live(from) && live(to) {
            return Err(RpcError::with_data(
                CODE_RETRY_AFTER,
                "Both accounts have a live text open",
                obj! {"retry_after"=>1i64},
            ));
        }
        Ok(())
    }

    fn merge_pair(&mut self, from: &str, to: &str, cx: &CommandCtx) -> String {
        let mut notice = format!("Merged `{from}` into `{to}`.");
        let source = &self.users[from];
        if !source.roles.is_empty() {
            let roles = source.roles.join("`, `");
            notice.push_str(&format!(
                " `{from}` had the roles `{roles}`; `{to}` keeps its own."
            ));
        }
        for id in source.clients.clone() {
            if id == cx.client.id {
                cx.close_after.set(Some(denied(CLOSED)))
            } else {
                self.revoke_connection_locked(id, denied(CLOSED));
            }
        }
        self.remove_pushes_of_locked(from, |_| true);
        let avatars: Vec<_> = self
            .embeds
            .values()
            .filter(|e| matches!(&e.purpose,EmbedPurpose::Avatar(id) if id==from))
            .map(|e| e.id.clone())
            .collect();
        for id in avatars {
            self.remove_embed_locked(&id);
        }
        let mut revoked = Vec::new();
        if self.merge_devices(from, to) {
            revoked.push(format!(
                "its unused reset token (`{to}` has an invite token)"
            ));
        }
        if let Some(key) = self.bots.last_of(from) {
            if self.bots.last_of(to).is_some() {
                self.bots.remove(&key);
                revoked.push(format!(
                    "its bot token (`{to}` has one; its owner can replace it with /invite-bot)"
                ));
            } else if let Some(owner) = &self.users[to].owner {
                self.bots.get_mut(&key).unwrap().owner.clone_from(owner);
            }
            self.touch_bot(key);
        }
        if !revoked.is_empty() {
            notice.push_str(&format!(" Revoked {}.", revoked.join(" and ")));
        }
        self.move_and_notify(from, to);
        notice
    }

    /// What a merge does with `from`'s invite token while `to` holds a live
    /// one of its own, as Cloudflare's TokenStore.moveLocked does; otherwise
    /// it moves to `to`, keeping its expiry.
    fn source_invite(&self, from: &str, to: &str, now: i64) -> SourceInvite {
        let live = |id: &str| {
            self.invites
                .last_of(id)
                .filter(|key| self.invites.get(key).is_some_and(|t| !t.expired(now)))
        };
        match (live(from), live(to)) {
            (Some(key), Some(_)) if self.invites.get(&key).unwrap().expires_ms.is_some() => {
                SourceInvite::Revoked(key)
            }
            (Some(key), Some(_)) => SourceInvite::Listed(key),
            _ => SourceInvite::Moves,
        }
    }

    /// Lists `from`'s devices with `to`'s, and reports whether it revoked
    /// `from`'s unused reset token.
    fn merge_devices(&mut self, from: &str, to: &str) -> bool {
        let now = rust_stdlib::time::now().unix_milli();
        let fate = self.source_invite(from, to, now);
        // An expired one-time token is dropped, either side's, so neither
        // signs in again as `to`.
        let expired: Vec<_> = [from, to]
            .iter()
            .flat_map(|id| self.invites.of(id))
            .filter(|(_, t)| t.expired(now))
            .map(|(key, _)| key)
            .collect();
        for key in expired {
            self.invites.remove(&key);
            self.touch_invite(key);
        }
        let revoked = match fate {
            SourceInvite::Moves => false,
            SourceInvite::Revoked(key) => {
                self.invites.remove(&key);
                self.touch_invite(key);
                true
            }
            SourceInvite::Listed(key) => {
                let invite = self.invites.remove(&key).unwrap();
                self.touch_invite(key);
                let name: String = format!("invite-{from}")
                    .chars()
                    .take(32)
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || "_.-".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                self.devices.insert(
                    key,
                    DeviceToken {
                        user: from.into(),
                        name,
                        created: invite.created,
                        used: Default::default(),
                    },
                );
                false
            }
        };
        let mut names: BTreeSet<_> = self.devices.of(to).map(|(_, d)| d.name.clone()).collect();
        let devices: Vec<_> = self
            .devices
            .of(from)
            .map(|(key, d)| (key, d.name.clone()))
            .collect();
        for (key, name) in devices {
            let mut candidate = name.clone();
            let mut i = 2;
            while !names.insert(candidate.clone()) {
                let suffix = format!("-{i}");
                candidate = format!("{}{suffix}", &name[..name.len().min(32 - suffix.len())]);
                i += 1;
            }
            self.devices.get_mut(&key).unwrap().name = candidate;
        }
        revoked
    }

    pub(super) fn combine_accounts(&mut self, to: &str, src: UserState) {
        let dest = self.users.get_mut(to).unwrap();
        dest.clients.extend(src.clients);
        dest.joined.extend(src.joined);
        for (room, at) in src.left_at {
            dest.left_at
                .entry(room)
                .and_modify(|v| *v = at.max(*v))
                .or_insert(at);
        }
        dest.left_at.retain(|room, _| !dest.joined.contains(room));
        dest.unread = None;
        for (room, at) in src.pings {
            dest.pings.entry(room).or_insert(at);
        }
        let mut added = Vec::new();
        for (room, mute) in src.room_mutes {
            dest.room_mutes.entry(room.clone()).or_insert_with(|| {
                added.push(room);
                mute
            });
        }
        dest.invited |= src.invited;
        if dest.email.is_empty() {
            dest.email = src.email;
        }
        if let Some(mut p) = src.passkey {
            if let Some(kept) = dest.passkey.as_mut() {
                for cred in &p.credentials {
                    p.handles
                        .entry(cred.id.0.clone())
                        .or_insert_with(|| p.handle.clone());
                }
                kept.handles.extend(p.handles);
                kept.credentials.extend(p.credentials);
                kept.times.extend(p.times);
            } else {
                dest.passkey = Some(p);
            }
        }
        let entries: BTreeMap<_, _> = src
            .dedup
            .iter()
            .chain(dest.dedup.iter())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut ordered: Vec<_> = entries.into_iter().collect();
        ordered.sort_by_key(|(_, e)| e.at);
        dest.dedup = Default::default();
        for (id, e) in ordered {
            for dropped in dest.dedup.put(&id, e) {
                self.dirty.dedup.insert((to.into(), dropped));
            }
        }
        for room in added {
            self.schedule_room_mute_locked(to, &room);
        }
    }
}
