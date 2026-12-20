//! /merge-accounts and the caps and tokens it moves, following
//! apron-server-cloudflare's TokenStore.moveLocked and
//! devicesAfterMoveLocked (src/tokens.ts), its test/token-move.integration.test.ts,
//! and its store's private room cap for a merge.

use std::sync::Arc;

use rust_stdlib::time;

use super::helpers::*;
use super::webauthn_test::passkey_result;
use crate::obj;
use crate::server::protocol::*;
use crate::store::{self, Store};

const NOT_VALID: &str = "This invite token is not valid; ask an admin for a new one";

/// Makes `user_id` with `/invite-token` and returns its permanent token.
fn invited(admin: &mut TestClient, user_id: &str) -> String {
    token_in(&private_reply(admin, &format!("/invite-token {user_id}")))
}

/// Makes `user_id` with `/invite-token`, then `/invite-reset`s it, so its
/// only way in is the one-time token returned.
fn reset(admin: &mut TestClient, user_id: &str) -> String {
    invited(admin, user_id);
    token_in(&private_reply(admin, &format!("/invite-reset {user_id}")))
}

/// Signs in with `token` on a new connection and returns the reply.
fn sign_in(server: &TestServer, token: &str) -> Object {
    let (mut c, _) = dial_raw(server);
    token_auth(&mut c, token)
}

fn refusal(frame: &Object) -> String {
    frame
        .get("error")
        .and_then(Json::as_object)
        .and_then(|e| e["message"].as_str())
        .unwrap_or_else(|| panic!("want an error: {frame:?}"))
        .to_owned()
}

fn expire(server: &TestServer, user_id: &str) {
    let mut st = server.app.lock();
    let key = st.invites.of(user_id).next().unwrap().0;
    st.invites.get_mut(&key).unwrap().expires_ms = Some(time::now().unix_milli() - 1);
}

/// Signs in as `user_id` with `token` and adds `n` device tokens.
fn add_devices(server: &TestServer, user_id: &str, token: &str, n: usize) {
    let (mut c, _) = dial_raw(server);
    token_auth(&mut c, token);
    c.user_id = user_id.into();
    c.drain();
    for i in 0..n {
        private_reply(&mut c, &format!("/invite-device add d{i}"));
    }
}

/// An unused `/invite-reset` token of an account merged into one with an
/// invite token of its own is revoked, as spending it would replace that
/// one: it no longer signs in, and the notice says so.
#[test]
fn merge_revokes_an_unused_reset_token() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = reset(&mut admin, "ann");
    invited(&mut admin, "bo");
    let notice = private_reply(&mut admin, "/merge-accounts ann bo");
    assert_eq!(refusal(&sign_in(&server, &token)), NOT_VALID);
    assert_eq!(
        notice,
        "Merged `ann` into `bo`. Revoked its unused reset token (`bo` has an invite token)."
    );
    let st = server.app.lock();
    assert_eq!(st.invites.of("bo").count(), 1, "bo keeps its own");
    assert_eq!(st.devices.of("bo").count(), 0, "listed as a device");
}

/// An expired reset token is dropped, not listed with the devices of the
/// account it merges into, and says nothing in the notice.
#[test]
fn merge_drops_an_expired_reset_token() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = reset(&mut admin, "ann");
    expire(&server, "ann");
    invited(&mut admin, "bo");
    assert_eq!(
        private_reply(&mut admin, "/merge-accounts ann bo"),
        "Merged `ann` into `bo`."
    );
    assert_eq!(refusal(&sign_in(&server, &token)), NOT_VALID);
    let st = server.app.lock();
    assert_eq!(st.invites.of("bo").count(), 1);
    assert_eq!(st.devices.of("bo").count(), 0);
}

/// Into an account with no invite token, a live reset token moves with its
/// expiry, and still signs in once.
#[test]
fn merge_moves_a_reset_token_where_there_is_none() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = reset(&mut admin, "ann");
    // Not a fresh token's expiry, so a merge that mints one shows.
    let expires_ms = time::now().unix_milli() + 12_345_678;
    {
        let mut st = server.app.lock();
        let key = st.invites.of("ann").next().unwrap().0;
        st.invites.get_mut(&key).unwrap().expires_ms = Some(expires_ms);
    }
    let (bo, _) = super::purge_test::named_account(&server, "Bo");
    private_reply(&mut admin, &format!("/merge-accounts ann {}", bo.user_id));
    let held: Vec<_> = server
        .app
        .lock()
        .invites
        .of(&bo.user_id)
        .map(|(_, t)| t.expires_ms)
        .collect();
    assert_eq!(held, [Some(expires_ms)]);
    assert_eq!(
        user_id_of(&passkey_result(&sign_in(&server, &token))),
        bo.user_id
    );
    assert_eq!(refusal(&sign_in(&server, &token)), NOT_VALID, "spent");
}

/// A permanent invite token joins the devices of an account with one of
/// its own, as `invite-<from>`, and keeps signing in.
#[test]
fn merge_lists_a_permanent_invite_token_as_a_device() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = invited(&mut admin, "ann");
    invited(&mut admin, "bo");
    assert_eq!(
        private_reply(&mut admin, "/merge-accounts ann bo"),
        "Merged `ann` into `bo`."
    );
    for _ in 0..2 {
        assert_eq!(user_id_of(&passkey_result(&sign_in(&server, &token))), "bo");
    }
    let st = server.app.lock();
    let names: Vec<_> = st.devices.of("bo").map(|(_, d)| d.name.clone()).collect();
    assert_eq!(names, ["invite-ann"]);
}

/// Cloudflare's "moves an invite token into the place of an expired one,
/// keeping the pointer that revokes it": a permanent invite token takes the
/// place of the expired one-time token of the account it merges into, and
/// what revokes that account's tokens revokes it.
#[test]
fn merge_moves_an_invite_token_into_the_place_of_an_expired_one() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = invited(&mut admin, "ann");
    let old = reset(&mut admin, "bo");
    expire(&server, "bo");
    private_reply(&mut admin, "/merge-accounts ann bo");
    {
        let st = server.app.lock();
        let held: Vec<_> = st.invites.of("bo").map(|(_, t)| t.expires_ms).collect();
        assert_eq!(held, [None], "ann's, in place of bo's");
        assert_eq!(st.devices.of("bo").count(), 0);
    }
    assert_eq!(refusal(&sign_in(&server, &old)), NOT_VALID);
    assert_eq!(user_id_of(&passkey_result(&sign_in(&server, &token))), "bo");
    private_reply(&mut admin, "/purge bo");
    assert_eq!(refusal(&sign_in(&server, &token)), NOT_VALID);
}

/// The device cap counts the source's invite token only where it joins the
/// devices: a one-time token, which is revoked, takes no place; a permanent
/// one does.
#[test]
fn merge_counts_only_an_invite_token_that_becomes_a_device() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let bo = invited(&mut admin, "bo");
    add_devices(&server, "bo", &bo, 5);
    reset(&mut admin, "ann");
    assert_eq!(
        private_reply(&mut admin, "/merge-accounts ann bo"),
        "Merged `ann` into `bo`. Revoked its unused reset token (`bo` has an invite token)."
    );
    invited(&mut admin, "cy");
    assert_eq!(
        command_error(&mut admin, "/merge-accounts cy bo"),
        (
            CODE_DENIED,
            "Users can hold at most 5 device tokens: merging cy into bo would make 6".into()
        )
    );
}

/// The private room cap counts top-level private rooms, as joining one
/// does: a private room's threads are not counted.
#[test]
fn merge_counts_private_rooms_but_not_their_threads() {
    let mut config = admin_config();
    config.max_private_rooms = 2;
    let server = new_test_server(config);
    let mut admin = admin(&server);
    let (mut ann, _) = super::purge_test::named_account(&server, "Ann");
    let (bo, _) = super::purge_test::named_account(&server, "Bo");
    ann.drain();
    let (room, _) = save_room(&mut ann, "room", obj! {"private" => true});
    let threads: Vec<_> = ["one", "two"]
        .map(|id| save_room(&mut ann, id, obj! {"parent_room_id" => room.as_str()}).0)
        .into();
    {
        let st = server.app.lock();
        let joined = &st.users[&ann.user_id].joined;
        assert!(joined.contains(&room) && threads.iter().all(|t| joined.contains(t)));
    }
    let (from, to) = (ann.user_id.clone(), bo.user_id.clone());
    private_reply(&mut admin, &format!("/merge-accounts {from} {to}"));
    assert!(server.app.lock().users[&to].joined.contains(&threads[1]));

    // Three top-level private rooms between them are still too many.
    let (mut cy, _) = super::purge_test::named_account(&server, "Cy");
    let (mut di, _) = super::purge_test::named_account(&server, "Di");
    cy.drain();
    save_room(&mut cy, "a", obj! {"private" => true});
    save_room(&mut cy, "b", obj! {"private" => true});
    save_room(&mut di, "c", obj! {"private" => true});
    let (cy, di) = (cy.user_id.clone(), di.user_id.clone());
    assert_eq!(
        command_error(&mut admin, &format!("/merge-accounts {cy} {di}")),
        (
            CODE_DENIED,
            format!("Users can be in at most 2 private rooms: merging {cy} into {di} would make 3")
        )
    );
}

/// Cloudflare's store refuses a merge past a cap with "<cap>: merging
/// <from> into <to> would make <n>": its sign-ins and room mutes here.
#[test]
fn merge_past_the_sign_in_and_mute_caps_is_refused_with_cloudflares_texts() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut ann = account(&server);
    let mut bo = account(&server);
    for _ in 0..4 {
        ann.drain();
        super::passkeys_test::add_passkey(&mut ann);
    }
    for _ in 0..3 {
        bo.drain();
        super::passkeys_test::add_passkey(&mut bo);
    }
    let (from, to) = (ann.user_id.clone(), bo.user_id.clone());
    assert_eq!(
        command_error(&mut admin, &format!("/merge-accounts {from} {to}")),
        (
            CODE_DENIED,
            format!("Accounts can hold at most 8 passkeys and other sign-ins: merging {from} into {to} would make 9")
        )
    );

    let (cy, di) = (account(&server), account(&server));
    let (cy, di) = (cy.user_id.clone(), di.user_id.clone());
    {
        let mut st = server.app.lock();
        for (user, range) in [(&cy, 0..60), (&di, 50..101)] {
            let u = st.users.get_mut(user).unwrap();
            for i in range {
                u.room_mutes.insert(
                    format!("gone-{i}"),
                    crate::server::status::MuteState {
                        forever: true,
                        until: time::Time::default(),
                    },
                );
            }
        }
    }
    assert_eq!(
        command_error(&mut admin, &format!("/merge-accounts {cy} {di}")),
        (
            CODE_DENIED,
            format!("Users can mute at most 100 rooms: merging {cy} into {di} would make 101")
        )
    );
}

/// Cloudflare's store refuses a bot merge past WEBHOOK_LIMITS.perUser
/// distinct urls, and on a url both hold keeps the target's registration.
#[test]
fn bot_merge_counts_webhook_urls_and_keeps_the_targets_registration_of_one_both_hold() {
    use super::webhook_receiver::*;
    let mut config = webhook_config();
    config.admin_token = admin_config().admin_token;
    let server = new_test_server(config);
    let mut admin = admin(&server);
    let receiver = new_receiver();
    let mut a = owner_bot(&server);
    registered(&server, &mut a.bot, &receiver, "/a", obj! {});
    registered(&server, &mut a.bot, &receiver, "/shared", obj! {});
    let mut b = owner_bot(&server);
    let kept = registered(&server, &mut b.bot, &receiver, "/shared", obj! {});
    let mut c = owner_bot(&server);
    registered(&server, &mut c.bot, &receiver, "/c", obj! {});
    let (a_id, b_id, c_id) = (
        a.bot.user_id.clone(),
        b.bot.user_id.clone(),
        c.bot.user_id.clone(),
    );
    assert_eq!(
        command_error(&mut admin, &format!("/merge-accounts {c_id} {a_id}")),
        (
            CODE_DENIED,
            format!(
                "Accounts can hold at most 2 webhooks: merging {c_id} into {a_id} would make 3"
            )
        )
    );
    private_reply(&mut admin, &format!("/merge-accounts {a_id} {b_id}"));
    let st = server.app.lock();
    let mut held: Vec<(String, String)> = st
        .hooks
        .of_user(&b_id)
        .into_iter()
        .map(|h| (h.url.clone(), h.endpoint_id.clone()))
        .collect();
    held.sort();
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(held[0].0, receiver.at("/a"));
    assert_eq!(held[1], (receiver.at("/shared"), kept));
    assert!(st.hooks.of_user(&a_id).is_empty());
}

/// A server on the SQLite store at `dir`, with webhooks the receiver can
/// verify, and push disabled or not.
fn webhook_server(dir: &str, run: &str, disable_push: bool) -> TestServer {
    use super::webhook_receiver::webhook_config;
    let path = format!("{dir}/aprond.db");
    let store: Arc<dyn Store> = Arc::new(store::SQLite::open(&path).unwrap());
    super::persist_test::start_with(store, &format!("{dir}/{run}"), |config| {
        let hooks = webhook_config();
        config.admin_token = admin_config().admin_token;
        config.allow_insecure_push = hooks.allow_insecure_push;
        config.webhook_keys = hooks.webhook_keys;
        config.webhook_retry_delays = hooks.webhook_retry_delays;
        config.webhook_timeout = hooks.webhook_timeout;
        config.disable_push = disable_push;
    })
}

/// With --push.disable, registrations stay parked in the store, and the
/// cap still counts them: Cloudflare's store counts the stored webhook urls
/// whether or not push is on.
#[test]
fn bot_merge_with_push_disabled_counts_parked_webhook_urls() {
    use super::webhook_receiver::*;
    let dir = TempDir::new("apron-merge-");
    let receiver = new_receiver();
    let mut server = webhook_server(&dir.to_string(), "a", false);
    let mut a = owner_bot(&server);
    registered(&server, &mut a.bot, &receiver, "/a", obj! {});
    registered(&server, &mut a.bot, &receiver, "/b", obj! {});
    let mut c = owner_bot(&server);
    registered(&server, &mut c.bot, &receiver, "/c", obj! {});
    let (a_id, c_id) = (a.bot.user_id.clone(), c.bot.user_id.clone());
    drop((a, c));
    server.stop();

    let server = webhook_server(&dir.to_string(), "b", true);
    let mut admin = admin(&server);
    assert_eq!(
        command_error(&mut admin, &format!("/merge-accounts {c_id} {a_id}")),
        (
            CODE_DENIED,
            format!(
                "Accounts can hold at most 2 webhooks: merging {c_id} into {a_id} would make 3"
            )
        )
    );
}

/// A merge with --push.disable keeps the target's parked registration of a
/// url both hold, as Cloudflare's UPDATE OR IGNORE does, and moves the
/// rest: push enabled again restores those.
#[test]
fn bot_merge_with_push_disabled_keeps_the_targets_parked_registration() {
    use super::webhook_receiver::*;
    let dir = TempDir::new("apron-merge-");
    let receiver = new_receiver();
    let mut server = webhook_server(&dir.to_string(), "a", false);
    let mut a = owner_bot(&server);
    registered(&server, &mut a.bot, &receiver, "/a", obj! {});
    registered(&server, &mut a.bot, &receiver, "/shared", obj! {});
    let mut b = owner_bot(&server);
    let kept = registered(&server, &mut b.bot, &receiver, "/shared", obj! {});
    let (a_id, b_id) = (a.bot.user_id.clone(), b.bot.user_id.clone());
    drop((a, b));
    server.stop();

    let mut server = webhook_server(&dir.to_string(), "b", true);
    let mut admin = admin(&server);
    private_reply(&mut admin, &format!("/merge-accounts {a_id} {b_id}"));
    drop(admin);
    server.stop();

    let server = webhook_server(&dir.to_string(), "c", false);
    let st = server.app.lock();
    let mut held: Vec<(String, String)> = st
        .hooks
        .of_user(&b_id)
        .into_iter()
        .map(|h| (h.url.clone(), h.endpoint_id.clone()))
        .collect();
    held.sort();
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(held[0].0, receiver.at("/a"));
    assert_eq!(held[1], (receiver.at("/shared"), kept));
    assert!(st.hooks.of_user(&a_id).is_empty());
}
