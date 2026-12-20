//! The idle bot sweep, ported from apron-server-cloudflare's
//! test/idle-bots.integration.test.ts: a user whose only role is `bot` and
//! that has not signed in, posted or reacted for 60 days is signed out.

use rust_stdlib::time;

use super::helpers::*;
use super::webauthn_test::passkey_result;
use crate::obj;
use crate::server::protocol::*;

const DAY: i64 = 86_400_000;

fn now_ms() -> i64 {
    time::now().unix_milli()
}

fn set_active(server: &TestServer, ids: &[&str], ms: i64) {
    let mut app = server.app.lock();
    for id in ids {
        app.users.get_mut(*id).unwrap().active = ms;
    }
}

fn active(server: &TestServer, id: &str) -> i64 {
    server.app.lock().users[id].active
}

fn rooms_of(server: &TestServer, id: &str) -> Vec<String> {
    server.app.lock().users[id].joined.iter().cloned().collect()
}

/// Runs the sweep with its due time set to `due`, `None` leaving it as is.
fn sweep(server: &TestServer, due: Option<i64>) {
    let mut app = server.app.lock();
    if let Some(due) = due {
        app.bot_sweep_at = due;
    }
    app.sweep_idle_bots_locked(&time::now());
}

#[test]
fn test_signs_out_idle_bots_keeping_their_posts() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut owner = account(&server);
    let mut poster_owner = account(&server);
    let bot_id = format!("bot_{}", owner.user_id);
    let bot_token = token_in(&private_reply(&mut owner, "/invite-bot"));
    let poster_id = format!("bot_{}", poster_owner.user_id);
    let poster_token = token_in(&private_reply(&mut poster_owner, "/invite-bot"));
    // A user made a bot by /role, and one that is a bot and a friend.
    let script_token = token_in(&private_reply(&mut admin, "/invite-token script"));
    private_reply(&mut admin, "/role script bot");
    private_reply(&mut admin, "/invite-token friend");
    private_reply(&mut admin, "/role friend bot");
    private_reply(&mut admin, "/role friend friend");
    assert!(
        active(&server, "script") > 0,
        "a user just made a bot is active"
    );

    // Signing in, and posting, mark a bot active.
    let long = now_ms() - 61 * DAY;
    set_active(&server, &[&bot_id], long);
    let signed_in_at = now_ms();
    let (mut bot, _) = dial_raw(&server);
    assert_eq!(
        you_of(&passkey_result(&token_auth(&mut bot, &bot_token)))["user_id"],
        Json::from(bot_id.as_str())
    );
    assert!(active(&server, &bot_id) >= signed_in_at);
    bot.drain();
    bot.user_id = bot_id.clone();
    let (kept, _) = save(
        &mut bot,
        "kept",
        obj! {"body" => obj! {"text" => "kept after sign-out"}},
    );
    let (mut poster, _) = dial_raw(&server);
    passkey_result(&token_auth(&mut poster, &poster_token));
    poster.drain();
    poster.user_id = poster_id.clone();
    set_active(&server, &[&poster_id], long);
    let posted_at = now_ms();
    save(
        &mut poster,
        "post",
        obj! {"body" => obj! {"text" => "still here"}},
    );
    assert!(active(&server, &poster_id) >= posted_at);

    // Ten days without either: the bot is signed out, connected or not, as
    // is the user made a bot; the bot with another role stays, as do the
    // active ones.
    set_active(&server, &[&bot_id, "script", "friend"], long);
    let (mut passive, _) = dial_raw(&server);
    passkey_result(&token_auth(&mut passive, &bot_token));
    passive.drain();
    set_active(&server, &[&bot_id], long);
    sweep(&server, Some(1));
    assert!(rooms_of(&server, &bot_id).is_empty());
    assert!(rooms_of(&server, "script").is_empty());
    assert_eq!(active(&server, &bot_id), 0);
    assert_eq!(rooms_of(&server, "friend"), vec!["general".to_owned()]);
    assert_eq!(rooms_of(&server, &poster_id), vec!["general".to_owned()]);
    assert_eq!(
        rooms_of(&server, &owner.user_id),
        vec!["general".to_owned()]
    );
    assert_eq!(server.app.lock().messages[&kept].owner, bot_id);
    let mut closed = String::new();
    while let Ok(payload) = passive.read_raw(time::SECOND) {
        closed.push_str(&String::from_utf8_lossy(&payload));
    }
    assert!(
        closed.contains("Signed out after 60 days without signing in or posting"),
        "the connected bot: {closed}"
    );
    let (mut gone, _) = dial_raw(&server);
    let error = token_auth(&mut gone, &bot_token);
    assert!(
        format!("{error:?}").contains("Bot token is not valid"),
        "{error:?}"
    );
    let error = token_auth(&mut gone, &script_token);
    assert!(
        format!("{error:?}").contains("invite token is not valid"),
        "{error:?}"
    );

    // A signed-out bot is not swept again, and the next sweep is a day on.
    let due = server.app.lock().bot_sweep_at;
    assert!(due >= signed_in_at + DAY, "next sweep at {due}");
    // The owner can invite their bot again, and it joins rooms anew; a
    // sweep before it signs in leaves the signed-out bot alone.
    let again_token = token_in(&private_reply(&mut owner, "/invite-bot"));
    sweep(&server, Some(1));
    let (mut again, _) = dial_raw(&server);
    passkey_result(&token_auth(&mut again, &again_token));
    assert!(active(&server, &bot_id) > 0);
    again.drain();
    again.user_id = bot_id.clone();
    join_room(&mut again, "general");
}

#[test]
fn test_waits_60_days_before_the_first_sweep() {
    let server = admin_test_server();
    let mut owner = account(&server);
    private_reply(&mut owner, "/invite-bot");
    let bot_id = format!("bot_{}", owner.user_id);
    set_active(&server, &[&bot_id], now_ms() - 61 * DAY);
    let before = now_ms();
    // Never swept: the first sweep is set 60 days out, and removes nothing.
    sweep(&server, None);
    assert_eq!(rooms_of(&server, &bot_id), vec!["general".to_owned()]);
    assert!(server.app.lock().bot_sweep_at >= before + 60 * DAY);
    // Not yet due.
    sweep(&server, Some(now_ms() + DAY));
    assert_eq!(rooms_of(&server, &bot_id), vec!["general".to_owned()]);
    sweep(&server, Some(1));
    assert!(rooms_of(&server, &bot_id).is_empty());
}

#[test]
fn dormancy_hides_only_idle_members_until_sign_in() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = token_in(&private_reply(&mut admin, "/invite-token sleepy"));
    private_reply(&mut admin, "/invite-token recent");
    private_reply(&mut admin, "/invite-token staff");
    grant_role(&server, "staff", "mod");
    let now = now_ms();
    set_active(&server, &["sleepy", "staff"], now - 61 * DAY);
    set_active(&server, &["recent"], now - 59 * DAY);
    server.app.lock().mark_dormant(now);
    let members = |c: &mut TestClient| {
        c.drain();
        let listing = list_rooms(c, obj! {"members"=>true,"room_id"=>"general"});
        member_ids(listing["joined"].as_list()[0].as_object().unwrap())
    };
    let ids = members(&mut admin);
    let listing = list_rooms(&mut admin, obj! {"members"=>true,"room_id"=>"general"});
    assert_eq!(
        listing["joined"].as_list()[0].as_object().unwrap()["member_count"],
        Json::from(ids.len() + 1)
    );
    let named = list_rooms(
        &mut admin,
        obj! {"members"=>true,"room_id"=>"general","user_id"=>"sleepy"},
    );
    assert_eq!(
        member_ids(named["joined"].as_list()[0].as_object().unwrap()),
        vec!["sleepy"]
    );
    assert!(ids.contains(&"recent".into()) && ids.contains(&"staff".into()));
    assert!(!ids.contains(&"sleepy".into()));
    assert!(server.app.lock().users["sleepy"].joined.contains("general"));
    let (mut c, _) = dial_raw(&server);
    passkey_result(&token_auth(&mut c, &token));
    assert!(members(&mut admin).contains(&"sleepy".into()));
}

#[test]
fn bot_merge_surviving_token_follows_destination_owner() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut owner = account(&server);
    grant_role(&server, &owner.user_id, "mod");
    let token = token_in(&private_reply(&mut owner, "/invite-bot bot_source"));
    private_reply(&mut admin, "/invite-bot bot_target");
    set_active(&server, &["bot_target"], now_ms() - 61 * DAY);
    sweep(&server, Some(1));
    private_reply(&mut admin, "/merge-accounts bot_source bot_target");
    private_reply(&mut admin, &format!("/purge {}", owner.user_id));
    let (mut client, _) = dial_raw(&server);
    assert_eq!(
        user_id_of(&passkey_result(&token_auth(&mut client, &token))),
        "bot_target"
    );
}

/// Cloudflare's index.ts maintenance alarm: a bot its webhook calls, or will
/// once verified, counts as active instead of being signed out; one whose
/// webhook is paused does not.
#[test]
fn keeps_a_bot_its_webhook_calls_signed_in_but_not_one_whose_webhook_is_paused() {
    let mut s = super::webhook_calls_test::setup("/idle", obj! {});
    let bot_id = s.bot_id.clone();
    let long = now_ms() - 61 * DAY;
    set_active(&s.server, &[&bot_id], long);
    let before = now_ms();
    sweep(&s.server, Some(1));
    assert!(active(&s.server, &bot_id) >= before, "marked active");
    assert_eq!(rooms_of(&s.server, &bot_id), ["general"]);
    assert!(s.server.app.lock().bots.last_of(&bot_id).is_some());

    // Being verified again after a pause, it will be called.
    private_reply(&mut s.owner, "/webhook pause");
    let (gate, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(Some(held));
    s.receiver.respond(Box::new(move |_| {
        if let Some(rx) = held.lock().unwrap().take() {
            let _ = rx.recv();
        }
        (500, Vec::new(), Vec::new())
    }));
    private_reply(&mut s.owner, "/webhook resume");
    assert_eq!(s.state().0, "verifying");
    set_active(&s.server, &[&bot_id], long);
    let before = now_ms();
    sweep(&s.server, Some(1));
    assert!(active(&s.server, &bot_id) >= before, "marked active");
    gate.send(()).unwrap();

    // Paused, its webhook calls it no more.
    private_reply(&mut s.owner, "/webhook pause");
    set_active(&s.server, &[&bot_id], long);
    sweep(&s.server, Some(1));
    assert!(rooms_of(&s.server, &bot_id).is_empty());
    assert!(s.server.app.lock().bots.last_of(&bot_id).is_none());
}

/// The sweep revokes the device tokens of an account made a bot by /role,
/// as Cloudflare's tokens.forget does (src/tokens.ts), not only its invite
/// token: a device token would otherwise sign it back in.
#[test]
fn signs_out_a_bot_made_by_role_on_its_device_tokens_too() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let token = token_in(&private_reply(&mut admin, "/invite-token script"));
    let (mut script, _) = dial_raw(&server);
    token_auth(&mut script, &token);
    script.user_id = "script".into();
    script.drain();
    let device = token_in(&private_reply(&mut script, "/invite-device add phone"));
    drop(script);
    private_reply(&mut admin, "/role script bot");
    set_active(&server, &["script"], now_ms() - 61 * DAY);
    sweep(&server, Some(1));

    let (mut c, _) = dial_raw(&server);
    let refused = token_auth(&mut c, &device);
    assert!(
        refused.get("error").is_some(),
        "the device token still signs in: {refused:?}"
    );
    assert_eq!(server.app.lock().devices.of("script").count(), 0);
}
