//! `/webhook` (apron-server-cloudflare #127): a bot's owner sees, adds,
//! pauses, resumes and removes its webhooks, from
//! test/webhook.integration.test.ts ("owner controls", "kill switch").

use super::helpers::*;
use super::webhook_calls_test::{mention, setup};
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::push_key;
use crate::server::webhook::limits;

/// The text between the first pair of backticks that starts `wh_`.
fn endpoint_in(text: &str) -> String {
    let start = text.find("`wh_").expect("an endpoint_id") + 1;
    let end = start + text[start..].find('`').unwrap();
    text[start..end].to_owned()
}

#[test]
fn lets_the_bots_owner_see_pause_resume_and_remove_its_webhook() {
    let mut s = setup("/owner", obj! {});
    let shown = private_reply(&mut s.owner, "/webhook");
    assert!(
        shown.contains(&s.url) && shown.contains(&s.endpoint_id) && shown.contains(": on,"),
        "{shown}"
    );
    let paused = private_reply(&mut s.owner, "/webhook pause");
    assert!(paused.starts_with("Paused. "), "{paused}");
    let mut bot = bot_connection(&s.server, &s.token);
    let result = bot.result(
        "push_register",
        "paused",
        obj! {"kind" => "webhook", "url" => s.url.as_str()},
    );
    assert_eq!(
        result,
        obj! {"endpoint_id" => s.endpoint_id.as_str(), "state" => "paused"}
    );
    drop(bot);
    let bot_id = s.bot_id.clone();
    wait_for(|| s.server.app.lock().users[&bot_id].clients.is_empty());
    mention(&mut s.owner, &bot_id, "anyone?");
    s.quiet(0);
    private_reply(&mut s.owner, "/webhook resume");
    wait_for(|| s.state().0 == "on");
    let removed = private_reply(&mut s.owner, "/webhook remove");
    assert!(
        removed.starts_with("Removed. ") && removed.contains(&s.url),
        "{removed}"
    );
    assert!(s.server.app.lock().hooks.of_user(&bot_id).is_empty());
    assert!(private_reply(&mut s.owner, "/webhook").contains("has no webhook"));
    let (code, message) = command_error(&mut s.owner, "/webhook bogus");
    assert_eq!(code, CODE_INVALID_PARAMS);
    assert!(
        message.starts_with("Usage: /webhook, /webhook add <url>"),
        "{message}"
    );
}

#[test]
fn lets_the_owner_add_a_webhook_for_a_bot_that_sends_no_push_register() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let mut owner = account(&server);
    // No bot yet: /invite-bot creates it.
    assert_eq!(
        command_error(&mut owner, "/webhook add https://bot.example/none"),
        (
            CODE_INVALID_PARAMS,
            "You do not have a bot yet. Use /invite-bot to create a bot account".into()
        )
    );
    private_reply(&mut owner, "/invite-bot");
    let bot_id = server.app.lock().bots_of(&owner.user_id)[0].clone();
    let path = "/added";
    let url = receiver.at(path);
    let added = private_reply(
        &mut owner,
        &format!("/webhook add {url} thin mentions,private"),
    );
    assert!(
        added.contains(&format!("Registered {url} for your bot (`{bot_id}`): verifying, called for mentions, private, mode thin.")),
        "{added}"
    );
    let shown = endpoint_in(&added);
    let hook = |server: &TestServer| server.app.lock().hooks.map[&push_key(&bot_id, &url)].clone();
    assert!(hook(&server).endpoint_id == shown && hook(&server).mode.name() == "thin");
    // Its tries go unanswered, so it ends failing; adding it again, once
    // the bot knows its endpoint_id, verifies it.
    wait_for(|| hook(&server).state.name() == "failing");
    receiver.knows(path, &shown);
    // The url alone: the triggers and mode given before are kept.
    let again = private_reply(&mut owner, &format!("/webhook add {url}"));
    assert!(
        again.contains(&format!("`{shown}`"))
            && again.contains("called for mentions, private, mode thin"),
        "{again}"
    );
    wait_for(|| hook(&server).state.name() == "on");
    // It is called as one the bot registered.
    mention(&mut owner, &bot_id, "hi");
    wait_for(|| !receiver.calls(path).is_empty());
    // One its owner paused stays paused when added again.
    private_reply(&mut owner, "/webhook pause");
    let paused = private_reply(&mut owner, &format!("/webhook add {url}"));
    assert!(
        paused.contains("paused, called for mentions, private, mode thin")
            && paused.contains("`/webhook resume` verifies it again"),
        "{paused}"
    );
    // Bad arguments are the push_register refusals, and the usage error.
    assert!(command_error(&mut owner, "/webhook add not-a-url")
        .1
        .contains("url"));
    assert_eq!(
        command_error(&mut owner, &format!("/webhook add {url} badge")).1,
        "triggers does not select a trigger that this server supports for webhooks"
    );
    assert!(command_error(
        &mut owner,
        &format!("/webhook add {url} thin mentions extra")
    )
    .1
    .starts_with("Usage: "));
}

#[test]
fn refuses_webhook_add_to_guests_and_bots_and_holds_an_owner_to_the_bots_caps_and_rate() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let mut guest = dial_test_client(&server);
    assert_eq!(
        command_error(&mut guest, "/webhook add https://bot.example/guest").0,
        CODE_DENIED
    );
    let mut owner = account(&server);
    let token = token_in(&private_reply(&mut owner, "/invite-bot"));
    let mut bot = bot_connection(&server, &token);
    assert_eq!(
        command_error(&mut bot, "/webhook add https://bot.example/bot"),
        (CODE_DENIED, "Bots can't use /webhook".into())
    );
    let bot_id = bot.user_id.clone();
    drop(bot);
    // At most PER_USER for the bot: the next url is refused, as
    // push_register's would be.
    for i in 0..limits::PER_USER {
        private_reply(
            &mut owner,
            &format!("/webhook add {}", receiver.at(&format!("/grind/{i}"))),
        );
    }
    assert_eq!(
        command_error(
            &mut owner,
            &format!("/webhook add {}", receiver.at("/grind/over"))
        )
        .0,
        CODE_DENIED
    );
    assert_eq!(
        server.app.lock().hooks.of_user(&bot_id).len(),
        limits::PER_USER
    );
    // Adding again, refused or not, spends the bot's registrations a
    // minute, shared with its push_register.
    let again = format!("/webhook add {}", receiver.at("/grind/0"));
    let limited = (0..12).find_map(|_| {
        let id = owner.next_id("again");
        let frame = reply(
            &mut owner,
            "command",
            &id,
            obj! {"room_id" => "general", "body" => obj! {"text" => again.as_str()}},
        );
        let error = frame.get("error")?.as_object()?.clone();
        error.get("data")?.as_object()?.get("retry_after")?;
        Some(error)
    });
    assert_eq!(
        limited.expect("limited")["message"],
        Json::from("Push registrations limited")
    );
}

#[test]
fn offers_webhook_only_while_webhooks_are_on() {
    let on = new_test_server(webhook_config());
    let mut owner = account(&on);
    assert!(private_reply(&mut owner, "/help").contains("/webhook add"));
    let mut config = webhook_config();
    config.disable_push = true;
    let off = new_test_server(config);
    let mut owner = account(&off);
    assert!(!private_reply(&mut owner, "/help").contains("/webhook"));
    assert_eq!(
        command_error(&mut owner, "/webhook").1,
        "Unknown command /webhook; try /help"
    );
}

/// With webhooks off, /webhook is unknown before any other refusal, as
/// Cloudflare's lookup makes a command not `available`: to a guest, a bot,
/// and an account sending a live text embed.
#[test]
fn an_unavailable_webhook_is_unknown_before_audience_and_embed_refusals() {
    let mut config = webhook_config();
    config.disable_push = true;
    let server = new_test_server(config);
    let unknown = (
        CODE_INVALID_PARAMS,
        "Unknown command /webhook; try /help".to_owned(),
    );
    let mut guest = dial_test_client(&server);
    assert_eq!(command_error(&mut guest, "/webhook"), unknown);
    let mut owner = account(&server);
    let token = token_in(&private_reply(&mut owner, "/invite-bot"));
    let mut bot = bot_connection(&server, &token);
    assert_eq!(command_error(&mut bot, "/webhook"), unknown);
    let id = owner.next_id("embed");
    let error = reply(
        &mut owner,
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {"text" => "/webhook", "embeds" => vec![Json::from(obj! {"kind" => "terminal"})]}},
    )["error"]
        .clone();
    assert_eq!(
        error,
        Json::from(obj! {"code" => unknown.0, "message" => unknown.1.as_str()})
    );
}

#[test]
fn shows_reaction_filters_and_keeps_them_on_add_while_the_trigger_reactions_stays() {
    let mut s = setup(
        "/refilter",
        obj! {"triggers" => strings(&["reactions"]), "ext" => obj! {"push_filters" => obj! {"reactions" => obj! {"emojis" => strings(&["🐛", "❤"]), "all_public_rooms" => true}}}},
    );
    let shown = private_reply(&mut s.owner, "/webhook");
    assert!(
        shown.contains(
            "called for reactions (reactions only for 🐛 ❤️, in every public room), mode full"
        ),
        "{shown}"
    );
    let hook = |s: &super::webhook_calls_test::Setup| {
        s.server.app.lock().hooks.map[&push_key(&s.bot_id, &s.url)].clone()
    };
    private_reply(&mut s.owner, &format!("/webhook add {}", s.url));
    assert!(hook(&s).filters.is_some());
    private_reply(
        &mut s.owner,
        &format!("/webhook add {} mentions,reactions thin", s.url),
    );
    let more = hook(&s);
    assert!(more.filters.is_some() && more.mode.name() == "thin");
    assert_eq!(
        crate::server::webhooks::webhook_trigger_names(more.triggers),
        ["mentions", "reactions"]
    );
    private_reply(&mut s.owner, &format!("/webhook add {} mentions", s.url));
    assert!(hook(&s).filters.is_none());
}

#[test]
fn leaves_alone_a_bot_named_after_the_owner_that_the_owner_does_not_own() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let mut owner = account(&server);
    // An account that took the name before the prefix was reserved.
    let squatter = format!("bot_{}", owner.user_id);
    {
        let mut st = server.app.lock();
        let mut u = st.new_user_locked(&squatter, "Not yours");
        u.invited = true;
        u.roles.push(crate::server::bots::BOT_ROLE.to_owned());
        st.users.insert(squatter.clone(), u);
    }
    let path = "/theirs";
    let url = receiver.at(path);
    {
        let mut st = server.app.lock();
        let params = encode_json(&obj! {"url" => url.as_str()})
            .and_then(|raw| decode_non_null::<Params>(&raw))
            .unwrap();
        let (hook, _) = st
            .register_webhook_locked(&squatter, &params, "ws://test/ws")
            .unwrap();
        st.update_webhook_locked(&hook.endpoint_id, &[], |h| {
            h.state = crate::server::webhooks::HookState::On;
        });
    }
    assert!(private_reply(&mut owner, "/webhook").contains("has no webhook"));
    private_reply(&mut owner, "/webhook pause");
    private_reply(&mut owner, "/webhook remove");
    assert_eq!(
        command_error(
            &mut owner,
            &format!("/webhook add {}", receiver.at("/mine"))
        )
        .1,
        "You do not have a bot yet. Use /invite-bot to create a bot account"
    );
    let st = server.app.lock();
    let hooks = st.hooks.of_user(&squatter);
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].url, url);
    assert_eq!(hooks[0].state.name(), "on");
}

/// Cloudflare's webhookCommand acts on `bot_<owner>` only: a named bot of
/// a mod's is not it, however the bots sort.
#[test]
fn acts_on_the_senders_own_bot_and_never_on_a_named_one() {
    let server = new_test_server(webhook_config());
    let receiver = new_receiver();
    let mut owner = account(&server);
    grant_role(&server, &owner.user_id, "mod");
    owner.drain();
    // Sorts before bot_<owner>.
    private_reply(&mut owner, "/invite-bot bot_0named");
    let url = receiver.at("/named");
    assert_eq!(
        command_error(&mut owner, &format!("/webhook add {url}")),
        (
            CODE_INVALID_PARAMS,
            "You do not have a bot yet. Use /invite-bot to create a bot account".into()
        )
    );
    assert!(server.app.lock().hooks.of_user("bot_0named").is_empty());
    private_reply(&mut owner, "/invite-bot");
    let own = format!("bot_{}", owner.user_id);
    let added = private_reply(&mut owner, &format!("/webhook add {url}"));
    assert!(added.contains(&format!("(`{own}`)")), "{added}");
    let st = server.app.lock();
    assert_eq!(st.hooks.of_user(&own).len(), 1);
    assert!(st.hooks.of_user("bot_0named").is_empty());
}

#[test]
fn leaves_alone_the_webhooks_of_a_bot_named_after_the_sender_that_another_owns() {
    let mut s = setup("/others", obj! {});
    let other = account(&s.server);
    s.server.app.lock().users.get_mut(&s.bot_id).unwrap().owner = Some(other.user_id.clone());
    assert!(private_reply(&mut s.owner, "/webhook").contains("has no webhook"));
    private_reply(&mut s.owner, "/webhook pause");
    assert_eq!(s.state().0, "on");
    private_reply(&mut s.owner, "/webhook remove");
    assert_eq!(s.state().0, "on");
}
