//! `ext:command_list` (extensions/ext_command_list.md), and the command
//! names and required room_id it brings, ported from
//! apron-server-cloudflare's tests of its #112.

use super::flood_test::close_code;
use super::helpers::*;
use crate::obj;
use crate::server::config::Config;
use crate::server::limits::Limits;
use crate::server::protocol::*;
use crate::server::toggles::Feature;
use crate::ws;

/// A connection's ext:command_list entries, skipping notifications.
fn list(c: &mut TestClient) -> Vec<Object> {
    let id = c.next_id("list");
    reply(c, "ext:command_list", &id, Object::new())["result"]
        .as_object()
        .unwrap()["commands"]
        .as_list()
        .iter()
        .map(|entry| entry.as_object().unwrap().clone())
        .collect()
}

fn names(entries: &[Object]) -> Vec<String> {
    entries
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_owned())
        .collect()
}

/// A form as /help writes it: its name, then its hint.
fn usage(entry: &Object) -> String {
    let name = entry["name"].as_str().unwrap();
    match entry.get("hint").and_then(Json::as_str) {
        Some(hint) => format!("{name} {hint}"),
        None => name.to_owned(),
    }
}

/// /help's lines as (usage, description), its escapes undone.
fn helped(c: &mut TestClient) -> Vec<(String, String)> {
    private_reply(c, "/help")
        .lines()
        .map(|line| {
            let rest = line.strip_prefix("- `/").unwrap();
            let (usage, description) = rest.split_once("`: ").unwrap();
            let description = description.trim_end_matches(" (admin-only)");
            let mut plain = String::new();
            let mut chars = description.chars();
            while let Some(ch) = chars.next() {
                plain.push(if ch == '\\' {
                    chars.next().unwrap()
                } else {
                    ch
                });
            }
            (usage.to_owned(), plain)
        })
        .collect()
}

fn entry(name: &str, group: &str, description: &str) -> Object {
    obj! {"name" => name, "group" => group, "description" => description}
}

#[test]
fn test_command_list_lists_as_data_what_help_lists_after_auth() {
    let server = new_test_server(default_config());
    let (mut c, _) = dial_raw(&server);
    // Like `command`, it needs a user.
    c.expect_error("ext:command_list", "early", Object::new(), CODE_DENIED);
    guest_auth(&mut c);
    c.drain();
    // A request sent without an id is ignored (§1.1).
    c.write(&obj! {"method" => "ext:command_list", "params" => Object::new()});
    c.expect_quiet();
    let listed = list(&mut c);
    let mut append = entry(
        "embed-append",
        "all",
        "Get a link to stream text into a message in this room, such as an LLM's reply, after the opening <markdown>; the message appears when the stream starts",
    );
    append.insert("hint".into(), "[<markdown>]".into());
    append.insert("uses".into(), strings(&["room_id", "reply_to"]));
    append.insert("requires".into(), strings(&["room_id"]));
    let mut terminal = entry(
        "embed-terminal",
        "all",
        "Get a link to stream a terminal (80×40) into this room, such as a build; the message appears when the stream starts",
    );
    terminal.insert("hint".into(), "[<title>]".into());
    terminal.insert("uses".into(), strings(&["room_id", "reply_to"]));
    terminal.insert("requires".into(), strings(&["room_id"]));
    assert_eq!(
        listed,
        vec![
            append,
            terminal,
            entry("help", "all", "List the commands that you can use")
        ]
    );
    // The same forms, in the same order, as /help, whose descriptions are
    // escaped CommonMark.
    let want: Vec<(String, String)> = listed
        .iter()
        .map(|e| (usage(e), e["description"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(helped(&mut c), want);
    assert!(private_reply(&mut c, "/help").contains("after the opening \\<markdown\\>;"));
}

#[test]
fn test_command_list_lists_each_form_the_user_may_run() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut alice = account(&server);
    let all = list(&mut admin);
    let usages: Vec<String> = all.iter().map(usage).collect();
    let help: Vec<String> = helped(&mut admin).into_iter().map(|(u, _)| u).collect();
    assert_eq!(usages, help);
    let mut sorted = names(&all);
    sorted.sort();
    assert_eq!(
        names(&all),
        sorted,
        "sorted by name, a name that starts another first"
    );
    for form in &all {
        assert!(
            form.keys().all(
                |k| ["name", "group", "description", "hint", "uses", "requires"]
                    .contains(&k.as_str())
            ),
            "{form:?}"
        );
        let uses = form.get("uses").map(Json::as_list).unwrap_or(&[]);
        for field in form.get("requires").map(Json::as_list).unwrap_or(&[]) {
            assert!(uses.contains(field), "{form:?} requires what it uses");
        }
    }
    let by_name = |name: &str| {
        all.iter()
            .find(|e| e["name"] == Json::from(name))
            .cloned()
            .unwrap_or_else(|| panic!("no {name} in {all:?}"))
    };
    let mut kick = entry("kick", "admin", "Remove a user from this room");
    kick.insert("hint".into(), "@user".into());
    kick.insert("uses".into(), strings(&["room_id"]));
    kick.insert("requires".into(), strings(&["room_id"]));
    assert_eq!(by_name("kick"), kick);
    let mut dormant = entry(
        "users dormant",
        "admin",
        "List this room's dormant members (inactive for DORMANT_ACCOUNT_DAYS), longest dormant first, at most 500: how long, when last seen, and how each signs in",
    );
    dormant.insert("uses".into(), strings(&["room_id"]));
    dormant.insert("requires".into(), strings(&["room_id"]));
    assert_eq!(by_name("users dormant"), dormant);
    let mut online = entry(
        "users online",
        "admin",
        "List this room's members connected now, at most 500: each connection's client, origin, sign-in and age",
    );
    online.insert("uses".into(), strings(&["room_id"]));
    online.insert("requires".into(), strings(&["room_id"]));
    assert_eq!(by_name("users online"), online);
    let mut granted = entry("admin", "admin", "Make a registered user an admin");
    granted.insert("hint".into(), "@user".into());
    assert_eq!(by_name("admin"), granted);
    let mut removed = entry("admin remove", "admin", "Make a user no longer an admin");
    removed.insert("hint".into(), "@user".into());
    assert_eq!(by_name("admin remove"), removed);
    let mut emoji_add = entry(
        "emoji add",
        "role",
        "Add a custom emoji, or replace its image, from one attached image",
    );
    emoji_add.insert("hint".into(), ":<name>:".into());
    emoji_add.insert("uses".into(), strings(&["body.embeds"]));
    emoji_add.insert("requires".into(), strings(&["body.embeds"]));
    assert_eq!(by_name("emoji add"), emoji_add);
    let mut avatar = entry(
        "avatar",
        "member",
        "Set your avatar from one attached image",
    );
    avatar.insert("uses".into(), strings(&["body.embeds"]));
    avatar.insert("requires".into(), strings(&["body.embeds"]));
    assert_eq!(by_name("avatar"), avatar);
    assert_eq!(
        by_name("server"),
        entry(
            "server",
            "admin",
            "Show this server's title, description, and avatar"
        )
    );
    // Without an image, /server avatar clears it: it uses one, and requires
    // none.
    let server_avatar = by_name("server avatar");
    assert!(
        server_avatar["uses"] == strings(&["body.embeds"])
            && !server_avatar.contains_key("requires"),
        "{server_avatar:?}"
    );
    assert_eq!(
        by_name("toggle")["hint"],
        Json::from("activity|uploads|presence|addmember|livetext")
    );
    assert_eq!(by_name("server title")["hint"], Json::from("[<text>]"));
    // The admin user holds no passkey and no device tokens; /passkeys,
    // deprecated, is offered to no one.
    let names_all = names(&all);
    assert!(
        !names_all
            .iter()
            .any(|n| n.starts_with("passkeys") || n.starts_with("logins")),
        "{names_all:?}"
    );
    assert_eq!(
        names_all
            .iter()
            .filter(|n| n.starts_with("invite-device"))
            .collect::<Vec<_>>(),
        ["invite-device list"]
    );
    // The user-target commands read the user from the text alone.
    for name in [
        "admin",
        "invite-reset",
        "invite-token",
        "purge",
        "rename",
        "role",
    ] {
        assert!(!by_name(name).contains_key("uses"), "{name}");
    }
    // A command's forms share its group.
    for (name, group) in [
        ("help", "all"),
        ("embed-append", "all"),
        ("avatar", "member"),
        ("invite-bot", "member"),
        ("invite-device list", "member"),
        ("emoji remove", "role"),
        ("toggle", "admin"),
    ] {
        assert_eq!(by_name(name)["group"], Json::from(group), "{name}");
    }

    // A registered user gets their own, and none of the admins'.
    let own = list(&mut alice);
    let usages: Vec<String> = own.iter().map(usage).collect();
    let help: Vec<String> = helped(&mut alice).into_iter().map(|(u, _)| u).collect();
    assert_eq!(usages, help);
    assert_eq!(
        names(&own),
        [
            "avatar",
            "avatar override",
            "embed-append",
            "embed-terminal",
            "help",
            "invite-bot",
            "invite-device add",
            "invite-device list",
            "invite-device remove",
            "logins list",
            "logins remove",
            "webhook",
            "webhook add",
            "webhook pause",
            "webhook remove",
            "webhook resume"
        ]
    );
    let mut remove = entry(
        "logins remove",
        "member",
        "Remove one of your passkeys, but not the last",
    );
    remove.insert("hint".into(), "<n>".into());
    assert_eq!(
        own.iter()
            .find(|e| e["name"] == Json::from("logins remove")),
        Some(&remove)
    );
    // It changes with the user's roles: /emoji for a friend.
    grant_role(&server, &alice.user_id.clone(), "friend");
    let befriended = names(&list(&mut alice));
    assert!(
        befriended.contains(&"emoji add".to_owned())
            && befriended.contains(&"emoji remove".to_owned()),
        "{befriended:?}"
    );
}

#[test]
fn test_command_list_follows_who_may_run_each_command() {
    let server = new_test_server(Config {
        guest_posting: false,
        ..admin_config()
    });
    let mut owner = account(&server);
    let token = token_in(&private_reply(&mut owner, "/invite-bot"));
    let (mut bot, _) = dial_raw(&server);
    assert!(token_auth(&mut bot, &token).contains_key("result"));
    bot.drain();
    let bot_id = bot_user_id(&server, &token);
    let bots = ["avatar", "embed-append", "embed-terminal", "help"];
    assert_eq!(names(&list(&mut bot)), bots);
    // Even with a role that may use /emoji: a bot is no account.
    grant_role(&server, &bot_id, "mod");
    assert_eq!(names(&list(&mut bot)), bots);

    let mut moderator = account(&server);
    grant_role(&server, &moderator.user_id.clone(), "mod");
    assert_eq!(
        names(&list(&mut moderator)),
        [
            "avatar",
            "avatar override",
            "embed-append",
            "embed-terminal",
            "emoji add",
            "emoji remove",
            "help",
            "invite-bot",
            "invite-device add",
            "invite-device list",
            "invite-device remove",
            "logins list",
            "logins remove",
            "webhook",
            "webhook add",
            "webhook pause",
            "webhook remove",
            "webhook resume"
        ]
    );

    // A guest who may only read: /help alone, and told it only reads, with
    // room_id or without.
    let mut guest = dial_test_client(&server);
    assert_eq!(names(&list(&mut guest)), ["help"]);
    for params in [
        obj! {"room_id" => "general", "body" => obj! {"text" => "/embed-terminal build"}},
        obj! {"body" => obj! {"text" => "/embed-terminal build"}},
    ] {
        let id = guest.next_id("terminal");
        let frame = reply(&mut guest, "command", &id, params);
        let error = frame["error"].as_object().unwrap();
        assert!(
            error["code"] == Json::from(CODE_DENIED)
                && error["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("Guests can only read"),
            "{frame:?}"
        );
    }
}

/// The bot that `token` signs in as.
fn bot_user_id(server: &TestServer, token: &str) -> String {
    let key = rust_stdlib_crypto::sha256::sum256(token.as_bytes());
    let st = server.app.lock();
    st.clients
        .values()
        .find(|conn| conn.token == key)
        .and_then(|conn| conn.user.clone())
        .expect("the bot's connection")
}

#[test]
fn test_command_names_match_exactly() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let alice = account(&server);
    let alice_id = alice.user_id.clone();
    for (text, name) in [
        (format!("/KICK {alice_id}"), "KICK"),
        (format!("/Kick @{alice_id}"), "Kick"),
        ("/Help".to_owned(), "Help"),
    ] {
        assert_eq!(
            command_error(&mut admin, &text),
            (
                CODE_INVALID_PARAMS,
                format!("Unknown command /{name}; try /help")
            ),
            "{text}"
        );
    }
    // A form's words too: `/server Title` names no form, and changes
    // nothing.
    let (code, message) = command_error(&mut admin, "/server Title Mine");
    assert!(
        code == CODE_INVALID_PARAMS && message.starts_with("Usage: /server, "),
        "{message}"
    );
    assert_eq!(
        private_reply(&mut admin, &format!("/kick {alice_id}")),
        format!("Removed `{alice_id}` from this room.")
    );
}

#[test]
fn test_a_command_that_requires_room_id_is_refused_without_one() {
    let server = new_test_server(Config {
        limits: Limits {
            policy_violations: 3,
            ..Limits::unlimited()
        },
        ..admin_config()
    });
    let mut admin = admin(&server);
    let mut alice = account(&server);
    let alice_id = alice.user_id.clone();
    alice.drain();
    // Each is an error to show, not a policy violation: three would close.
    for _ in 0..2 {
        for (text, name) in [
            (format!("/kick {alice_id}"), "kick"),
            ("/users dormant".to_owned(), "users dormant"),
            ("/users online now".to_owned(), "users online"),
            ("/embed-terminal build".to_owned(), "embed-terminal"),
            ("/embed-append Hi".to_owned(), "embed-append"),
        ] {
            let id = admin.next_id("no-room");
            let frame = reply(
                &mut admin,
                "command",
                &id,
                obj! {"body" => obj! {"text" => text.as_str()}},
            );
            assert_eq!(
                frame["error"],
                Json::from(obj! {
                    "code" => CODE_INVALID_PARAMS,
                    "message" => format!("Send /{name} from a room, with its room_id"),
                }),
                "{text}"
            );
        }
    }
    // Nothing ran: alice is still in general.
    alice.expect_quiet();
    // Without room_id too, /kick is first refused for who sends it.
    let id = alice.next_id("kick");
    let frame = reply(
        &mut alice,
        "command",
        &id,
        obj! {"body" => obj! {"text" => "/kick admin"}},
    );
    assert_eq!(
        frame["error"].as_object().unwrap()["message"],
        Json::from("Only an admin can use /kick")
    );
    assert_eq!(
        private_reply(&mut admin, &format!("/kick {alice_id}")),
        format!("Removed `{alice_id}` from this room.")
    );
    // Commands that do not require it still default to general.
    let id = admin.next_id("help");
    let (_, result) = admin.request("command", &id, obj! {"body" => obj! {"text" => "/help"}});
    assert!(result.is_empty());
    // Other invalid_params still count.
    admin.write_raw(r#"{"method":"history","id":"h1","params":{"limit":"x"}}"#);
    admin.write_raw(r#"{"method":"history","id":"h2","params":{"limit":"x"}}"#);
    assert_eq!(admin.drain().len(), 2);
    admin.write_raw(r#"{"method":"history","id":"h3","params":{"limit":"x"}}"#);
    assert_eq!(close_code(&admin), ws::STATUS_POLICY_VIOLATION);
}

#[test]
fn test_command_list_leaves_out_what_toggles_turned_off() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut moderator = account(&server);
    grant_role(&server, &moderator.user_id.clone(), "mod");
    let offered = [
        "avatar",
        "embed-append",
        "embed-terminal",
        "emoji add",
        "emoji remove",
    ];
    let shown = |c: &mut TestClient| -> Vec<String> {
        names(&list(c))
            .into_iter()
            .filter(|n| offered.contains(&n.as_str()))
            .collect()
    };
    assert_eq!(shown(&mut moderator), offered);
    private_reply(&mut admin, "/toggle uploads");
    // /emoji add is refused while uploads are off; a removal still works.
    assert_eq!(
        shown(&mut moderator),
        ["embed-append", "embed-terminal", "emoji remove"]
    );
    let help = private_reply(&mut moderator, "/help");
    assert!(
        !help.contains("/emoji add") && help.contains("/emoji remove"),
        "{help}"
    );
    private_reply(&mut admin, "/toggle livetext");
    assert_eq!(shown(&mut moderator), ["emoji remove"]);
    private_reply(&mut admin, "/toggle uploads");
    private_reply(&mut admin, "/toggle livetext");
    assert_eq!(shown(&mut moderator), offered);
}

/// Each refusal in Cloudflare's dispatchCommand order, where two could
/// hold at once: an unknown command before a live text embed, a command
/// the sender may not use before one, a live text embed before the
/// room_id a form requires, and a command whose feature is off is unknown,
/// before who may use it.
#[test]
fn test_command_refusals_in_cloudflares_order() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut alice = account(&server);
    let (mut guest, _) = dial_raw(&server);
    guest_auth(&mut guest);
    let embed = || vec![Json::from(obj! {"kind" => "terminal"})];
    let refused = |c: &mut TestClient, params: Object| -> Json {
        let id = c.next_id("order");
        reply(c, "command", &id, params)["error"].clone()
    };
    let error = |code: i64, message: &str| Json::from(obj! {"code" => code, "message" => message});
    let live =
        "Terminal and append embeds go in a message (or use /embed-terminal or /embed-append)";
    assert_eq!(
        refused(
            &mut alice,
            obj! {"room_id" => "general", "body" => obj! {"text" => "/nope", "embeds" => embed()}}
        ),
        error(CODE_INVALID_PARAMS, "Unknown command /nope; try /help")
    );
    assert_eq!(
        refused(
            &mut alice,
            obj! {"room_id" => "general", "body" => obj! {"text" => "/kick @admin", "embeds" => embed()}}
        ),
        error(CODE_DENIED, "Only an admin can use /kick")
    );
    assert_eq!(
        refused(
            &mut guest,
            obj! {"room_id" => "general", "body" => obj! {"text" => "/invite-bot", "embeds" => embed()}}
        ),
        error(CODE_DENIED, "Sign in or register to use /invite-bot")
    );
    // Live text's own commands take no live text embed either.
    assert_eq!(
        refused(
            &mut alice,
            obj! {"room_id" => "general", "body" => obj! {"text" => "/embed-terminal build", "embeds" => embed()}}
        ),
        error(CODE_INVALID_PARAMS, live)
    );
    assert_eq!(
        refused(
            &mut alice,
            obj! {"room_id" => "general", "body" => obj! {"text" => "/embed-append", "embeds" => vec![Json::from(obj! {"kind" => "append"})]}}
        ),
        error(CODE_INVALID_PARAMS, live)
    );
    // Without the room_id /kick requires, the embed is refused first.
    assert_eq!(
        refused(
            &mut admin,
            obj! {"body" => obj! {"text" => "/kick @guest_1", "embeds" => embed()}}
        ),
        error(CODE_INVALID_PARAMS, live)
    );
    // A command whose feature is off is unknown, to anyone.
    private_reply(&mut admin, "/toggle uploads");
    assert_eq!(
        refused(&mut guest, obj! {"body" => obj! {"text" => "/avatar"}}),
        error(CODE_INVALID_PARAMS, "Unknown command /avatar; try /help")
    );
}

/// A command request is read as Cloudflare's handleCommand reads it: its
/// room_id, its body, and body.text, then the room. The rest of a
/// message's fields are each command's own, so they refuse nothing before
/// the command is looked up, and /help ignores them.
#[test]
fn test_command_reads_only_what_cloudflares_handlecommand_reads() {
    let server = admin_test_server();
    let mut alice = account(&server);
    let mut send = |params: Object| -> Object {
        let id = alice.next_id("read");
        reply(&mut alice, "command", &id, params)
    };
    let error = |code: i64, message: &str| Json::from(obj! {"code" => code, "message" => message});
    let cases = [
        (obj! {}, "body must be an object"),
        (obj! {"body" => Json::Null}, "body must be an object"),
        (
            obj! {"body" => obj! {"text" => 7i64}},
            "text must be a string",
        ),
        (
            obj! {"room_id" => 7i64, "body" => obj! {"text" => "/help"}},
            "room_id must be a string",
        ),
        (
            obj! {"room_id" => "missing", "body" => obj! {"text" => "/help"}},
            "Unknown room",
        ),
        (
            obj! {"room_id" => "", "body" => obj! {"text" => "/help"}},
            "Unknown room",
        ),
        (
            obj! {"body" => obj! {"text" => "/nope"}, "reply_to" => obj! {"message_id" => "999"}},
            "Unknown command /nope; try /help",
        ),
        (
            obj! {"body" => obj! {"text" => "/nope", "mentions" => "x", "format" => "rich"}, "ext" => 7i64},
            "Unknown command /nope; try /help",
        ),
    ];
    for (params, message) in cases {
        assert_eq!(
            send(params.clone())["error"],
            error(CODE_INVALID_PARAMS, message),
            "{params:?}"
        );
    }
    let long = format!("/nope {}", "x".repeat(16 << 10));
    assert_eq!(
        send(obj! {"body" => obj! {"text" => long.as_str()}})["error"]
            .as_object()
            .unwrap()["code"],
        Json::from(CODE_INVALID_PARAMS)
    );
    let helped = send(obj! {
        "body" => obj! {"text" => "/help", "mentions" => "x", "embeds" => "x", "format" => "rich"},
        "reply_to" => "x",
        "ext" => 7i64,
    });
    assert_eq!(helped["result"], Json::from(Object::new()), "{helped:?}");
}

/// A user_id that names no one is refused in Cloudflare's words for each
/// command, the whole message cut to 200 UTF-16 code units: here `a` and
/// 99 of the 100 emoji, as the 100th would end at unit 201.
#[test]
fn test_unknown_user_errors_in_cloudflares_words_and_cut() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let alice = account(&server);
    let long = format!("a{}", "😀".repeat(100));
    let cut = format!("a{}", "😀".repeat(99));
    for (text, message) in [
        (
            "/purge nobody_1".to_owned(),
            "nobody_1 is not a user here".to_owned(),
        ),
        (
            "/invite-reset nobody_1".to_owned(),
            "nobody_1 is not a user here".to_owned(),
        ),
        (
            "/rename nobody_1 somebody".to_owned(),
            "nobody_1 is not a registered user".to_owned(),
        ),
        (
            format!("/merge-accounts nobody_1 {}", alice.user_id),
            "nobody_1 is not a registered user".to_owned(),
        ),
        (
            format!("/merge-accounts {} nobody_1", alice.user_id),
            "nobody_1 is not a registered user".to_owned(),
        ),
        (format!("/purge {long}"), cut.clone()),
        (format!("/invite-reset {long}"), cut.clone()),
        (format!("/rename {long} somebody"), cut.clone()),
        (
            format!("/merge-accounts {long} {}", alice.user_id),
            cut.clone(),
        ),
    ] {
        assert_eq!(
            command_error(&mut admin, &text),
            (CODE_INVALID_PARAMS, message),
            "{text}"
        );
    }
}

/// `/avatar override`'s unknown user and `/kick`'s user not in the room
/// are cut to 200 UTF-16 code units, as Cloudflare cuts them.
#[test]
fn test_avatar_and_kick_user_errors_are_cut_at_200_utf16_units() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let long = format!("a{}", "😀".repeat(100));
    let id = admin.next_id("avatar");
    let error = reply(
        &mut admin,
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {
            "text" => format!("/avatar override {long}"),
            "embeds" => vec![Json::from(obj! {"kind" => "upload"})],
        }},
    )["error"]
        .clone();
    assert_eq!(
        error,
        Json::from(
            obj! {"code" => CODE_INVALID_PARAMS, "message" => format!("Unknown user a{}", "😀".repeat(93))}
        )
    );
    let id = admin.next_id("kick");
    let error = reply(
        &mut admin,
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {"text" => format!("/kick {long}")}},
    )["error"]
        .clone();
    assert_eq!(
        error,
        Json::from(
            obj! {"code" => CODE_INVALID_PARAMS, "message" => format!("a{}", "😀".repeat(99))}
        )
    );
}

/// A command line is trimmed and split on JavaScript's whitespace, as
/// Cloudflare's `trim()` and `/\s+/` read it: U+FEFF is whitespace, and
/// U+0085 is not.
#[test]
fn test_command_lines_split_on_javascripts_whitespace() {
    let server = admin_test_server();
    let mut admin = admin(&server);
    let mut alice = account(&server);
    let id = alice.next_id("bom");
    let helped = reply(
        &mut alice,
        "command",
        &id,
        obj! {"body" => obj! {"text" => "\u{feff}/help\u{feff}"}},
    );
    assert_eq!(helped["result"], Json::from(Object::new()), "{helped:?}");
    for (as_admin, text, want) in [
        (
            false,
            "/kick\u{feff}@admin",
            (CODE_DENIED, "Only an admin can use /kick".to_owned()),
        ),
        (
            false,
            "/kick\u{85}@admin",
            (
                CODE_INVALID_PARAMS,
                "Unknown command /kick\u{85}@admin; try /help".to_owned(),
            ),
        ),
        (
            false,
            "/help\u{85}",
            (
                CODE_INVALID_PARAMS,
                "Unknown command /help\u{85}; try /help".to_owned(),
            ),
        ),
        (
            false,
            "\u{85}/help",
            (
                CODE_INVALID_PARAMS,
                "Commands start with /; try /help".to_owned(),
            ),
        ),
        (
            true,
            "/purge\u{feff}nobody_1\u{feff}",
            (
                CODE_INVALID_PARAMS,
                "nobody_1 is not a user here".to_owned(),
            ),
        ),
    ] {
        let c = if as_admin { &mut admin } else { &mut alice };
        assert_eq!(command_error(c, text), want, "{text:?}");
    }
    // Between arguments, and before the first, which a command may read whole.
    let (code, message) = command_error(&mut admin, "/purge\u{feff}a\u{feff}b");
    assert!(
        code == CODE_INVALID_PARAMS && message.starts_with("Usage: /purge"),
        "{message}"
    );
    private_reply(&mut admin, "/toggle\u{feff}\u{feff}activity");
    assert!(!server.app.lock().feature_on(Feature::Activity));
    private_reply(
        &mut admin,
        "/server\u{feff}title\u{feff}Kitchen\u{feff}\u{85}",
    );
    assert!(
        private_reply(&mut admin, "/server").contains("Kitchen\u{feff}\u{85}"),
        "the title as typed, trimmed of JavaScript's whitespace only"
    );
}

/// An unknown command's error is cut to 200 UTF-16 code units, as
/// Cloudflare's `message.slice(0, 200)` cuts it, with no ellipsis.
#[test]
fn test_unknown_command_error_is_cut_at_200_utf16_units() {
    let server = admin_test_server();
    let mut alice = account(&server);
    let message = |c: &mut TestClient, name: &str| -> String {
        let id = c.next_id("unknown");
        let text = format!("/{name}");
        let frame = reply(
            c,
            "command",
            &id,
            obj! {"body" => obj! {"text" => text.as_str()}},
        );
        assert_eq!(error_code(&frame), Some(CODE_INVALID_PARAMS), "{frame:?}");
        frame["error"].as_object().unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        message(&mut alice, &"x".repeat(300)),
        format!("Unknown command /{}", "x".repeat(183))
    );
    // A two-byte character is one unit; a character past U+FFFF two, and
    // one the cut would split is left out.
    assert_eq!(
        message(&mut alice, &"é".repeat(300)),
        format!("Unknown command /{}", "é".repeat(183))
    );
    assert_eq!(
        message(&mut alice, &"😀".repeat(100)),
        format!("Unknown command /{}", "😀".repeat(91))
    );
    // A short one is whole.
    assert_eq!(
        message(&mut alice, "nope"),
        "Unknown command /nope; try /help"
    );
}
