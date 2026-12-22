//! Refusals in apron-server-cloudflare's words: a request before auth,
//! an unknown room, a message's reply_to, and an upload title's whitespace.

use super::helpers::*;
use crate::obj;
use crate::server::protocol::*;

fn error(code: i64, message: &str) -> Json {
    Json::from(obj! {"code" => code, "message" => message})
}

/// A request before auth is `denied` in its handler's words, else
/// "Authenticate first", as Cloudflare's handlers and its dispatch's
/// fallthrough word it; the connection stays open, and `activity`, a
/// notification, is not answered.
#[test]
fn test_requests_before_auth_in_cloudflares_words() {
    let server = new_test_server(default_config());
    let (mut c, _) = dial_raw(&server);
    for (method, message) in [
        ("history", "Authenticate before loading history"),
        ("message", "Authenticate before posting"),
        ("reactions", "Authenticate before reacting"),
        ("room_set", "Authenticate before changing rooms"),
        ("room_join", "Authenticate before joining rooms"),
        ("room_leave", "Authenticate before leaving rooms"),
        ("room_list", "Authenticate before listing rooms"),
        ("me", "Authenticate first"),
        ("status", "Authenticate first"),
        ("push_register", "Authenticate first"),
        ("push_unregister", "Authenticate first"),
        ("command", "Authenticate first"),
        ("ext:command_list", "Authenticate first"),
        ("nope", "Authenticate first"),
    ] {
        let id = c.next_id("early");
        assert_eq!(
            reply(&mut c, method, &id, obj! {"room_id" => "general"})["error"],
            error(CODE_DENIED, message),
            "{method}"
        );
    }
    c.write(&obj! {"method" => "activity", "id" => "typing", "params" => obj! {"room_id" => "general", "typing" => true}});
    c.write_raw(r#"{"method":"ping"}"#);
    assert_eq!(c.read()["method"], Json::from("pong"));
    guest_auth(&mut c);
}

/// A room the sender can't see is "Unknown room", without its id, for
/// every method that names one.
#[test]
fn test_unknown_room_is_worded_as_cloudflare_words_it() {
    let server = new_test_server(default_config());
    let mut c = dial_test_client(&server);
    for (method, params) in [
        ("history", obj! {"room_id" => "nowhere"}),
        (
            "message",
            obj! {"room_id" => "nowhere", "body" => obj! {"text" => "hi"}},
        ),
        ("room_set", obj! {"room_id" => "nowhere", "title" => "x"}),
        ("room_join", obj! {"room_id" => "nowhere"}),
        ("room_leave", obj! {"room_id" => "nowhere"}),
        ("room_list", obj! {"room_id" => "nowhere"}),
        ("status", obj! {"room_id" => "nowhere", "mute" => true}),
        (
            "command",
            obj! {"room_id" => "nowhere", "body" => obj! {"text" => "/help"}},
        ),
    ] {
        let id = c.next_id("where");
        assert_eq!(
            reply(&mut c, method, &id, params)["error"],
            error(CODE_INVALID_PARAMS, "Unknown room"),
            "{method}"
        );
    }
}

/// A message's reply_to is checked as Cloudflare's messageReference checks
/// it, in its words: a bare reference with a non-empty string message_id
/// of at most 256 bytes, not the message itself, naming a message the
/// sender sees that a private room does not keep to itself.
#[test]
fn test_message_reply_to_in_cloudflares_words() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let (room, _) = save_room(&mut ada, "room", obj! {"private" => true});
    let (wider, _) = save_room(&mut ada, "wider", obj! {"private" => true});
    let (inside, _) = save(
        &mut ada,
        "inside",
        obj! {"room_id" => wider.as_str(), "body" => obj! {"text" => "inside"}},
    );
    let (mine, _) = save(&mut ada, "mine", obj! {"body" => obj! {"text" => "mine"}});
    ada.drain();
    let send = |ada: &mut TestClient, params: Object| -> Json {
        let id = ada.next_id("reply");
        let mut params = params;
        params.insert("body".into(), obj! {"text" => "re"}.into());
        reply(ada, "message", &id, params)["error"].clone()
    };
    let shape = "reply_to.message_id must be a non-empty string";
    for reply_to in [
        Json::from("1"),
        Json::Null,
        obj! {}.into(),
        obj! {"message_id" => ""}.into(),
        obj! {"message_id" => 5i64}.into(),
    ] {
        assert_eq!(
            send(&mut ada, obj! {"reply_to" => reply_to.clone()}),
            error(CODE_INVALID_PARAMS, shape),
            "{reply_to:?}"
        );
    }
    // 256 bytes is the bound, in UTF-8 bytes: 128 two-byte characters fit,
    // 129 do not, though they are fewer than 256 characters.
    let unknown_text = "reply_to refers to a message that is unknown or no longer kept";
    for id in ["9".repeat(256), "é".repeat(128)] {
        assert_eq!(
            send(
                &mut ada,
                obj! {"reply_to" => obj! {"message_id" => id.as_str()}}
            ),
            error(CODE_INVALID_PARAMS, unknown_text),
            "{id}"
        );
    }
    assert_eq!(
        send(
            &mut ada,
            obj! {"reply_to" => obj! {"message_id" => "é".repeat(129)}}
        ),
        error(CODE_TOO_LARGE, "reply_to.message_id is too large")
    );
    assert_eq!(
        send(
            &mut ada,
            obj! {"reply_to" => obj! {"message_id" => "9".repeat(257)}}
        ),
        error(CODE_TOO_LARGE, "reply_to.message_id is too large")
    );
    assert_eq!(
        send(
            &mut ada,
            obj! {"message_id" => mine.as_str(), "reply_to" => obj! {"message_id" => mine.as_str()}}
        ),
        error(
            CODE_INVALID_PARAMS,
            "reply_to cannot refer to the message itself"
        )
    );
    let unknown = "reply_to refers to a message that is unknown or no longer kept";
    for id in ["999", "abc"] {
        assert_eq!(
            send(&mut ada, obj! {"reply_to" => obj! {"message_id" => id}}),
            error(CODE_INVALID_PARAMS, unknown),
            "{id}"
        );
    }
    // Into a private room from another room, even one with the same members.
    let private = "reply_to refers to a message in a private room. Replies must be kept in the same private room";
    for from in ["general", room.as_str()] {
        assert_eq!(
            send(
                &mut ada,
                obj! {"room_id" => from, "reply_to" => obj! {"message_id" => inside.as_str()}}
            ),
            error(CODE_DENIED, private),
            "{from}"
        );
    }
    // Between a private room and its own thread, which Cloudflare's private
    // rooms do not have: a thread of a private room is private too, even
    // one created not private.
    let (thread, _) = save_room(
        &mut ada,
        "thread",
        obj! {"parent_room_id" => wider.as_str(), "private" => false},
    );
    let (threaded, _) = save(
        &mut ada,
        "threaded",
        obj! {"room_id" => thread.as_str(), "body" => obj! {"text" => "threaded"}},
    );
    ada.drain();
    let id = ada.next_id("into-thread");
    assert_eq!(
        reply(
            &mut ada,
            "message",
            &id,
            obj! {"room_id" => wider.as_str(), "body" => obj! {"text" => "re"}, "reply_to" => obj! {"message_id" => threaded.as_str()}},
        )["error"],
        error(CODE_DENIED, private)
    );
    let id = ada.next_id("same");
    let saved = reply(
        &mut ada,
        "message",
        &id,
        obj! {"room_id" => wider.as_str(), "body" => obj! {"text" => "re"}, "reply_to" => obj! {"message_id" => inside.as_str()}},
    );
    assert!(saved.contains_key("result"), "{saved:?}");
}

/// An `/embed-terminal` title is one line on JavaScript's whitespace, as
/// Cloudflare's uploadTitle and ogLine make it: U+FEFF is whitespace.
#[test]
fn test_terminal_title_collapses_javascripts_whitespace() {
    let server = new_test_server(default_config());
    let mut c = dial_test_client(&server);
    let id = c.next_id("live");
    let (_, result) = c.request(
        "command",
        &id,
        obj! {"room_id" => "general", "body" => obj! {"text" => "/embed-terminal \u{feff}make\u{feff}\u{feff}test"}},
    );
    let embed_id = result["embeds"].as_list()[0].as_object().unwrap()["embed_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(server.app.lock().embeds[&embed_id].title, "make test");
}

/// Replies and private threads, both ways: a private room's thread, even
/// one created not private, keeps
/// its messages from the room above it and the other way round, and an
/// explicitly private thread of a public room keeps its own, though it may
/// answer the public room.
#[test]
fn test_reply_to_and_private_threads_both_ways() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let private = "reply_to refers to a message in a private room. Replies must be kept in the same private room";
    let (room, _) = save_room(&mut ada, "room", obj! {"private" => true});
    let (thread, _) = save_room(
        &mut ada,
        "thread",
        obj! {"parent_room_id" => room.as_str(), "private" => false},
    );
    let (secret, _) = save_room(
        &mut ada,
        "secret",
        obj! {"parent_room_id" => "general", "private" => true},
    );
    let mut post = |room_id: &str, name: &str| -> String {
        save(
            &mut ada,
            name,
            obj! {"room_id" => room_id, "body" => obj! {"text" => name}},
        )
        .0
    };
    let (in_room, in_thread, in_secret, in_general) = (
        post(&room, "in-room"),
        post(&thread, "in-thread"),
        post(&secret, "in-secret"),
        post("general", "in-general"),
    );
    ada.drain();
    for (from, target, want) in [
        (&thread, &in_room, Some(private)),
        (&room, &in_thread, Some(private)),
        (&"general".to_owned(), &in_secret, Some(private)),
        (&secret, &in_general, None),
    ] {
        let id = ada.next_id("reply");
        let frame = reply(
            &mut ada,
            "message",
            &id,
            obj! {"room_id" => from.as_str(), "body" => obj! {"text" => "re"}, "reply_to" => obj! {"message_id" => target.as_str()}},
        );
        match want {
            Some(message) => assert_eq!(
                frame["error"],
                error(CODE_DENIED, message),
                "{from} to {target}"
            ),
            None => assert!(
                frame.contains_key("result"),
                "{from} to {target}: {frame:?}"
            ),
        }
    }
}

/// A reply stored under the earlier rule, between two private rooms with the
/// same members, is checked again when its message is saved with it once
/// the rooms' members differ, by a sender who sees the target. A sender who
/// left the target's room saves it as one whose target expired, and reads
/// the reply's id only, never the target, in history.
#[test]
fn test_a_stored_reply_into_another_private_room_is_checked_again() {
    let server = admin_test_server();
    let mut ada = account(&server);
    let mut bo = account(&server);
    ada.drain();
    let (p1, _) = save_room(&mut ada, "p1", obj! {"private" => true});
    let (p2, _) = save_room(&mut ada, "p2", obj! {"private" => true});
    {
        let mut st = server.app.lock();
        assert!(st.join_locked(&bo.user_id, &p1) && st.join_locked(&bo.user_id, &p2));
    }
    ada.drain();
    let (target, _) = save(
        &mut ada,
        "target",
        obj! {"room_id" => p2.as_str(), "body" => obj! {"text" => "for p2 only"}},
    );
    let (stored, _) = save(
        &mut ada,
        "stored",
        obj! {"room_id" => p1.as_str(), "body" => obj! {"text" => "re"}},
    );
    bo.drain();
    let (bos_kept, _) = save(
        &mut bo,
        "bo-kept",
        obj! {"room_id" => p1.as_str(), "body" => obj! {"text" => "re"}},
    );
    let (bos_expired, _) = save(
        &mut bo,
        "bo-expired",
        obj! {"room_id" => p1.as_str(), "body" => obj! {"text" => "re"}},
    );
    {
        let mut st = server.app.lock();
        for (message, reply_to) in [
            (&stored, target.as_str()),
            (&bos_kept, target.as_str()),
            (&bos_expired, "987654"),
        ] {
            let last = *st.messages[message].records.last().unwrap();
            st.records.get_mut(&last).unwrap().rewrite(|v| {
                v.insert("reply_to".into(), obj! {"message_id" => reply_to}.into());
            });
        }
        assert!(st.leave_locked(&bo.user_id, &p2));
    }
    ada.drain();
    bo.drain();
    let id = ada.next_id("again");
    assert_eq!(
        reply(
            &mut ada,
            "message",
            &id,
            obj! {"room_id" => p1.as_str(), "message_id" => stored.as_str(), "body" => obj! {"text" => "re, edited"}, "reply_to" => obj! {"message_id" => target.as_str()}},
        )["error"],
        error(
            CODE_DENIED,
            "reply_to refers to a message in a private room. Replies must be kept in the same private room"
        )
    );
    // Its sender, who no longer sees the target, keeps the reply as one whose
    // target expired is kept, so the answer cannot tell whether it is kept.
    for (message, reply_to) in [(&bos_kept, target.as_str()), (&bos_expired, "987654")] {
        let id = bo.next_id("unseen");
        let saved = reply(
            &mut bo,
            "message",
            &id,
            obj! {"room_id" => p1.as_str(), "message_id" => message.as_str(), "body" => obj! {"text" => "re, edited"}, "reply_to" => obj! {"message_id" => reply_to}},
        );
        assert!(saved.contains_key("result"), "{reply_to}: {saved:?}");
    }
    bo.drain();
    let id = bo.next_id("history");
    let page = bo.call("history", &id, obj! {"room_id" => p1.as_str()});
    let text = String::from_utf8_lossy(&encode_json(&page).unwrap()).into_owned();
    assert!(!text.contains("for p2 only"), "{text}");
    // Each message's latest snapshot keeps its own reply, bare.
    let messages = page["result"].as_object().unwrap()["messages"].as_list();
    for (message, reply_to) in [
        (&stored, target.as_str()),
        (&bos_kept, target.as_str()),
        (&bos_expired, "987654"),
    ] {
        let snapshot = messages
            .iter()
            .filter_map(Json::as_object)
            .rfind(|m| m["message_id"].as_str() == Some(message.as_str()))
            .unwrap_or_else(|| panic!("{message}: {text}"));
        assert_eq!(
            snapshot["reply_to"],
            Json::from(obj! {"message_id" => reply_to}),
            "{message}"
        );
    }
    for message in [&bos_kept, &bos_expired] {
        let snapshot = messages
            .iter()
            .filter_map(Json::as_object)
            .rfind(|m| m["message_id"].as_str() == Some(message.as_str()))
            .unwrap();
        assert_eq!(
            snapshot["body"].as_object().unwrap()["text"].as_str(),
            Some("re, edited")
        );
    }
}

/// A push request whose connection's sign-in was revoked before it resolved
/// its user is refused as Cloudflare's push handlers refuse one before auth.
#[test]
fn test_push_requests_on_a_signed_out_connection() {
    use crate::server::client::Client;
    use crate::server::limits::IpKey;
    use std::sync::Arc;
    let config = default_config();
    let server = new_test_server(config.clone());
    let (out, _rx) = std::sync::mpsc::sync_channel(8);
    let client = Arc::new(Client::detached(
        crate::ws::detached(),
        out,
        String::new(),
        IpKey::webhook("nobody"),
        &config,
    ));
    for method in ["push_register", "push_unregister"] {
        let raw = encode_json(&obj! {"method" => method, "id" => "late", "params" => obj! {"kind" => "webhook", "url" => "https://bot.example/x"}}).unwrap();
        let (req, _) = parse_request(&raw, &FrameLimits::default());
        let err = match method {
            "push_register" => server.app.register_push(&client, &req),
            _ => server.app.unregister_push(&client, &req),
        }
        .unwrap_err();
        assert_eq!(
            (err.code, err.message.as_str()),
            (CODE_DENIED, "Authenticate first"),
            "{method}"
        );
    }
}

/// A method this server does not serve is "Unsupported method", without
/// its name, as Cloudflare words it.
#[test]
fn test_unsupported_method_unnamed() {
    let server = new_test_server(default_config());
    let mut c = dial_test_client(&server);
    let id = c.next_id("nope");
    assert_eq!(
        reply(&mut c, "nope", &id, obj! {})["error"],
        error(CODE_UNSUPPORTED, "Unsupported method")
    );
}

/// A message request is checked in Cloudflare's order, each pair of
/// neighbours pinned by a request with both faults: the params' types and
/// the body's presence and shape (handleMessage), then the message saved,
/// who may save it, its room, a move out of a private room, `deleted`, the
/// reply, the body's content, and `ext` (commitMessage).
#[test]
fn test_message_checks_in_cloudflares_order() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let (private_room, _) = save_room(&mut ada, "private", obj! {"private" => true});
    let (in_private, _) = save(
        &mut ada,
        "in-private",
        obj! {"room_id" => private_room.as_str(), "body" => obj! {"text" => "kept"}},
    );
    let (mine, _) = save(&mut ada, "mine", obj! {"body" => obj! {"text" => "mine"}});
    ada.drain();
    let mut bob = dial_test_client(&server);
    let bad_reply = obj! {"message_id" => ""};
    let cases: Vec<(&str, bool, Object, i64, String)> = vec![
        (
            "room_id < message_id",
            false,
            obj! {"room_id" => 7i64, "message_id" => 7i64},
            CODE_INVALID_PARAMS,
            "room_id must be a string".into(),
        ),
        (
            "message_id < body",
            false,
            obj! {"message_id" => 7i64, "body" => "x"},
            CODE_INVALID_PARAMS,
            "message_id must be a string".into(),
        ),
        (
            "body presence < room",
            false,
            obj! {"room_id" => "nowhere"},
            CODE_INVALID_PARAMS,
            "New message needs a body".into(),
        ),
        (
            "body shape < message",
            false,
            obj! {"message_id" => "999", "body" => "x", "deleted" => true},
            CODE_INVALID_PARAMS,
            "body must be an object".into(),
        ),
        (
            "message < room",
            false,
            obj! {"message_id" => "999", "room_id" => "nowhere", "body" => obj! {"text" => "x"}},
            CODE_INVALID_PARAMS,
            "message_id refers to a message that is unknown or no longer kept".into(),
        ),
        (
            "who may save < room",
            true,
            obj! {"message_id" => mine.as_str(), "room_id" => "nowhere", "body" => obj! {"text" => "x"}},
            CODE_DENIED,
            "Only the original author may edit this message".into(),
        ),
        (
            "room < deleted",
            false,
            obj! {"room_id" => "nowhere", "body" => obj! {"text" => "x"}, "deleted" => "x"},
            CODE_INVALID_PARAMS,
            "Unknown room".into(),
        ),
        (
            "room < private move",
            false,
            obj! {"message_id" => in_private.as_str(), "room_id" => "nowhere", "body" => obj! {"text" => "x"}},
            CODE_INVALID_PARAMS,
            "Unknown room".into(),
        ),
        (
            "private move < deleted",
            false,
            obj! {"message_id" => in_private.as_str(), "room_id" => "general", "body" => obj! {"text" => "x"}, "deleted" => "x"},
            CODE_DENIED,
            "Messages cannot be moved into or out of a private room".into(),
        ),
        (
            "deleted < reply",
            false,
            obj! {"body" => obj! {"text" => "x"}, "deleted" => true, "reply_to" => bad_reply.clone()},
            CODE_INVALID_PARAMS,
            "New message cannot be deleted".into(),
        ),
        (
            "new body content < reply",
            false,
            obj! {"body" => obj! {"text" => "x", "format" => "rich"}, "reply_to" => bad_reply.clone()},
            CODE_INVALID_PARAMS,
            "body.format must be plain or markdown".into(),
        ),
        (
            "new body content < room",
            false,
            obj! {"room_id" => "nowhere", "body" => obj! {"format" => "rich"}},
            CODE_INVALID_PARAMS,
            "body.format must be plain or markdown".into(),
        ),
        (
            "room < empty new message",
            false,
            obj! {"room_id" => "nowhere", "body" => obj! {}},
            CODE_INVALID_PARAMS,
            "Unknown room".into(),
        ),
        (
            "empty new message < empty room_id",
            false,
            obj! {"room_id" => "", "body" => obj! {}},
            CODE_INVALID_PARAMS,
            "Unknown room".into(),
        ),
        (
            "empty new message < ext",
            false,
            obj! {"body" => obj! {"text" => ""}, "ext" => 7i64},
            CODE_INVALID_PARAMS,
            "New message needs text or embeds".into(),
        ),
        (
            "empty room_id < message",
            false,
            obj! {"room_id" => "", "message_id" => "999", "body" => obj! {"text" => "x"}},
            CODE_INVALID_PARAMS,
            "room_id must be a non-empty string".into(),
        ),
        (
            "message_id size < message",
            false,
            obj! {"message_id" => "1".repeat(257), "body" => obj! {"text" => "x"}},
            CODE_TOO_LARGE,
            "message_id is too large".into(),
        ),
        (
            "reply < edit body content",
            false,
            obj! {"message_id" => mine.as_str(), "body" => obj! {"text" => "x", "format" => "rich"}, "reply_to" => bad_reply.clone()},
            CODE_INVALID_PARAMS,
            "reply_to.message_id must be a non-empty string".into(),
        ),
        (
            "reply < edit body presence",
            false,
            obj! {"message_id" => mine.as_str(), "reply_to" => bad_reply.clone()},
            CODE_INVALID_PARAMS,
            "reply_to.message_id must be a non-empty string".into(),
        ),
        (
            "edit body presence",
            false,
            obj! {"message_id" => mine.as_str()},
            CODE_INVALID_PARAMS,
            "Message edit needs a body".into(),
        ),
        (
            "body content < ext",
            false,
            obj! {"body" => obj! {"text" => "x", "format" => "rich"}, "ext" => 7i64},
            CODE_INVALID_PARAMS,
            "body.format must be plain or markdown".into(),
        ),
        (
            "empty edit < ext",
            false,
            obj! {"message_id" => mine.as_str(), "body" => obj! {"text" => ""}, "ext" => 7i64},
            CODE_INVALID_PARAMS,
            "Message needs text or embeds".into(),
        ),
        (
            "embeds < mentions",
            false,
            obj! {"body" => obj! {"text" => "x", "embeds" => vec![Json::from(7i64)], "mentions" => 7i64}},
            CODE_INVALID_PARAMS,
            "body.embeds must be objects with a kind".into(),
        ),
        (
            "embed kind < mentions",
            false,
            obj! {"body" => obj! {"text" => "x", "embeds" => vec![Json::from(obj! {"kind" => ""})], "mentions" => 7i64}},
            CODE_INVALID_PARAMS,
            "body.embeds must be objects with a kind".into(),
        ),
        (
            "embed count < mentions",
            false,
            obj! {"body" => obj! {"text" => "x", "embeds" => vec![Json::from(obj! {"kind" => "file"}); 33], "mentions" => 7i64}},
            CODE_DENIED,
            "Messages have at most 32 embeds".into(),
        ),
    ];
    for (pair, as_bob, params, code, message) in cases {
        let c = if as_bob { &mut bob } else { &mut ada };
        let id = c.next_id("order");
        assert_eq!(
            reply(c, "message", &id, params)["error"],
            error(code, &message),
            "{pair}"
        );
    }
    // A deletion reads no body content.
    let id = ada.next_id("delete");
    let deleted = reply(
        &mut ada,
        "message",
        &id,
        obj! {"message_id" => mine.as_str(), "deleted" => true, "body" => obj! {"format" => "rich"}},
    );
    assert!(deleted.contains_key("result"), "{deleted:?}");
}

/// A new message's body is refused before its request id is deduplicated,
/// as Cloudflare's emptyNewMessage refuses it: a reused id gets the body's
/// refusal, not a conflict (§1.2).
#[test]
fn test_a_refused_new_body_takes_no_request_id() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let posted = obj! {"body" => obj! {"text" => "kept"}};
    let first = reply(&mut ada, "message", "keep", posted.clone());
    let first_id = first["result"].as_object().unwrap()["message_id"].clone();
    assert!(first_id.as_str().is_some(), "{first:?}");
    ada.drain();
    for (body, code, message) in [
        (
            obj! {},
            CODE_INVALID_PARAMS,
            "New message needs text or embeds",
        ),
        (
            obj! {"text" => "x", "format" => "rich"},
            CODE_INVALID_PARAMS,
            "body.format must be plain or markdown",
        ),
    ] {
        assert_eq!(
            reply(&mut ada, "message", "keep", obj! {"body" => body})["error"],
            error(code, message)
        );
    }
}

/// A refused new message takes no request id, so it pushes no accepted
/// request out of a full window (§1.2).
#[test]
fn test_a_refused_new_body_evicts_no_request_id() {
    use crate::server::dedup::{DedupEntry, MAX_DEDUP_ENTRIES};
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let posted = obj! {"body" => obj! {"text" => "kept"}};
    let first = reply(&mut ada, "message", "keep", posted.clone());
    let first_id = first["result"].as_object().unwrap()["message_id"].clone();
    ada.drain();
    {
        let mut st = server.app.lock();
        let dedup = &mut st.users.get_mut(&ada.user_id).unwrap().dedup;
        for i in 1..MAX_DEDUP_ENTRIES {
            let entry = DedupEntry::new([0; 32]);
            entry.finish(Ok(Json::Null));
            assert!(dedup.put(&format!("filler-{i}"), entry.into()).is_empty());
        }
    }
    assert_eq!(
        reply(&mut ada, "message", "refused", obj! {"body" => obj! {}})["error"],
        error(CODE_INVALID_PARAMS, "New message needs text or embeds")
    );
    let again = reply(&mut ada, "message", "keep", posted);
    assert_eq!(
        again["result"].as_object().unwrap()["message_id"],
        first_id,
        "{again:?}"
    );
}

/// A reaction set's message_id is checked as Cloudflare's commitReactions
/// checks it: present, a string and not empty before the emojis, then at
/// most 256 bytes.
#[test]
fn test_reaction_message_ids_in_cloudflares_words() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let good = || Json::from(vec!["👍".to_owned()]);
    let long = "1".repeat(257);
    let cases: Vec<(Object, i64, &str)> = vec![
        (
            obj! {"emojis" => 7i64},
            CODE_INVALID_PARAMS,
            "message_id must be a non-empty string",
        ),
        (
            obj! {"message_id" => 7i64, "emojis" => 7i64},
            CODE_INVALID_PARAMS,
            "message_id must be a non-empty string",
        ),
        (
            obj! {"message_id" => "", "emojis" => 7i64},
            CODE_INVALID_PARAMS,
            "message_id must be a non-empty string",
        ),
        (
            obj! {"message_id" => long.as_str(), "emojis" => 7i64},
            CODE_INVALID_PARAMS,
            "emojis must be an array",
        ),
        (
            obj! {"message_id" => long.as_str(), "emojis" => good()},
            CODE_TOO_LARGE,
            "message_id is too large",
        ),
        (
            obj! {"message_id" => "1".repeat(256), "emojis" => good()},
            CODE_INVALID_PARAMS,
            "message_id refers to a message that is unknown or no longer kept",
        ),
    ];
    for (i, (params, code, message)) in cases.into_iter().enumerate() {
        assert_eq!(
            reply(&mut ada, "reactions", &format!("r{i}"), params)["error"],
            error(code, message),
            "{i}"
        );
    }
}

/// A reaction set's emojis are checked as Cloudflare's normalizeEmojis
/// checks them: an array, then each entry in turn a non-empty string, at
/// most 64 bytes, and free of control characters, then at most 8 distinct;
/// all after the message_id's presence and before its size.
#[test]
fn test_reaction_emojis_in_cloudflares_words() {
    let server = admin_test_server();
    let mut ada = account(&server);
    ada.drain();
    let (message, _) = save(
        &mut ada,
        "target",
        obj! {"body" => obj! {"text" => "react"}},
    );
    ada.drain();
    let list =
        |entries: &[&str]| Json::from(entries.iter().map(|e| e.to_string()).collect::<Vec<_>>());
    let long_emoji = "a".repeat(65);
    let long_then_control = format!("\n{}", "a".repeat(64));
    let long_id = "1".repeat(257);
    let nine = ["😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😈"];
    let array = (CODE_INVALID_PARAMS, "emojis must be an array");
    let entry = (CODE_INVALID_PARAMS, "Each emoji must be a non-empty string");
    let too_long = (CODE_TOO_LARGE, "Emoji is too long");
    let control = (
        CODE_INVALID_PARAMS,
        "Emoji must not contain control characters",
    );
    let id = message.as_str();
    // A case's name, its params, and the refusal it gets, or None if accepted.
    type Case<'a> = (&'a str, Object, Option<(i64, &'a str)>);
    let cases: Vec<Case> = vec![
        ("missing", obj! {"message_id" => id}, Some(array)),
        (
            "null",
            obj! {"message_id" => id, "emojis" => Json::Null},
            Some(array),
        ),
        (
            "string",
            obj! {"message_id" => id, "emojis" => "👍"},
            Some(array),
        ),
        (
            "object",
            obj! {"message_id" => id, "emojis" => obj! {}},
            Some(array),
        ),
        (
            "number entry",
            obj! {"message_id" => id, "emojis" => vec![Json::from(7i64)]},
            Some(entry),
        ),
        (
            "null entry",
            obj! {"message_id" => id, "emojis" => vec![Json::Null]},
            Some(entry),
        ),
        (
            "empty entry",
            obj! {"message_id" => id, "emojis" => list(&[""])},
            Some(entry),
        ),
        (
            "65 bytes",
            obj! {"message_id" => id, "emojis" => list(&[&long_emoji])},
            Some(too_long),
        ),
        (
            "size < control",
            obj! {"message_id" => id, "emojis" => list(&[&long_then_control])},
            Some(too_long),
        ),
        (
            "newline",
            obj! {"message_id" => id, "emojis" => list(&["\n"])},
            Some(control),
        ),
        (
            "U+001F",
            obj! {"message_id" => id, "emojis" => list(&["👍\u{1f}"])},
            Some(control),
        ),
        (
            "U+007F",
            obj! {"message_id" => id, "emojis" => list(&["\u{7f}"])},
            Some(control),
        ),
        (
            "entries in order",
            obj! {"message_id" => id, "emojis" => vec![Json::from("\n"), Json::from(7i64)]},
            Some(control),
        ),
        (
            "entries in order, again",
            obj! {"message_id" => id, "emojis" => vec![Json::from(7i64), Json::from("\n")]},
            Some(entry),
        ),
        (
            "controls < count",
            obj! {"message_id" => id, "emojis" => list(&[&nine[..], &["\n"]].concat())},
            Some(control),
        ),
        (
            "nine",
            obj! {"message_id" => id, "emojis" => list(&nine)},
            Some((CODE_DENIED, "Reaction sets hold at most 8 emoji")),
        ),
        (
            "id presence < emojis",
            obj! {"message_id" => "", "emojis" => list(&["\n"])},
            Some((CODE_INVALID_PARAMS, "message_id must be a non-empty string")),
        ),
        (
            "emojis < id size",
            obj! {"message_id" => long_id.as_str(), "emojis" => list(&["\n"])},
            Some(control),
        ),
        (
            "count after U+FE0F's duplicates",
            obj! {"message_id" => id, "emojis" => list(&[&nine[..7], &["❤", "❤\u{fe0f}"]].concat())},
            None,
        ),
        (
            "16 four-byte emoji",
            obj! {"message_id" => id, "emojis" => list(&[&"😀".repeat(16)])},
            None,
        ),
        (
            "17 four-byte emoji",
            obj! {"message_id" => id, "emojis" => list(&[&"😀".repeat(17)])},
            Some(too_long),
        ),
        (
            "a space is no control",
            obj! {"message_id" => id, "emojis" => list(&[" "])},
            None,
        ),
        (
            "U+0080 is no control",
            obj! {"message_id" => id, "emojis" => list(&["\u{80}"])},
            None,
        ),
    ];
    for (i, (case, params, want)) in cases.into_iter().enumerate() {
        let frame = reply(&mut ada, "reactions", &format!("e{i}"), params);
        match want {
            Some((code, message)) => assert_eq!(frame["error"], error(code, message), "{case}"),
            None => assert!(frame.contains_key("result"), "{case}: {frame:?}"),
        }
        ada.drain();
    }
}
