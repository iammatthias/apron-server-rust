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
