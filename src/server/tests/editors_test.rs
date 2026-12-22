//! ext:editors (apron's EXTENSIONS.md; apron-server-cloudflare #88): the
//! users a message mentions may save the text its sender shares.

use super::helpers::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::push::push_payload;

fn grant() -> Object {
    obj! {"body.text" => "mentioned"}
}

fn with(mut object: Object, key: &str, value: impl Into<Json>) -> Object {
    object.insert(key.into(), value.into());
    object
}

fn ext_of(snapshot: &Object) -> Json {
    decode_json(&encode_json(&snapshot["ext"]).unwrap())
}

fn decode_json(raw: &[u8]) -> Json {
    Json::Object(decode_object(raw).unwrap())
}

#[test]
fn test_mentioned_users_save_only_the_shared_text() {
    let server = new_test_server(default_config());
    let mut clients = dial_group(&server, 4);
    let mut mia = clients.pop().unwrap();
    let mut carol = clients.pop().unwrap();
    let mut bob = clients.pop().unwrap();
    let mut alice = clients.pop().unwrap();
    let bob_id = bob.user_id.clone();
    make_account(&server, &mia.user_id);
    grant_role(&server, &mia.user_id, "mod");
    let (target, _) = save(
        &mut alice,
        "target",
        obj! {"body" => obj! {"text" => "lunch?"}},
    );
    // Requests do not set edited_by.
    let (id, created) = save(
        &mut alice,
        "create",
        obj! {
            "reply_to" => obj! {"message_id" => target.as_str()},
            "body" => obj! {"text" => "Lunch, @bob:\n- [ ] soup", "format" => "markdown", "mentions" => strings(&[&bob_id])},
            "ext" => obj! {"editors" => with(grant(), "edited_by", "carol"), "irc" => "x"},
        },
    );
    assert_eq!(
        ext_of(&created),
        Json::from(obj! {"editors" => grant(), "irc" => "x"}),
        "created ext"
    );
    for c in [&mut bob, &mut carol, &mut mia] {
        c.drain();
    }

    // Bob saves the text; the server keeps every other field, ext included.
    let (_, saved) = save(
        &mut bob,
        "bob-save",
        obj! {
            "message_id" => id.as_str(),
            "body" => obj! {"text" => "Lunch, @bob:\n- [x] soup", "mentions" => strings(&[&bob_id, "guest_3"])},
            "ext" => obj! {"editors" => with(grant(), "edited_by", "guest_1"), "irc" => ""},
        },
    );
    assert_eq!(saved["from"], created["from"], "from");
    assert_eq!(
        saved["reply_to"],
        Json::from(obj! {"message_id" => target.as_str()}),
        "reply_to"
    );
    // An editor's save keeps the reply without reading the one it sends, as
    // Cloudflare's does.
    let (_, kept) = save(
        &mut bob,
        "bob-reply",
        obj! {
            "message_id" => id.as_str(),
            "reply_to" => "junk",
            "body" => obj! {"text" => "Lunch, @bob:\n- [x] soup", "mentions" => strings(&[&bob_id, "guest_3"])},
            "ext" => obj! {"editors" => with(grant(), "edited_by", "guest_1"), "irc" => ""},
        },
    );
    assert_eq!(
        kept["reply_to"],
        Json::from(obj! {"message_id" => target.as_str()}),
        "reply_to kept"
    );
    assert_eq!(
        saved["body"],
        Json::from(obj! {
            "text" => "Lunch, @bob:\n- [x] soup", "format" => "markdown",
            "mentions" => strings(&[&bob_id]), "embeds" => Vec::<Json>::new(),
        }),
        "body"
    );
    assert_eq!(
        ext_of(&saved),
        Json::from(obj! {"editors" => with(grant(), "edited_by", bob_id.as_str()), "irc" => "x"}),
        "ext after bob's save"
    );
    for c in [&mut alice, &mut carol, &mut mia] {
        c.drain();
    }

    // He may not delete it, empty its text, or move it; carol, who is not
    // mentioned, may not save it.
    bob.expect_error(
        "message",
        "bob-delete",
        obj! {"message_id" => id.as_str(), "deleted" => true},
        CODE_DENIED,
    );
    for (n, body) in [obj! {"text" => ""}, Object::new()].into_iter().enumerate() {
        bob.expect_error(
            "message",
            &format!("bob-empty-{n}"),
            obj! {"message_id" => id.as_str(), "body" => body},
            CODE_INVALID_PARAMS,
        );
    }
    let (thread, _) = save_room(
        &mut mia,
        "thread",
        obj! {"parent_room_id" => "general", "title" => "Moved"},
    );
    for c in [&mut alice, &mut bob, &mut carol] {
        c.drain();
    }
    bob.expect_error(
        "message",
        "bob-move",
        obj! {"message_id" => id.as_str(), "room_id" => thread.as_str(), "body" => saved["body"].clone()},
        CODE_DENIED,
    );
    carol.expect_error(
        "message",
        "carol-save",
        obj! {"message_id" => id.as_str(), "body" => obj! {"text" => "mine"}},
        CODE_DENIED,
    );

    // A moderator's move keeps edited_by: the text is still bob's.
    let reply_to = saved["reply_to"].clone();
    let (before, _) = mia.request(
        "message",
        "move-out",
        obj! {"message_id" => id.as_str(), "room_id" => thread.as_str(), "body" => saved["body"].clone(), "reply_to" => reply_to.clone()},
    );
    assert_eq!(before.len(), 1, "move out: {before:?}");
    let (_, moved) = save(
        &mut mia,
        "move-back",
        obj! {"message_id" => id.as_str(), "room_id" => "general", "body" => saved["body"].clone(), "reply_to" => reply_to},
    );
    assert_eq!(
        ext_of(&moved),
        Json::from(obj! {"editors" => with(grant(), "edited_by", bob_id.as_str()), "irc" => "x"}),
        "ext after the moves"
    );
    for c in [&mut alice, &mut bob, &mut carol] {
        c.drain();
    }

    // The sender's save removes edited_by, also when it leaves ext out.
    let (_, kept) = save(
        &mut alice,
        "alice-save",
        obj! {"message_id" => id.as_str(), "body" => obj! {"text" => "still open", "mentions" => strings(&[&bob_id])}},
    );
    assert_eq!(
        ext_of(&kept),
        Json::from(obj! {"editors" => grant(), "irc" => "x"}),
        "ext after alice's save"
    );
    let (_, own) = save(
        &mut alice,
        "alice-close",
        obj! {"message_id" => id.as_str(), "body" => obj! {"text" => "closed", "mentions" => strings(&[&bob_id])}, "ext" => obj! {"editors" => obj! {"body.text" => "everyone"}}},
    );
    assert_eq!(
        ext_of(&own),
        Json::from(obj! {"editors" => obj! {"body.text" => "everyone"}, "irc" => "x"}),
        "ext after alice changed the grant"
    );
    bob.drain();
    // A value the server does not know shares nothing.
    bob.expect_error(
        "message",
        "bob-unknown-grant",
        obj! {"message_id" => id.as_str(), "body" => obj! {"text" => "open"}},
        CODE_DENIED,
    );
}

/// An editor may not save a message while live text still writes into its
/// body.text (§4.8.5).
#[test]
fn test_editors_wait_for_an_append() {
    let server = new_test_server(default_config());
    let mut clients = dial_group(&server, 2);
    let mut bob = clients.pop().unwrap();
    let mut alice = clients.pop().unwrap();
    let bob_id = bob.user_id.clone();
    let result = post_embeds(
        &mut alice,
        "append",
        obj! {
            "body" => obj! {"text" => "Plan:", "mentions" => strings(&[&bob_id]), "embeds" => vec![Json::from(obj! {"kind" => "append"})]},
            "ext" => obj! {"editors" => grant()},
        },
    );
    bob.drain();
    let frame = bob.call(
        "message",
        "bob-save",
        obj! {"message_id" => result["message_id"].clone(), "body" => obj! {"text" => "Plan: mine"}},
    );
    assert_eq!(
        frame["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Message text is still being written"}
        ),
        "save during an append"
    );
}

/// The server frame lists ext:editors.
#[test]
fn test_editors_advertised() {
    let server = new_test_server(default_config());
    let (_, frame) = dial_server_frame(&server, &[]);
    let capabilities = frame["params"].as_object().unwrap()["capabilities"].as_list();
    assert!(
        capabilities.contains(&Json::from("ext:editors")),
        "capabilities: {capabilities:?}"
    );
}

/// A push of a snapshot an editor saved leaves out the text, which is
/// theirs, not the sender's that `from` names.
#[test]
fn test_push_leaves_out_an_editors_text() {
    let snapshot = |editors: Object| {
        obj! {
            "message_id" => "1", "log_id" => "2", "room_id" => "general",
            "from" => obj! {"user_id" => "alice", "name" => "Alice"},
            "body" => obj! {"text" => "- [x] soup", "mentions" => strings(&["bob"])},
            "ext" => obj! {"editors" => editors},
        }
    };
    let body = |snapshot: &Object| {
        decode_object(&push_payload("", 0, snapshot)).unwrap()["message"]
            .as_object()
            .unwrap()["body"]
            .clone()
    };
    assert_eq!(
        body(&snapshot(grant())),
        Json::from(obj! {"text" => "- [x] soup", "mentions" => strings(&["bob"])}),
        "the sender's text"
    );
    assert_eq!(
        body(&snapshot(with(grant(), "edited_by", "bob"))),
        Json::from(obj! {"mentions" => strings(&["bob"])}),
        "an editor's text"
    );
}

/// A moderator the message shares its text with is its editor first, as on
/// Cloudflare, so may not delete it: only its sender does.
#[test]
fn test_a_moderator_who_is_an_editor_may_not_delete() {
    let server = new_test_server(default_config());
    let mut clients = dial_group(&server, 2);
    let mut mia = clients.pop().unwrap();
    let mut alice = clients.pop().unwrap();
    let mia_id = mia.user_id.clone();
    make_account(&server, &mia_id);
    grant_role(&server, &mia_id, "mod");
    let (id, _) = save(
        &mut alice,
        "shared",
        obj! {
            "body" => obj! {"text" => "@mia fix this", "mentions" => strings(&[&mia_id])},
            "ext" => obj! {"editors" => grant()},
        },
    );
    mia.drain();
    let frame = reply(
        &mut mia,
        "message",
        "delete",
        obj! {"room_id" => "general", "message_id" => id.as_str(), "deleted" => true},
    );
    assert_eq!(
        frame["error"],
        Json::from(
            obj! {"code" => CODE_DENIED, "message" => "Only the original author may delete this message"}
        )
    );
}

/// An editor's save reads only `body.text`, as Cloudflare's sharedTextBody
/// does: a `format`, `embeds`, `mentions` or `ext` it sends is neither
/// checked nor kept.
#[test]
fn test_an_editors_save_reads_only_the_text() {
    let server = new_test_server(default_config());
    let mut clients = dial_group(&server, 2);
    let mut bob = clients.pop().unwrap();
    let mut alice = clients.pop().unwrap();
    let bob_id = bob.user_id.clone();
    let (id, _) = save(
        &mut alice,
        "shared",
        obj! {
            "body" => obj! {"text" => "@bob fix this", "mentions" => strings(&[&bob_id])},
            "ext" => obj! {"editors" => grant()},
        },
    );
    bob.drain();
    let frame = reply(
        &mut bob,
        "message",
        "edit",
        obj! {
            "room_id" => "general",
            "message_id" => id.as_str(),
            "body" => obj! {"text" => "fixed", "format" => "rich", "embeds" => 7i64, "mentions" => 7i64},
            "ext" => 7i64,
        },
    );
    assert!(frame.contains_key("result"), "{frame:?}");
    let st = server.app.lock();
    let snapshot = st.snapshot(&id);
    let body = snapshot["body"].as_object().unwrap();
    assert_eq!(body["text"].as_str(), Some("fixed"));
    assert_eq!(body["format"].as_str(), Some("plain"));
    assert_eq!(body["mentions"], strings(&[&bob_id]));
}
