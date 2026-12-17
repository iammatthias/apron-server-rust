//! A room's client fields and what all rooms hold together, ported from
//! apron-server-cloudflare's tests of its #94.

use super::helpers::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::rooms::{MAX_ROOM_FIELDS_BYTES, MIN_ROOM_FIELDS_BYTES, TOTAL_ROOM_FIELDS_BYTES};

/// A thread's description of `length` bytes, with a quote, a newline and a
/// non-ASCII letter, which are counted as JSON writes them.
fn note(length: usize) -> String {
    format!("\"é\"\n{}", "x".repeat(length - 6))
}

fn fields(length: usize) -> Object {
    obj! {"title" => "Notes", "description" => note(length)}
}

/// What fields hold past the minimum, serialized.
fn excess(fields: &Object) -> usize {
    encoded_size(fields).saturating_sub(MIN_ROOM_FIELDS_BYTES)
}

/// The description length whose fields hold `bytes` past the minimum.
fn length_for(bytes: usize) -> usize {
    let overhead = encoded_size(&fields(100)) - 100;
    MIN_ROOM_FIELDS_BYTES + bytes - overhead
}

fn too_large(c: &mut TestClient, id: &str, params: Object) -> String {
    let frame = reply(c, "room_set", id, params);
    let error = frame["error"]
        .as_object()
        .unwrap_or_else(|| panic!("{frame:?}"));
    assert_eq!(error["code"], Json::from(CODE_TOO_LARGE), "{frame:?}");
    error["message"].as_str().unwrap().to_owned()
}

#[test]
fn test_room_fields_are_bounded_one_by_one_and_together() {
    assert_eq!(
        (
            MAX_ROOM_FIELDS_BYTES,
            MIN_ROOM_FIELDS_BYTES,
            TOTAL_ROOM_FIELDS_BYTES
        ),
        (8192, 1024, 262_144),
        "Cloudflare's room metadata limits"
    );
    let server = new_test_server(large_frames_config());
    let mut c = dial_test_client(&server);
    c.drain();
    let thread = |more: Object| {
        let mut params = obj! {"parent_room_id" => "general"};
        params.extend(more);
        params
    };
    // One room's fields: title, description and ext together.
    assert_eq!(
        too_large(
            &mut c,
            "one",
            thread(
                obj! {"title" => "T", "ext" => obj! {"big" => "y".repeat(MAX_ROOM_FIELDS_BYTES)}}
            ),
        ),
        "Room metadata is too large (title, description, ext)"
    );
    let per_room = MAX_ROOM_FIELDS_BYTES - MIN_ROOM_FIELDS_BYTES;
    assert_eq!(excess(&fields(length_for(per_room))), per_room);
    assert!(encoded_size(&fields(length_for(per_room))) <= MAX_ROOM_FIELDS_BYTES);
    let full = TOTAL_ROOM_FIELDS_BYTES / per_room;
    let mut long = Vec::new();
    for i in 0..full {
        let (id, _) = save_room(
            &mut c,
            &format!("long-{i}"),
            thread(fields(length_for(per_room))),
        );
        long.push(id);
    }
    let left = TOTAL_ROOM_FIELDS_BYTES - full * per_room;
    assert_eq!(
        too_large(&mut c, "over", thread(fields(length_for(left + 1)))),
        "Long room descriptions together are at this server's limit; keep this one within 1 KiB, or shorten another room's"
    );
    let (exact, _) = save_room(&mut c, "exact", thread(fields(length_for(left))));
    // At the total: rooms within the minimum are still created, and kept at
    // or under it.
    let (short, _) = save_room(&mut c, "short", thread(obj! {"title" => "Short"}));
    let within = length_for(0);
    assert_eq!(encoded_size(&fields(within)), MIN_ROOM_FIELDS_BYTES);
    let (_, grown) = save_room(&mut c, "short-grow", {
        let mut p = fields(within);
        p.insert("room_id".into(), short.as_str().into());
        p
    });
    assert_eq!(grown["description"], Json::from(note(within)));
    let mut past = fields(within + 1);
    past.insert("room_id".into(), short.as_str().into());
    too_large(&mut c, "short-past", past);
    // Growing a long room is refused; a save of the same size or smaller is
    // not.
    let edit = |id: &str, mut params: Object| {
        params.insert("room_id".into(), id.into());
        params
    };
    too_large(
        &mut c,
        "grow",
        edit(&long[0], fields(length_for(per_room) + 1)),
    );
    let (_, same) = save_room(
        &mut c,
        "same",
        edit(
            &long[0],
            obj! {"title" => "Notez", "description" => note(length_for(per_room))},
        ),
    );
    assert_eq!(same["title"], Json::from("Notez"));
    save_room(
        &mut c,
        "shrink",
        edit(&long[0], fields(length_for(per_room - 500))),
    );
    let (_, grown) = save_room(
        &mut c,
        "grow-into",
        edit(&exact, fields(length_for(left + 500))),
    );
    assert_eq!(
        grown["description"],
        Json::from(note(length_for(left + 500)))
    );
    c.expect_quiet();
}
