//! ext:editors (apron's EXTENSIONS.md): a message's sender shares the
//! editing of its text with the users it mentions, with
//! `ext.editors {"body.text": "mentioned"}`. Any other key or value shares
//! nothing. The server marks a snapshot such a user saved with
//! `ext.editors.edited_by`.

use rust_stdlib::encoding::json::jsontext::Value;

use super::messages::mentions;
use super::protocol::*;

const EDITED_BY: &str = "edited_by";

/// A snapshot's `ext.editors`, as a snapshot keeps it (raw ext values) or
/// as a test builds it.
fn editors_of(snapshot: &Object) -> Option<Object> {
    match snapshot.get("ext")? {
        Json::Ext(ext) => decode_object(&ext.get("editors")?.0),
        Json::Object(ext) => ext.get("editors")?.as_object().cloned(),
        _ => None,
    }
}

/// Whether `user_id`, who did not send the message, may save its
/// `body.text`: its current snapshot shares it, and mentions them.
pub fn shares_text(snapshot: &Object, user_id: &str) -> bool {
    if snapshot.get("deleted").is_some_and(Json::is_true) {
        return false;
    }
    editors_of(snapshot).is_some_and(|e| e.get("body.text") == Some(&Json::from("mentioned")))
        && mentions(snapshot.get("body").and_then(Json::as_object))
            .iter()
            .any(|id| id == user_id)
}

/// Whether a snapshot's body has an `append` embed, whose live text still
/// writes into `body.text` (§4.8.5).
pub fn has_append(snapshot: &Object) -> bool {
    snapshot
        .get("body")
        .and_then(Json::as_object)
        .and_then(|b| b.get("embeds"))
        .map(Json::as_list)
        .unwrap_or(&[])
        .iter()
        .any(|e| e.as_object().and_then(|e| e.get("kind")) == Some(&Json::from("append")))
}

/// Sets `ext.editors.edited_by` to `user_id`, or removes it without one:
/// the server sets it on a save by someone other than the sender, and
/// removes it on the sender's saves and from what requests write. An
/// `editors` left empty goes.
pub fn set_edited_by(ext: &mut ExtObject, user_id: Option<&str>) {
    let Some(mut editors) = ext.get("editors").and_then(|v| decode_object(&v.0)) else {
        return;
    };
    match user_id {
        Some(id) => {
            editors.insert(EDITED_BY.into(), id.into());
        }
        None => {
            if editors.remove(EDITED_BY).is_none() {
                return;
            }
        }
    }
    if editors.is_empty() {
        ext.remove("editors");
    } else if let Some(raw) = encode_json(&Json::Object(editors)) {
        ext.insert("editors".into(), Value(raw));
    }
}

/// Whether a snapshot's text was saved by someone other than the sender
/// that its `from` names.
pub fn edited_by_other(snapshot: &Object) -> bool {
    let from = snapshot
        .get("from")
        .and_then(Json::as_object)
        .and_then(|f| f.get("user_id"));
    editors_of(snapshot)
        .and_then(|e| e.get(EDITED_BY).cloned())
        .is_some_and(|by| matches!(by, Json::String(_)) && Some(&by) != from)
}
