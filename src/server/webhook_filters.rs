//! Extension `ext:push_filters`: filters of a push registration's triggers,
//! as apron-server-cloudflare applies them: those of `reactions`, for
//! webhooks only (pushFiltersParam, reactionChangeSelected).

use super::emoji::{emoji_identity, is_emoji_key, qualify_emoji};
use super::messages::MAX_EMOJI_BYTES;
use super::protocol::*;
use super::push::Trigger;
use super::webhooks::ReactionFilters;

/// Emoji `emojis` or `emojis_on_mine` lists at most: as many as a reaction
/// set may hold on Cloudflare (MAX_REACTION_EMOJIS_PER_USER).
pub const MAX_FILTER_EMOJIS: usize = 16;

/// One filter name in an error: as sent where short and plain, else `…`.
fn filter_name(name: &str) -> &str {
    let plain = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'));
    if plain {
        name
    } else {
        "…"
    }
}

/// A push_register's `ext.push_filters`, None when absent: for a webhook
/// (`webhook`), the filters of `reactions`, Some even when it holds none
/// (`{}`), so a registration without the trigger refuses it. Any other
/// key, at either level, or any filter for webpush, is a filter this server
/// does not apply: `invalid_params`. More emoji than MAX_FILTER_EMOJIS are
/// `denied`, a longer one `too_large`. An `ext` that is not an object is
/// ignored, as other methods' `ext` is.
pub fn push_filters_param(
    params: &Params,
    webhook: bool,
) -> Result<Option<ReactionFilters>, RpcError> {
    let Some(ext) = params
        .get("ext")
        .and_then(|raw| decode_non_null::<Params>(&raw.0))
    else {
        return Ok(None);
    };
    let Some(raw) = ext.get("push_filters") else {
        return Ok(None);
    };
    let Some(filters) = decode_non_null::<Params>(&raw.0) else {
        return Err(invalid_params("ext.push_filters must be an object"));
    };
    let unapplied = |path: String| {
        let kind = if webhook { "" } else { " to webpush" };
        invalid_params(format!(
            "{path} is not a filter that this server applies{kind}"
        ))
    };
    let mut found = None;
    for (trigger, entry) in &filters {
        if trigger != "reactions" || !webhook {
            return Err(unapplied(format!(
                "ext.push_filters.{}",
                filter_name(trigger)
            )));
        }
        let Some(entry) = decode_non_null::<Params>(&entry.0) else {
            return Err(invalid_params(
                "ext.push_filters.reactions must be an object",
            ));
        };
        let mut reactions = ReactionFilters::default();
        for (key, filter) in &entry {
            match key.as_str() {
                "all_public_rooms" => match decode_non_null::<bool>(&filter.0) {
                    Some(on) => reactions.all_public_rooms = on,
                    None => {
                        return Err(invalid_params(
                            "ext.push_filters.reactions.all_public_rooms must be a boolean",
                        ))
                    }
                },
                "emojis" | "emojis_on_mine" => {
                    let emojis = parse_filter_emojis(key, filter)?;
                    if key == "emojis" {
                        reactions.emojis = Some(emojis);
                    } else {
                        reactions.emojis_on_mine = Some(emojis);
                    }
                }
                _ => {
                    return Err(unapplied(format!(
                        "ext.push_filters.reactions.{}",
                        filter_name(key)
                    )))
                }
            }
        }
        found = Some(reactions);
    }
    Ok(found)
}

fn parse_filter_emojis(
    key: &str,
    raw: &rust_stdlib::encoding::json::jsontext::Value,
) -> Result<Vec<String>, RpcError> {
    let path = format!("ext.push_filters.reactions.{key}");
    let Some(list) =
        decode_non_null::<Vec<String>>(&raw.0).filter(|l| l.iter().all(|e| !e.is_empty()))
    else {
        return Err(invalid_params(format!("{path} must be an array of emoji")));
    };
    if list.is_empty() {
        return Err(invalid_params(format!(
            "{path} must list at least one emoji"
        )));
    }
    if list.len() > MAX_FILTER_EMOJIS {
        return Err(RpcError::new(
            CODE_DENIED,
            format!("{path} lists at most {MAX_FILTER_EMOJIS} emoji"),
        ));
    }
    let mut emojis: Vec<String> = Vec::new();
    for emoji in list {
        if emoji.len() > MAX_EMOJI_BYTES {
            return Err(RpcError::new(
                CODE_TOO_LARGE,
                format!("Emoji in {path} are at most {MAX_EMOJI_BYTES} bytes"),
            ));
        }
        if emoji.chars().any(|c| c < ' ' || c == '\u{7f}') {
            return Err(invalid_params(format!(
                "Emoji in {path} must not contain control characters"
            )));
        }
        let kept = if is_emoji_key(&emoji) {
            emoji
        } else {
            qualify_emoji(&emoji)
        };
        if !emojis
            .iter()
            .any(|e| emoji_identity(e) == emoji_identity(&kept))
        {
            emojis.push(kept);
        }
    }
    Ok(emojis)
}

/// Server policy on a webhook's filters: they apply only with their
/// trigger, and `all_public_rooms` is for accounts with the role `bot`, and
/// only with `emojis` or `emojis_on_mine`.
pub fn check_filters(
    filters: Option<&ReactionFilters>,
    triggers: Trigger,
    roles: &[String],
) -> Result<(), RpcError> {
    let Some(reactions) = filters else {
        return Ok(());
    };
    if (triggers & Trigger::REACTIONS).is_empty() {
        return Err(invalid_params(
            "ext.push_filters.reactions needs the trigger reactions in triggers",
        ));
    }
    if reactions.all_public_rooms && !roles.iter().any(|r| r == super::bots::BOT_ROLE) {
        return Err(RpcError::new(
            CODE_DENIED,
            "ext.push_filters.reactions.all_public_rooms is for accounts with the role bot only",
        ));
    }
    if reactions.all_public_rooms
        && reactions.emojis.is_none()
        && reactions.emojis_on_mine.is_none()
    {
        return Err(RpcError::new(
            CODE_DENIED,
            "ext.push_filters.reactions.all_public_rooms is allowed here only with ext.push_filters.reactions.emojis or emojis_on_mine",
        ));
    }
    Ok(())
}

/// The filters as kept: none where they select nothing more.
pub fn kept_filters(filters: Option<ReactionFilters>) -> Option<ReactionFilters> {
    filters.filter(|f| *f != ReactionFilters::default())
}

/// Whether a reaction change, from the user's set `before` to `after`, on
/// a message that is the account's own when `mine`, is one the filters
/// select: one that adds or removes one of `emojis`, or on its own
/// message one of `emojis_on_mine`, compared without U+FE0F. Without
/// either, every change is.
pub fn reaction_change_selected(
    filters: Option<&ReactionFilters>,
    before: &[String],
    after: &[String],
    mine: bool,
) -> bool {
    let (emojis, on_mine) = match filters {
        Some(f) => (f.emojis.as_deref(), f.emojis_on_mine.as_deref()),
        None => (None, None),
    };
    if emojis.is_none() && on_mine.is_none() {
        return true;
    }
    let was: Vec<String> = before.iter().map(|e| emoji_identity(e)).collect();
    let now: Vec<String> = after.iter().map(|e| emoji_identity(e)).collect();
    let mut selected: Vec<String> = emojis
        .unwrap_or_default()
        .iter()
        .map(|e| emoji_identity(e))
        .collect();
    if mine {
        selected.extend(
            on_mine
                .unwrap_or_default()
                .iter()
                .map(|e| emoji_identity(e)),
        );
    }
    was.iter()
        .filter(|e| !now.contains(e))
        .chain(now.iter().filter(|e| !was.contains(e)))
        .any(|e| selected.contains(e))
}
