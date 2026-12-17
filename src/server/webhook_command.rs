//! `/webhook` (apron-server-cloudflare #127): a bot's owner sees, adds,
//! pauses, resumes and removes the bot's webhooks (§4.9.4), for a bot that
//! sends no push_register of its own.

use super::bots::BOT_ID_PREFIX;
use super::commands::{private_notice, usage, CommandCtx};
use super::protocol::*;
use super::push::admit_push_register;
use super::server::State;
use super::webhooks::{
    check_webhook_url, server_address, webhook_account, webhook_trigger_names, HookState, Webhook,
    WEBHOOK_MODES,
};
use crate::obj;

enum Action {
    Show,
    Pause,
    Resume,
    Remove,
    Add {
        url: String,
        triggers: Option<Vec<String>>,
        mode: Option<String>,
    },
}

fn parse(args: &str) -> Result<Action, RpcError> {
    let words: Vec<&str> = args.split_whitespace().collect();
    match words.as_slice() {
        [] => Ok(Action::Show),
        ["pause"] => Ok(Action::Pause),
        ["resume"] => Ok(Action::Resume),
        ["remove"] => Ok(Action::Remove),
        ["add", url, rest @ ..] if rest.len() <= 2 => {
            let (mut triggers, mut mode) = (None, None);
            for word in rest {
                if WEBHOOK_MODES.contains(word) && mode.is_none() {
                    mode = Some((*word).to_owned());
                } else if triggers.is_none() {
                    triggers = Some(
                        word.split(',')
                            .filter(|name| !name.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    );
                } else {
                    return Err(usage("webhook"));
                }
            }
            Ok(Action::Add {
                url: (*url).to_owned(),
                triggers,
                mode,
            })
        }
        _ => Err(usage("webhook")),
    }
}

/// What a registration's reaction filters select, as the owner reads it.
fn filters_text(hook: &Webhook) -> String {
    let Some(reactions) = hook
        .filters
        .as_ref()
        .filter(|_| !(hook.triggers & super::push::Trigger::REACTIONS).is_empty())
    else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(emojis) = reactions.emojis.as_ref().filter(|e| !e.is_empty()) {
        parts.push(format!("only for {}", emojis.join(" ")));
    }
    if let Some(emojis) = reactions.emojis_on_mine.as_ref().filter(|e| !e.is_empty()) {
        parts.push(format!("for {} on its own messages", emojis.join(" ")));
    }
    if reactions.all_public_rooms {
        parts.push("in every public room".to_owned());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" (reactions {})", parts.join(", "))
    }
}

fn called_for(hook: &Webhook) -> String {
    format!(
        "called for {}{}, mode {}",
        webhook_trigger_names(hook.triggers).join(", "),
        filters_text(hook),
        hook.mode.name()
    )
}

/// A line of the owner's list: the reason as prose, "delivery: HTTP 503
/// from the URL" reading "the last delivery failed: HTTP 503 from the URL".
fn line(hook: &Webhook) -> String {
    let why = match hook.reported_reason() {
        None => String::new(),
        Some(reason) => match reason.split_once(": ") {
            Some((what, detail)) if !what.is_empty() => {
                format!("; the last {what} failed: {detail}")
            }
            _ => format!("; {reason}"),
        },
    };
    let state = if hook.stopped() {
        "paused after its calls failed, until the bot registers it again or you resume it"
    } else {
        hook.state.name()
    };
    format!(
        "- {} (`{}`): {state}, {}{why}",
        hook.url,
        hook.endpoint_id,
        called_for(hook)
    )
}

impl State {
    pub(super) fn webhook_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        if !self.webhooks_on() {
            return Err(invalid_params("Unknown command /webhook; try /help").forgiven());
        }
        let action = parse(cx.args)?;
        // The sender's own bot, `bot_<id>`, never one named with
        // /invite-bot <bot_user_id>; and only while the sender owns it: a
        // `bot_<id>` account that predates the prefix's reservation may
        // belong to someone else (invite_bot_command).
        let bot_id = format!("{BOT_ID_PREFIX}{}", cx.user_id);
        let text = match action {
            Action::Add {
                url,
                triggers,
                mode,
            } => {
                let bot = self
                    .users
                    .get_mut(&bot_id)
                    .filter(|u| u.owner.as_deref() == Some(cx.user_id) && webhook_account(u));
                let Some(bot) = bot else {
                    return Err(invalid_params(
                        "You do not have a bot yet. Use /invite-bot to create a bot account",
                    ));
                };
                // Counted before anything is checked, as push_register's
                // are, so refused adds count too.
                admit_push_register(bot)?;
                return self.add_webhook(cx, &bot_id, url, triggers, mode);
            }
            Action::Show => self.webhook_list(&bot_id, ""),
            Action::Pause => {
                let hooks = self.owned_hooks(&bot_id);
                for hook in &hooks {
                    if hook.state != HookState::Paused {
                        self.update_webhook_locked(&hook.endpoint_id, &[], |h| {
                            h.state = HookState::Paused;
                            h.reason = None;
                            h.failures = 0;
                        });
                    }
                }
                if !hooks.is_empty() {
                    self.close_webhook_tokens_locked(&bot_id, "Webhook paused by the bot's owner");
                }
                self.webhook_list(&bot_id, "Paused. ")
            }
            Action::Resume => {
                for hook in self.owned_hooks(&bot_id) {
                    if hook.reported_state() == HookState::Paused {
                        // A fresh verification, whose own failures alone are
                        // its reason.
                        self.update_webhook_locked(&hook.endpoint_id, &[], |h| {
                            h.state = HookState::Verifying;
                            h.reason = None;
                            h.failures = 0;
                        });
                        self.verify_webhook_locked(&hook.endpoint_id);
                    }
                }
                self.webhook_list(&bot_id, "Resumed; each is verified again before it calls. ")
            }
            Action::Remove => {
                let hooks = self.owned_hooks(&bot_id);
                if hooks.is_empty() {
                    self.webhook_list(&bot_id, "")
                } else {
                    let text = removed_list(&bot_id, &hooks);
                    self.remove_webhooks_of_locked(&bot_id, "Webhook removed by the bot's owner");
                    text
                }
            }
        };
        cx.client
            .enqueue(&private_notice(&self.rooms[cx.room_id], &text));
        Ok(Object::new())
    }

    /// The webhooks of `bot_<id>` while `<id>` owns it.
    fn owned_hooks(&self, bot_id: &str) -> Vec<Webhook> {
        let owner = self.users.get(bot_id).and_then(|u| u.owner.as_deref());
        if owner.is_none() || owner != bot_id.strip_prefix(BOT_ID_PREFIX) {
            return Vec::new();
        }
        self.hooks.of_user(bot_id).into_iter().cloned().collect()
    }

    fn webhook_list(&self, bot_id: &str, verb: &str) -> String {
        let hooks = self.owned_hooks(bot_id);
        if hooks.is_empty() {
            return format!("Your bot (`{bot_id}`) has no webhook. `/webhook add <url>` registers one, as the bot's `push_register` of kind `webhook` does.");
        }
        let mut lines = vec![format!("{verb}Your bot's webhooks (`{bot_id}`):")];
        lines.extend(hooks.iter().map(line));
        lines.join("\n")
    }

    fn add_webhook(
        &mut self,
        cx: &CommandCtx,
        bot_id: &str,
        url: String,
        triggers: Option<Vec<String>>,
        mode: Option<String>,
    ) -> Result<Object, RpcError> {
        // A url the bot already holds keeps the triggers and mode the add
        // leaves out, so adding it again only verifies it again.
        let held = check_webhook_url(&url, self.config.allow_insecure_push)
            .ok()
            .and_then(|href| {
                self.hooks
                    .of_user(bot_id)
                    .into_iter()
                    .find(|h| h.url == href)
                    .cloned()
            });
        let triggers =
            triggers.or_else(|| held.as_ref().map(|h| webhook_trigger_names(h.triggers)));
        let mode = mode.or_else(|| held.as_ref().map(|h| h.mode.name().to_owned()));
        let mut params = obj! {"url" => url.as_str()};
        // Its filters, which only the bot's push_register sets, are kept
        // while it keeps their trigger.
        let keep = held.as_ref().and_then(|h| h.filters.clone()).filter(|_| {
            triggers
                .as_ref()
                .is_some_and(|t| t.iter().any(|name| name == "reactions"))
        });
        if let Some(triggers) = triggers {
            params.insert("triggers".into(), triggers.into());
        }
        if let Some(mode) = mode {
            params.insert("mode".into(), mode.into());
        }
        if let Some(keep) = keep {
            params.insert(
                "ext".into(),
                obj! {"push_filters" => obj! {"reactions" => keep.to_object()}}.into(),
            );
        }
        let params = encode_json(&params)
            .and_then(|raw| decode_non_null::<Params>(&raw))
            .unwrap_or_default();
        let (hook, verify) =
            self.register_webhook_locked(bot_id, &params, &server_address(&cx.client.base_url))?;
        let next = if hook.state == HookState::Paused {
            "It stays paused: `/webhook resume` verifies it again."
        } else if verify {
            "The server verifies the url now. Until the bot answers with this endpoint_id, the verification fails, so once the bot has it, run this command again."
        } else {
            "It is verified, so it is not verified again."
        };
        let text = format!(
            "Registered {} for your bot (`{bot_id}`): {}, {}. Its `endpoint_id` is `{}`: the bot answers the verification with it, so give it to the bot. {next}",
            hook.url,
            hook.state.name(),
            called_for(&hook),
            hook.endpoint_id,
        );
        cx.client
            .enqueue(&private_notice(&self.rooms[cx.room_id], &text));
        self.start_webhook_locked(&hook, verify);
        Ok(Object::new())
    }
}

fn removed_list(bot_id: &str, hooks: &[Webhook]) -> String {
    let mut lines = vec![format!("Removed. Your bot's webhooks (`{bot_id}`):")];
    lines.extend(hooks.iter().map(line));
    lines.join("\n")
}
