//! Server commands (§4.1), run from a `command` request and answered with
//! scoped system notices (Appendix A.1), and listed as data by
//! `ext:command_list`. In the order /help lists them:
//! /admin, /avatar, /embed-append, /embed-terminal, /emoji, /help,
//! /invite-bot, /invite-code,
//! /invite-device, /invite-reset, /invite-token, /kick, /logins, /purge,
//! /rename, /role, /server, /toggle, /users and /webhook.

use std::cell::Cell;
use std::sync::Arc;

use super::admin::ADMIN_USER_ID;
use super::client::Client;
use super::embeds::EmbedPurpose;
use super::metadata::one_upload;
use super::protocol::*;
use super::rooms::RoomState;
use super::server::{Server, State, DEFAULT_ROOM_ID};
use super::toggles::Feature;
use super::users::{Identity, UserState, ADMIN_ROLE, EMOJI_ROLES, GUEST_READ_ONLY};
use crate::obj;

/// Scoped system identities (Appendix A.1). user_ids starting with `~` are
/// reserved for them (Appendix A.3): requestable_user_id never matches one.
pub const PRIVATE_NOTICE_ID: &str = "~private";
pub const PRIVATE_NOTICE_NAME: &str = "System message to you";

/// What a command runs with: the connection and user that sent it, the room
/// it runs in, the message body, the request's params, the arguments after the
/// command word, and the command text after it untrimmed but for the
/// spaces and line break that follow the word (`rest`).
/// A command that revokes the asking connection's own sign-in sets
/// `close_after`, which closes it once its result is sent.
#[derive(Clone, Copy)]
pub(super) struct CommandCtx<'a> {
    pub client: &'a Arc<Client>,
    pub user_id: &'a str,
    pub room_id: &'a str,
    pub body: &'a Object,
    pub params: &'a Params,
    pub args: &'a str,
    pub rest: &'a str,
    pub close_after: &'a Cell<Option<RpcError>>,
}

/// Executes a command.
type CommandFn = fn(&mut State, &CommandCtx) -> Result<Object, RpcError>;

/// Who may run a command, as apron-server-cloudflare names them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Audience {
    Everyone,
    /// Accounts and bots: everyone but guests.
    Registered,
    /// Accounts, which bots and guests are not.
    Accounts,
    /// Accounts with the admin role.
    Admins,
    /// Accounts holding one of these roles.
    Roles(&'static [&'static str]),
}

impl Audience {
    /// Reports whether /help lists the command for u.
    fn lists(self, u: &UserState) -> bool {
        self.refusal(u, "").is_none()
    }

    /// The error that refuses u the command `name`, if any.
    fn refusal(self, u: &UserState, name: &str) -> Option<RpcError> {
        let allowed = match self {
            Audience::Everyone => true,
            Audience::Registered => u.persists(),
            Audience::Accounts => u.kind() == Identity::Account,
            Audience::Admins => u.kind() == Identity::Account && u.has_role(ADMIN_ROLE),
            Audience::Roles(roles) => u.has_any_role(roles),
        };
        if allowed {
            return None;
        }
        let message = match (self, u.kind()) {
            (Audience::Admins, _) => format!("Only an admin can use /{name}"),
            (_, Identity::Bot) => format!("Bots can't use /{name}"),
            (Audience::Roles(roles), Identity::Account) => {
                format!("/{name} needs one of the roles {}", roles.join(", "))
            }
            _ => format!("Sign in or register to use /{name}"),
        };
        Some(RpcError::new(CODE_DENIED, message))
    }
}

/// A field of a `command` request besides `body.text` that changes what a
/// command does (extension `ext:command_list`, Uses).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    RoomId,
    ReplyTo,
    Embeds,
}

impl Field {
    fn name(self) -> &'static str {
        match self {
            Field::RoomId => "room_id",
            Field::ReplyTo => "reply_to",
            Field::Embeds => "body.embeds",
        }
    }
}

/// When /help and ext:command_list offer a form, beyond its command's
/// audience and availability. The command still takes a form not offered, and
/// refuses it as it always has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offered {
    Always,
    /// While uploads are on (`/emoji add`).
    UploadsOn,
    /// To all but the admin user, which signs in with the admin token only
    /// and so holds neither passkeys nor device tokens.
    NotAdminUser,
    /// To registered users who are not bots: the owners of bots.
    Accounts,
    /// To no one: a name kept for a command renamed (`/passkeys`).
    Never,
}

/// One form of a command, as /help, usage errors and ext:command_list show
/// it: a fixed word after the name, such as `/emoji add`, is a form of its
/// own.
struct Form {
    /// The fixed words after the command's name; empty for the name alone.
    words: &'static str,
    /// The text after the form's name, in ext:command_list's suggested
    /// convention: `<value>`, `[optional]`, `a|b`, and `@user` for an
    /// existing user; empty when nothing follows.
    hint: &'static str,
    /// What the form does, in plain text.
    description: &'static str,
    /// The request fields its handler reads: room_id where it acts on the
    /// room it is sent in, not where it only sends its reply.
    uses: &'static [Field],
    /// Those of `uses` it fails without. A form that requires room_id is
    /// refused without one rather than run in the default room.
    requires: &'static [Field],
    offered: Offered,
}

const FORM: Form = Form {
    words: "",
    hint: "",
    description: "",
    uses: &[],
    requires: &[],
    offered: Offered::Always,
};

/// What a command needs to be available at all.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// A feature on (`/toggle`).
    Feature(Feature),
    /// Webhooks offered (`/webhook`).
    Webhooks,
}

/// One command this server provides (§4.1).
struct ServerCommand {
    name: &'static str,
    /// Its forms, in the order of their names, the name alone first.
    forms: &'static [Form],
    audience: Audience,
    /// Whether it changes anything, which a read-only guest may not do.
    writes: bool,
    /// What it needs available; while it is not, /help leaves the command
    /// out and running it is an unknown command, as Cloudflare's
    /// `available` makes it.
    needs: Option<Needs>,
    /// Whether its `invalid_params` (a usage or user_id error) are errors to
    /// show, not policy violations, since people mistype.
    forgives_params: bool,
    /// Executes the command, sending the frames it causes, and returns its
    /// result, which the caller sends after them (§1).
    run: CommandFn,
}

impl ServerCommand {
    /// A form's full name: the command's name, then its words.
    fn form_name(&self, form: &Form) -> String {
        if form.words.is_empty() {
            self.name.to_owned()
        } else {
            format!("{} {}", self.name, form.words)
        }
    }

    /// A form as /help and usage errors write it: `/emoji add :<name>:`.
    fn form_usage(&self, form: &Form) -> String {
        let name = self.form_name(form);
        if form.hint.is_empty() {
            format!("/{name}")
        } else {
            format!("/{name} {}", form.hint)
        }
    }

    /// The form a command line names: the one with the most words that the
    /// words after the name start with, matched exactly (the name alone
    /// matches any line); None when none does, such as a mistyped word,
    /// which the command's own usage error answers.
    fn form_of(&self, args: &[&str]) -> Option<&Form> {
        let mut chosen = None;
        let mut most = None;
        for form in self.forms {
            let own: Vec<&str> = form.words.split_whitespace().collect();
            let matches = own.iter().enumerate().all(|(i, w)| args.get(i) == Some(w));
            if matches && most.is_none_or(|m| own.len() > m) {
                chosen = Some(form);
                most = Some(own.len());
            }
        }
        chosen
    }

    /// Who may use it, as ext:command_list groups it for display.
    fn group(&self) -> &'static str {
        match self.audience {
            Audience::Everyone => "all",
            Audience::Admins => "admin",
            Audience::Roles(_) => "role",
            Audience::Registered | Audience::Accounts => "member",
        }
    }
}

/// A command's usage error: `Usage: ` and each of its forms, such as
/// `Usage: /logins list, or /logins remove <n>`.
pub(super) fn usage(name: &str) -> RpcError {
    let command = SERVER_COMMANDS
        .iter()
        .find(|c| c.name == name)
        .expect("a server command");
    let forms: Vec<String> = command
        .forms
        .iter()
        .map(|f| command.form_usage(f))
        .collect();
    let written = match forms.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{}, or {last}", rest.join(", ")),
        _ => forms.concat(),
    };
    invalid_params(format!("Usage: {written}"))
}

/// Plain text as CommonMark text in a list item: the ASCII punctuation that
/// could format it backslash-escaped, so it renders as written and a
/// placeholder such as `<markdown>` is not read as HTML.
fn markdown_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if "\\`*_[]<>&~|!#".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// The commands in the order /help and ext:command_list show them:
/// alphabetical, as apron-server-cloudflare lists them, and so each
/// command's forms.
const SERVER_COMMANDS: &[ServerCommand] = &[
    ServerCommand {
        name: "admin",
        forms: &[
            Form {
                hint: "@user",
                description: "Make a registered user an admin",
                ..FORM
            },
            Form {
                words: "remove",
                hint: "@user",
                description: "Make a user no longer an admin",
                ..FORM
            },
        ],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::admin_command,
    },
    ServerCommand {
        name: "avatar",
        forms: &[
            Form {
                description: "Set your avatar from one attached image",
                uses: &[Field::Embeds],
                requires: &[Field::Embeds],
                ..FORM
            },
            Form {
                words: "override",
                hint: "@user",
                description: "Set the avatar of a bot you own, or as an admin anyone's, from one attached image",
                uses: &[Field::Embeds],
                requires: &[Field::Embeds],
                offered: Offered::Accounts,
            },
        ],
        audience: Audience::Registered,
        forgives_params: false,
        writes: true,
        needs: Some(Needs::Feature(Feature::Uploads)),
        run: State::avatar_command,
    },
    ServerCommand {
        name: "embed-append",
        forms: &[Form {
            hint: "[<markdown>]",
            description: "Get a link to stream text into a message in this room, such as an LLM's reply, after the opening <markdown>; the message appears when the stream starts",
            uses: &[Field::RoomId, Field::ReplyTo],
            requires: &[Field::RoomId],
            ..FORM
        }],
        audience: Audience::Everyone,
        forgives_params: false,
        writes: true,
        needs: Some(Needs::Feature(Feature::LiveText)),
        run: State::embed_append_command,
    },
    ServerCommand {
        name: "embed-terminal",
        forms: &[Form {
            hint: "[<title>]",
            description: "Get a link to stream a terminal (80×40) into this room, such as a build; the message appears when the stream starts",
            uses: &[Field::RoomId, Field::ReplyTo],
            requires: &[Field::RoomId],
            ..FORM
        }],
        audience: Audience::Everyone,
        forgives_params: false,
        writes: true,
        needs: Some(Needs::Feature(Feature::LiveText)),
        run: State::embed_terminal_command,
    },
    ServerCommand {
        name: "emoji",
        forms: &[
            // Refused while uploads are off; a removal still works.
            Form {
                words: "add",
                hint: ":<name>:",
                description: "Add a custom emoji, or replace its image, from one attached image",
                uses: &[Field::Embeds],
                requires: &[Field::Embeds],
                offered: Offered::UploadsOn,
            },
            Form {
                words: "remove",
                hint: ":<name>:",
                description: "Remove a custom emoji",
                ..FORM
            },
        ],
        audience: Audience::Roles(EMOJI_ROLES),
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::emoji_command,
    },
    ServerCommand {
        name: "help",
        forms: &[Form {
            description: "List the commands that you can use",
            ..FORM
        }],
        audience: Audience::Everyone,
        forgives_params: false,
        writes: false,
        needs: None,
        run: State::help_command,
    },
    ServerCommand {
        name: "invite-bot",
        forms: &[Form {
            hint: "[<bot_user_id>]",
            description: "Get a sign-in token for your bot; a new one replaces the last. An admin or a mod may name another bot_ user_id, for another bot of theirs",
            ..FORM
        }],
        audience: Audience::Accounts,
        forgives_params: false,
        writes: true,
        needs: None,
        run: State::invite_bot_command,
    },
    ServerCommand {
        name: "invite-code",
        forms: &[Form {
            hint: "<uses>",
            description: "Get a token that signs up to <uses> new users (at most 50) for a week, replacing the last one; 0 revokes it",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::invite_command,
    },
    ServerCommand {
        name: "invite-device",
        forms: &[
            Form {
                words: "add",
                hint: "[<id>]",
                description: "Get a token that signs in as you on another device",
                offered: Offered::NotAdminUser,
                ..FORM
            },
            Form {
                words: "list",
                description: "List the tokens that sign in as you on other devices",
                ..FORM
            },
            Form {
                words: "remove",
                hint: "<id>",
                description: "Revoke a token that signs in as you on another device",
                offered: Offered::NotAdminUser,
                ..FORM
            },
        ],
        audience: Audience::Accounts,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::invite_device_command,
    },
    ServerCommand {
        name: "invite-reset",
        forms: &[Form {
            hint: "@user",
            description: "Sign a user out everywhere, remove every way they sign in, and get a new token for them",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::invite_reset_command,
    },
    ServerCommand {
        name: "invite-token",
        forms: &[Form {
            hint: "<user_id>",
            description: "Create a user who signs in with a token, and get the token",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::invite_token_command,
    },
    ServerCommand {
        name: "kick",
        forms: &[Form {
            hint: "@user",
            description: "Remove a user from this room",
            uses: &[Field::RoomId],
            requires: &[Field::RoomId],
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::kick_command,
    },
    ServerCommand {
        name: "logins",
        forms: &[
            Form {
                words: "list",
                description: "List the passkeys you sign in with",
                offered: Offered::NotAdminUser,
                ..FORM
            },
            Form {
                words: "remove",
                hint: "<n>",
                description: "Remove one of your passkeys, but not the last",
                offered: Offered::NotAdminUser,
                ..FORM
            },
        ],
        audience: Audience::Accounts,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::logins_command,
    },
    ServerCommand {
        name: "merge-accounts",
        forms: &[Form {
            hint: "@from @to",
            description: "Merge a registered user's account, bot, sign-ins and everything they posted into another's, which keeps its own name and roles: merge an account made by mistake into the one people know",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::merge_command,
    },
    ServerCommand {
        name: "passkeys",
        forms: &[
            Form {
                description: "List the ways you sign in (now /logins list)",
                offered: Offered::Never,
                ..FORM
            },
            Form {
                words: "remove",
                hint: "<n>",
                description: "Remove one of the ways you sign in (now /logins remove)",
                offered: Offered::Never,
                ..FORM
            },
        ],
        audience: Audience::Accounts,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::passkeys_command,
    },
    ServerCommand {
        name: "purge",
        forms: &[Form {
            hint: "@user",
            description: "Disconnect a user and delete their account, bot, and everything they posted or uploaded",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::purge_command,
    },
    ServerCommand {
        name: "rename",
        forms: &[Form {
            hint: "@user <new_user_id>",
            description: "Change a registered user's user_id",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::rename_command,
    },
    ServerCommand {
        name: "role",
        forms: &[Form {
            hint: "@user [<role>]",
            description: "Show a user's roles, or give or take away one (admin, mod and bot act as such; friend lets them use /emoji; any other is a label)",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::role_command,
    },
    ServerCommand {
        name: "server",
        forms: &[
            Form {
                description: "Show this server's title, description, and avatar",
                ..FORM
            },
            Form {
                words: "avatar",
                description: "Set this server's avatar from one attached image, or without one clear it back to the deployment's",
                uses: &[Field::Embeds],
                ..FORM
            },
            Form {
                words: "description",
                hint: "[<text>]",
                description: "Set this server's description, or without the text clear it back to the deployment's",
                ..FORM
            },
            Form {
                words: "title",
                hint: "[<text>]",
                description: "Set this server's title, or without the text clear it back to the deployment's",
                ..FORM
            },
        ],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::server_command,
    },
    ServerCommand {
        name: "toggle",
        // Feature::ALL's names (toggles_hint_names_every_feature).
        forms: &[Form {
            hint: "activity|uploads|presence|addmember|livetext",
            description: "Turn typing activity, uploads, user status (presence), users adding others to rooms (addmember), or live text (livetext: terminals and appends) off or on for everyone",
            ..FORM
        }],
        audience: Audience::Admins,
        forgives_params: true,
        writes: true,
        needs: None,
        run: State::toggle_command,
    },
    ServerCommand {
        name: "users",
        forms: &[
            Form {
                words: "dormant",
                description: "List this room's dormant members (inactive for DORMANT_ACCOUNT_DAYS), longest dormant first, at most 500: how long, when last seen, and how each signs in",
                uses: &[Field::RoomId],
                requires: &[Field::RoomId],
                ..FORM
            },
            Form {
                words: "online",
                description: "List this room's members connected now, at most 500: each connection's client, origin, sign-in and age",
                uses: &[Field::RoomId],
                requires: &[Field::RoomId],
                ..FORM
            },
        ],
        audience: Audience::Admins,
        forgives_params: true,
        // Cloudflare's admin commands are not `posting`: a read-only guest
        // is refused as a non-admin.
        writes: false,
        needs: None,
        run: State::users_command,
    },
    ServerCommand {
        name: "webhook",
        forms: &[
            Form {
                description: "Show your bot's webhooks: where they call, their state, and why they last failed",
                ..FORM
            },
            Form {
                words: "add",
                hint: "<url> [mentions,replies,private,joined,reactions] [full|thin]",
                description: "Register a webhook for your bot, and show the endpoint_id it answers the verification with",
                ..FORM
            },
            Form {
                words: "pause",
                description: "Stop your bot's webhooks calling, keeping their settings",
                ..FORM
            },
            Form {
                words: "remove",
                description: "Remove your bot's webhooks",
                ..FORM
            },
            Form {
                words: "resume",
                description: "Let your bot's paused webhooks call again, once verified",
                ..FORM
            },
        ],
        audience: Audience::Accounts,
        forgives_params: true,
        writes: true,
        needs: Some(Needs::Webhooks),
        run: State::webhook_command,
    },
];

/// A user_id as a command takes it: a leading `@` is allowed, as a client's
/// mention sends it (Appendix A.3).
pub(super) fn target(word: &str) -> &str {
    word.strip_prefix('@').unwrap_or(word)
}

/// The N user_ids a command takes (`target`), or `usage` as its error.
pub(super) fn user_id_args<'a, const N: usize>(
    args: &'a str,
    usage: &str,
) -> Result<[&'a str; N], RpcError> {
    let words: Vec<&str> = js_words(args).map(target).collect();
    words.try_into().map_err(|_| invalid_params(usage))
}

/// The longest prefix of `text` within `units` UTF-16 code units, as
/// JavaScript's `slice(0, units)` cuts it, with no ellipsis. Where the cut
/// falls inside a surrogate pair, JavaScript keeps a lone high surrogate,
/// which a Rust string cannot hold: the character is left out.
pub(super) fn utf16_prefix(text: &str, units: usize) -> String {
    let mut used = 0;
    let mut end = 0;
    for (at, ch) in text.char_indices() {
        used += ch.len_utf16();
        if used > units {
            break;
        }
        end = at + ch.len_utf8();
    }
    text[..end].to_owned()
}

/// Whether JavaScript's `\s` and `trim()` take `c` for whitespace, as
/// Cloudflare reads a command line: Unicode's White_Space, which Rust's
/// `char::is_whitespace` follows, less U+0085 and with U+FEFF.
pub(super) fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// The words of a command's arguments, as `split(/\s+/)` reads them from a
/// trimmed line: split on js_space, with no empty words.
pub(super) fn js_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(js_space).filter(|word| !word.is_empty())
}

/// Refuses a command a user_id that is not `what` (`a user here`, `a
/// registered user`), in Cloudflare's words and its 200-unit cut.
pub(super) fn no_user(user_id: &str, what: &str) -> RpcError {
    invalid_params(utf16_prefix(&format!("{user_id} is not {what}"), 200))
}

/// Renders a notice for the one connection it is queued on: unlogged,
/// without message_id or log_id (Appendix A.1).
pub(super) fn private_notice(r: &RoomState, text: &str) -> Object {
    private_notice_as(r, text, "markdown")
}

/// A private_notice in `format`: Cloudflare's throttle notices
/// (noticeThrottled) are "plain", every other notice "markdown".
pub(super) fn private_notice_as(r: &RoomState, text: &str, format: &str) -> Object {
    obj! {"method" => "message", "params" => obj! {
        "room_id" => r.id.as_str(),
        "from" => obj! {"user_id" => PRIVATE_NOTICE_ID, "name" => PRIVATE_NOTICE_NAME},
        "body" => obj! {"text" => text, "format" => format},
    }}
}

impl State {
    /// Runs a `command` request (§4.1). It takes the params of a new message
    /// and is never logged, broadcast, or saved: body.text is the command
    /// line, and mentions, reply_to, and embeds are arguments that notify no
    /// one. Without room_id it runs in the default room. The result is {}
    /// or, for new upload embeds, their write URLs; replies arrive as scoped
    /// system notices (Appendix A.1) and effects as the frames they cause,
    /// all before the result (§1).
    pub fn command_locked(
        &mut self,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        for name in ["message_id", "deleted"] {
            if req.params.contains_key(name) {
                return Err(invalid_params(format!(
                    "Commands do not take {name}, send it as a message instead"
                )));
            }
        }
        let mut room_id = parse_string(&req.params, "room_id", false)?;
        if !req.params.contains_key("room_id") {
            room_id = DEFAULT_ROOM_ID.into();
        }
        // As Cloudflare's handleCommand reads them: the rest of a message's
        // fields are a command's own to read, or not.
        let body = parse_object(&req.params, "body", false)?
            .ok_or_else(|| invalid_params("body must be an object"))?;
        let text = match body.get("text") {
            None => "",
            Some(text) => text
                .as_str()
                .ok_or_else(|| invalid_params("text must be a string"))?,
        };
        let line = text.trim_matches(js_space);
        let Some(user_id) = self.client_user(c) else {
            return Err(RpcError::new(
                CODE_DENIED,
                "Sign in before sending requests",
            ));
        };
        if self.visible_room_locked(&user_id, &room_id).is_none() {
            return Err(invalid_params("Unknown room"));
        }
        let Some(rest) = line.strip_prefix('/') else {
            return Err(invalid_params("Commands start with /; try /help").forgiven());
        };
        let (word, args) = rest.split_once(js_space).unwrap_or((rest, ""));
        // Names are case-sensitive (ext:command_list): `/Kick` is not `/kick`.
        let name = word;
        // A live text embed goes in a message, not a command.
        let live_embed = body
            .get("embeds")
            .map(Json::as_list)
            .unwrap_or(&[])
            .iter()
            .any(|embed| {
                embed
                    .as_object()
                    .and_then(|e| e.get("kind"))
                    .and_then(Json::as_str)
                    .and_then(super::live_text::LiveKind::parse)
                    .is_some()
            });
        // What follows the command word and its spaces, and one line break.
        let after = text.trim_start_matches(js_space);
        let after =
            after[after.find(js_space).unwrap_or(after.len())..].trim_start_matches([' ', '\t']);
        let after = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after);
        // In Cloudflare's dispatchCommand order: a command is looked up
        // among those available (one that is not is unknown), then
        // authorized, then a live text embed is refused, then a command
        // that writes is refused to a guest who may only read, then a form
        // that requires room_id.
        for command in SERVER_COMMANDS {
            if command.name == name && self.available(command) {
                if let Some(refusal) = command.audience.refusal(&self.users[&user_id], name) {
                    return Err(refusal);
                }
                if live_embed {
                    return Err(invalid_params(
                        "Terminal and append embeds go in a message (or use /embed-terminal or /embed-append)",
                    ));
                }
                if command.writes && self.read_only_guest(&user_id) {
                    return Err(RpcError::new(CODE_DENIED, GUEST_READ_ONLY));
                }
                // A form that acts only on a room the client names is not
                // run in the default room (ext:command_list, Uses).
                let words: Vec<&str> = js_words(args).collect();
                if let Some(form) = command.form_of(&words) {
                    if form.requires.contains(&Field::RoomId) && !req.params.contains_key("room_id")
                    {
                        return Err(invalid_params(format!(
                            "Send /{} from a room, with its room_id",
                            command.form_name(form)
                        ))
                        .forgiven());
                    }
                }
                let close_after = Cell::new(None);
                let cx = CommandCtx {
                    client: c,
                    user_id: &user_id,
                    room_id: &room_id,
                    body: &body,
                    params: &req.params,
                    args: args.trim_matches(js_space),
                    rest: after,
                    close_after: &close_after,
                };
                let result = (command.run)(self, &cx).map_err(|err| {
                    if command.forgives_params && err.code == CODE_INVALID_PARAMS {
                        err.forgiven()
                    } else {
                        err
                    }
                })?;
                c.send_result(req, result.clone().into());
                if let Some(why) = close_after.take() {
                    self.revoke_connection_locked(c.id, why);
                }
                return Ok((result.into(), true));
            }
        }
        Err(invalid_params(utf16_prefix(
            &format!("Unknown command /{word}; try /help"),
            200,
        ))
        .forgiven())
    }

    /// Whether a command is available now; one that is not is unknown.
    fn available(&self, command: &ServerCommand) -> bool {
        match command.needs {
            None => true,
            Some(Needs::Feature(feature)) => self.feature_on(feature),
            Some(Needs::Webhooks) => self.webhooks_on(),
        }
    }

    /// The commands offered to user_id now, each with the forms offered:
    /// those its audience and the features on allow, less what a read-only
    /// guest may not run, and none left with no form. /help and
    /// ext:command_list list these.
    fn offered_commands(&self, user_id: &str) -> Vec<(&'static ServerCommand, Vec<&'static Form>)> {
        let u = &self.users[user_id];
        let read_only = self.read_only_guest(user_id);
        SERVER_COMMANDS
            .iter()
            .filter(|command| !(command.writes && read_only))
            .filter(|command| command.audience.lists(u))
            .filter(|command| self.available(command))
            .map(|command| {
                let forms = command
                    .forms
                    .iter()
                    .filter(|form| match form.offered {
                        Offered::Always => true,
                        Offered::UploadsOn => self.feature_on(Feature::Uploads),
                        Offered::NotAdminUser => user_id != ADMIN_USER_ID,
                        Offered::Accounts => u.account(),
                        Offered::Never => false,
                    })
                    .collect();
                (command, forms)
            })
            .filter(|(_, forms): &(_, Vec<_>)| !forms.is_empty())
            .collect()
    }

    /// Replies with a ~private notice listing the forms of the commands the
    /// sender may run, one a line, admins' marked "(admin-only)".
    fn help_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c, room_id, ..
        } = *cx;
        let mut lines = Vec::new();
        for (command, forms) in self.offered_commands(cx.user_id) {
            let marked = if command.audience == Audience::Admins {
                " (admin-only)"
            } else {
                ""
            };
            for form in forms {
                lines.push(format!(
                    "- `{}`: {}{marked}",
                    command.form_usage(form),
                    markdown_text(form.description)
                ));
            }
        }
        c.enqueue(&private_notice(&self.rooms[room_id], &lines.join("\n")));
        Ok(Object::new())
    }

    /// Answers `ext:command_list` (extensions/ext_command_list.md): the
    /// forms /help lists, in its order, as data. Its params are ignored.
    pub fn command_list_locked(&self, c: &Arc<Client>) -> Result<(Json, bool), RpcError> {
        let user_id = self.user_of(c)?;
        let fields = |fields: &[Field]| -> Json {
            fields
                .iter()
                .map(|f| Json::from(f.name()))
                .collect::<Vec<_>>()
                .into()
        };
        let mut commands = Vec::new();
        for (command, forms) in self.offered_commands(&user_id) {
            for form in forms {
                let mut entry = obj! {
                    "name" => command.form_name(form),
                    "group" => command.group(),
                    "description" => form.description,
                };
                if !form.hint.is_empty() {
                    entry.insert("hint".into(), form.hint.into());
                }
                if !form.uses.is_empty() {
                    entry.insert("uses".into(), fields(form.uses));
                }
                if !form.requires.is_empty() {
                    entry.insert("requires".into(), fields(form.requires));
                }
                commands.push(Json::from(entry));
            }
        }
        Ok((obj! {"commands" => commands}.into(), false))
    }

    /// Takes exactly one upload embed, whose file becomes the sender's avatar
    /// when its write finishes (§4.8.6). The result carries the write URL.
    fn avatar_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c, body, ..
        } = *cx;
        let user_id = match js_words(cx.args).collect::<Vec<_>>().as_slice() {
            [] => cx.user_id,
            ["override", word] if !target(word).is_empty() => target(word),
            _ => return Err(invalid_params("Usage: /avatar, or /avatar override @user")),
        };
        let embeds = body.get("embeds").map(Json::as_list).unwrap_or(&[]);
        if !one_upload(embeds) {
            return Err(invalid_params(
                "Attach one image to /avatar as an upload embed",
            ));
        }
        let sender = &self.users[cx.user_id];
        let owned = !sender.bot()
            && self.users.get(user_id).and_then(|u| u.owner.as_deref()) == Some(cx.user_id);
        if user_id != cx.user_id && !sender.has_any_role(&["admin"]) && !owned {
            return Err(RpcError::new(
                CODE_DENIED,
                "Only an admin, or the owner of a bot, can set another user's avatar",
            ));
        }
        if !self.users.contains_key(user_id) {
            return Err(invalid_params(utf16_prefix(
                &format!("Unknown user {user_id}"),
                200,
            )));
        }
        self.charge_uploads_locked(cx.user_id, 1)?;
        let user_id = user_id.to_owned();
        Ok(self.new_image_write_locked(c, EmbedPurpose::Avatar(user_id)))
    }

    /// `/kick <user_id>` removes a user, an account or a guest, from the
    /// room of the command, as if they had left it (§4.2.2), and tells the
    /// admin who ran it with a ~private notice.
    fn kick_command(&mut self, cx: &CommandCtx) -> Result<Object, RpcError> {
        let CommandCtx {
            client: c,
            room_id,
            args,
            ..
        } = *cx;
        let user_id = cx.user_id.to_owned();
        let [target] = user_id_args(args, &usage("kick").message)?;
        if target.is_empty() {
            return Err(usage("kick"));
        }
        if target == user_id {
            return Err(RpcError::new(
                CODE_DENIED,
                "You can't kick yourself; leave the room instead",
            ));
        }
        if !self.leave_locked(target, room_id) {
            return Err(invalid_params(utf16_prefix(
                &format!("{target} is not in this room"),
                200,
            )));
        }
        c.enqueue(&private_notice(
            &self.rooms[room_id],
            &format!("Removed `{target}` from this room."),
        ));
        Ok(Object::new())
    }
}

impl Server {
    pub(crate) fn command(
        self: &Arc<Self>,
        c: &Arc<Client>,
        req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        self.lock().command_locked(c, req)
    }

    pub(crate) fn command_list(
        self: &Arc<Self>,
        c: &Arc<Client>,
        _req: &Request,
    ) -> Result<(Json, bool), RpcError> {
        self.lock().command_list_locked(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The forms say what ext:command_list allows: names of words one space
    /// apart, in order and each once; descriptions and hints not blank; and
    /// requires within uses, with no field twice.
    #[test]
    fn forms_say_what_the_extension_allows() {
        let mut names = Vec::new();
        for command in SERVER_COMMANDS {
            assert!(!command.forms.is_empty(), "/{} has no form", command.name);
            for form in command.forms {
                let name = command.form_name(form);
                assert!(
                    !name.is_empty()
                        && name
                            .split(' ')
                            .all(|w| !w.is_empty() && !w.contains(char::is_whitespace)),
                    "/{name} is not words one space apart"
                );
                assert!(
                    !form.description.trim().is_empty(),
                    "/{name} has no description"
                );
                assert_eq!(
                    form.hint,
                    form.hint.trim(),
                    "/{name} has a blank-edged hint"
                );
                for fields in [form.uses, form.requires] {
                    for (i, field) in fields.iter().enumerate() {
                        assert!(!fields[..i].contains(field), "/{name} repeats {field:?}");
                    }
                }
                for field in form.requires {
                    assert!(
                        form.uses.contains(field),
                        "/{name} requires {field:?} it does not use"
                    );
                }
                names.push(name);
            }
        }
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(names, sorted, "forms are alphabetical, each once");
    }

    #[test]
    fn toggles_hint_names_every_feature() {
        let toggle = SERVER_COMMANDS.iter().find(|c| c.name == "toggle").unwrap();
        let names: Vec<&str> = Feature::ALL.iter().map(|f| f.name()).collect();
        assert_eq!(toggle.forms[0].hint, names.join("|"));
    }

    #[test]
    fn usage_names_every_form() {
        assert_eq!(
            usage("logins").message,
            "Usage: /logins list, or /logins remove <n>"
        );
        assert_eq!(
            usage("passkeys").message,
            "Usage: /passkeys, or /passkeys remove <n>"
        );
        assert_eq!(
            usage("invite-device").message,
            "Usage: /invite-device add [<id>], /invite-device list, or /invite-device remove <id>"
        );
        assert_eq!(usage("kick").message, "Usage: /kick @user");
        assert_eq!(
            usage("users").message,
            "Usage: /users dormant, or /users online"
        );
    }

    #[test]
    fn help_writes_descriptions_as_plain_text() {
        assert_eq!(
            markdown_text("Use *x*, _y_, [a](b), `code`, ~z~, a|b, !#, <b> & \\"),
            "Use \\*x\\*, \\_y\\_, \\[a\\](b), \\`code\\`, \\~z\\~, a\\|b, \\!\\#, \\<b\\> \\& \\\\"
        );
    }

    /// The form a line names has the most words it starts with, exactly;
    /// a mistyped word names none but the name alone's.
    #[test]
    fn form_of_matches_words_exactly() {
        let server = SERVER_COMMANDS.iter().find(|c| c.name == "server").unwrap();
        let named = |args: &[&str]| server.form_of(args).map(|f| server.form_name(f));
        assert_eq!(named(&["title", "Mine"]).as_deref(), Some("server title"));
        assert_eq!(named(&["Title", "Mine"]).as_deref(), Some("server"));
        assert_eq!(named(&[]).as_deref(), Some("server"));
        let devices = SERVER_COMMANDS
            .iter()
            .find(|c| c.name == "invite-device")
            .unwrap();
        assert!(devices.form_of(&["ad"]).is_none());
        assert_eq!(
            devices
                .form_of(&["add", "phone"])
                .map(|f| devices.form_name(f))
                .as_deref(),
            Some("invite-device add")
        );
    }
}
