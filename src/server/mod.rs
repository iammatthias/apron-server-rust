//! The Apron server: the WebSocket protocol handlers and the state they
//! share.

pub mod activity;
pub mod admin;
pub mod bots;
pub mod client;
pub mod commands;
pub mod config;
pub mod custom_emoji;
pub mod dedup;
pub mod devices;
pub mod dispatch;
pub mod editors;
pub mod email;
pub mod embeds;
pub mod emoji;
pub mod history;
pub mod host_list;
pub mod invites;
pub mod limits;
pub mod list_dormant;
pub mod live_text;
pub mod media_types;
mod merge;
pub mod messages;
pub mod metadata;
pub mod oauth;
pub mod outbound;
pub mod passkey_page;
pub mod passkeys;
pub mod persist;
pub mod protocol;
pub mod purge;
pub mod push;
pub mod push_delivery;
pub mod remap;
pub mod rename;
pub mod restore;
pub mod retention;
pub mod room_list;
pub mod room_set;
pub mod rooms;
#[allow(clippy::module_inception)]
pub mod server;
pub mod server_frame;
pub mod sign_in_page;
pub mod sign_ins;
pub mod status;
pub mod toggles;
pub mod tokens;
pub(crate) mod unfurl;
pub mod unread;
pub mod uploads;
pub mod user_ids;
pub mod users;
pub mod wake;
pub mod webauthn;
pub mod webhook;
pub mod webhook_calls;
pub mod webhook_command;
pub mod webhook_filters;
pub mod webhooks;
pub mod webpush;

#[cfg(test)]
mod tests;

pub use config::{default_config, Config};
pub use server::{open, Server, State};
