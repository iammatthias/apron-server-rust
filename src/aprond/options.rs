//! The `Options` of cmd/aprond/main.go and the subset of
//! github.com/jessevdk/go-flags that main.go uses: long names with group
//! namespaces (`--upload.max-mb`), `default` and `choice` tags, repeated list
//! flags whose first use replaces the default, `-h`/`--help`, and go-flags'
//! error texts and help layout.

use rust_stdlib::strconv;

/// The command line flags, which a TOML file given with `--config` can also
/// set. Each group's namespace is a flag prefix (`--upload.dir`) and a TOML
/// table (`[upload] dir = ...`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub config: String,
    pub print_config: bool,
    pub addr: String,
    pub static_dir: String,
    pub origins: Vec<String>,
    pub allow_any_origin: bool,
    pub public_url: String,
    pub terminal_viewer_url: String,
    pub max_connections: i64,
    pub max_listener_connections: i64,
    pub max_listed_members: i64,
    pub max_private_rooms: i64,
    pub read_receipts: bool,
    pub debug_addr: String,
    pub store: String,
    pub client_ip_header: String,
    pub welcome: String,
    pub roles: Vec<String>,
    pub admin_token_file: String,
    pub webauthn: WebAuthnOptions,
    pub upload: UploadOptions,
    pub email: EmailOptions,
    pub push: PushOptions,
    pub tls: TlsOptions,
    pub apple: AppleOptions,
    pub unfurl: UnfurlOptions,
    pub guest: GuestOptions,
    pub server: ServerOptions,
    pub history: HistoryOptions,
    pub frame: FrameOptions,
    pub limit: LimitOptions,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebAuthnOptions {
    pub rp_id: String,
    pub origins: Vec<String>,
    pub passkey_page: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadOptions {
    pub dir: String,
    pub max_mb: i64,
    pub max_avatar_kb: i64,
    pub types: Vec<String>,
    pub max_message_mb: i64,
    pub max_storage_mb: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmailOptions {
    pub enable: bool,
    pub sender: String,
    pub link_url: String,
    pub from: String,
    pub smtp_addr: String,
    pub smtp_user: String,
    pub smtp_password: String,
    pub smtp_insecure: bool,
    pub http_url: String,
    pub http_headers: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushOptions {
    pub disable: bool,
    pub allow_insecure: bool,
    pub hosts: Vec<String>,
    pub delay: String,
    pub vapid_private_key: String,
    pub vapid_subject: String,
    pub webhook_keys: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsOptions {
    pub domains: Vec<String>,
    pub addr: String,
    pub http_addr: String,
    pub cache_dir: String,
    pub email: String,
}

/// Its group comes last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleOptions {
    pub app_ids: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnfurlOptions {
    pub enable: bool,
    pub media_hosts: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestOptions {
    pub posting: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerOptions {
    pub title: String,
    pub description: String,
    pub avatar: String,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryOptions {
    pub retention: String,
}

/// apron-server-cloudflare's limits (docs/DEVIATIONS.md); 0 is unlimited.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LimitOptions {
    pub connections_per_ip: i64,
    pub guest_connections_per_ip: i64,
    pub connections_per_user: i64,
    pub admissions_per_ip_minute: i64,
    pub auth_attempts_per_ip_minute: i64,
    pub guest_posts_per_minute: i64,
    pub guest_posts_per_day: i64,
    pub posts_per_minute: i64,
    pub posts_per_day: i64,
    pub trusted_posts_per_minute: i64,
    pub trusted_posts_per_day: i64,
    pub ip_posts_per_minute: i64,
    pub ip_posts_per_day: i64,
    pub server_posts_per_minute: i64,
    pub server_posts_per_day: i64,
    pub room_lists_per_minute: i64,
    pub uploads_per_user_day: i64,
    pub uploads_per_day: i64,
    pub frames_per_connection_minute: i64,
    pub frames_per_ip_minute: i64,
    pub server_frames_per_minute: i64,
    pub policy_violations: i64,
    pub idle_changes_per_connection_minute: i64,
    pub status_changes_per_minute: i64,
    pub status_coalesce_seconds: i64,
    pub offline_grace_seconds: i64,
    pub presence_alarm_seconds: i64,
    pub guest_presence_alarm_seconds: i64,
    pub history_per_minute: i64,
    pub history_burst: i64,
    pub history_per_day: i64,
    pub ip_history_per_minute: i64,
    pub ip_history_burst: i64,
    pub ip_history_per_day: i64,
    pub server_history_per_day: i64,
    pub guest_history_depth: i64,
    pub registrations_per_ip_day: i64,
    pub registrations_per_day: i64,
    pub identities: i64,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameOptions {
    pub max_bytes: i64,
    pub max_text_bytes: i64,
    pub max_depth: i64,
    pub max_nodes: i64,
    pub max_id_bytes: i64,
}

/// A borrowed option field. `Int` is Go's `int` and `Int64` its `int64`;
/// both are 64 bits, and the Go type name shows in conversion errors.
pub enum Field<'a> {
    Str(&'a String),
    Bool(&'a bool),
    Int(&'a i64),
    Int64(&'a i64),
    List(&'a Vec<String>),
}

pub enum FieldMut<'a> {
    Str(&'a mut String),
    Bool(&'a mut bool),
    Int(&'a mut i64),
    Int64(&'a mut i64),
    List(&'a mut Vec<String>),
}

/// One option: its struct tags and its field.
pub struct Spec {
    pub long: &'static str,
    pub description: &'static str,
    pub defaults: &'static [&'static str],
    pub choices: &'static [&'static str],
    pub get: fn(&Options) -> Field<'_>,
    pub get_mut: fn(&mut Options) -> FieldMut<'_>,
}

/// A go-flags group: a struct field with `group` and `namespace` tags.
pub struct Group {
    pub name: &'static str,
    pub namespace: &'static str,
    pub options: &'static [Spec],
}

macro_rules! spec {
    ($long:literal, $kind:ident, $($field:ident).+, [$($default:literal),*], [$($choice:literal),*], $description:literal) => {
        Spec {
            long: $long,
            description: $description,
            defaults: &[$($default),*],
            choices: &[$($choice),*],
            get: |o| Field::$kind(&o.$($field).+),
            get_mut: |o| FieldMut::$kind(&mut o.$($field).+),
        }
    };
}

/// The groups in declaration order, as go-flags walks them for help and
/// main.go's printConfig walks them for TOML.
pub static GROUPS: &[Group] = &[
    Group {
        name: "Application Options",
        namespace: "",
        options: &[
            spec!("config", Str, config, [], [], "Load settings from a TOML file; flags given on the command line take precedence (use --print-config for an example)"),
            spec!("print-config", Bool, print_config, [], [], "Print the current settings as TOML and exit"),
            spec!("addr", Str, addr, ["127.0.0.1:8080"], [], "HTTP and WebSocket listen address; :8080 listens on every interface"),
            spec!("static-dir", Str, static_dir, [], [], "Directory containing the built frontend"),
            spec!("origin", List, origins, [], [], "Allowed WebSocket origin pattern; repeat for more (default: localhost, 127.0.0.1, and ::1)"),
            spec!("allow-any-origin", Bool, allow_any_origin, [], [], "Disable WebSocket origin checks"),
            spec!("public-url", Str, public_url, [], [], "External base URL of upload, file, and stream links, such as https://chat.example (default: each request's host, or https://<tls.domain>)"),
            spec!("terminal-viewer-url", Str, terminal_viewer_url, ["https://terminal.apron.chat/"], [], "Page that a browser opening a terminal's live text URL goes to, with the URL in its fragment: an http(s) URL without a fragment or user info, or empty for none, so browsers get the plain text (none for an http live text URL when it is https)"),
            spec!("max-connections", Int, max_connections, ["500"], [], "Maximum concurrent WebSockets; 0 is unlimited"),
            spec!("max-listener-connections", Int, max_listener_connections, [], [], "Maximum concurrent TCP connections on the listener, HTTP included; 0 is unlimited"),
            spec!("max-listed-members", Int, max_listed_members, ["1000"], [], "Members listed per room in room_list and room_update; a larger room lists its most recently active ones and member_count. 0 is unlimited"),
            spec!("max-private-rooms", Int, max_private_rooms, ["20"], [], "Top-level private rooms one user may be in at once, created or added to, such as on a public deployment; 0 is unlimited"),
            spec!("read-receipts", Bool, read_receipts, [], [], "Relay each user's read cursors to everyone in every room, and list them after room_list; without it they go to the user's own connections and, in a private room of at most 10 members, to its other members (read receipts)"),
            spec!("debug-addr", Str, debug_addr, [], [], "Listen address for unauthenticated pprof and expvar under /debug/, such as 127.0.0.1:6060; empty disables"),
            spec!("store", Str, store, [], [], "Where state is kept: sqlite:<path> for a SQLite database, or memory to keep nothing across restarts"),
            spec!("client-ip-header", Str, client_ip_header, [], [], "Request header a reverse proxy puts the client's address in, such as X-Forwarded-For (its last entry) or X-Real-IP, for per-client limits; set only behind a proxy that sets it, since a connection without it is refused. IPv6 clients are limited by their /56"),
            spec!("welcome", Str, welcome, [], [], "Markdown clients show on their sign-in screen (server.welcome), such as how this server's sign-in methods fit together (default: general's description, else a summary of how guests and sign-in work here)"),
            spec!("role", List, roles, [], [], "Grant a role to an account as role=user_id or role=email, such as admin=ada, once: the account keeps it until an admin takes it away; repeat for more. admin and mod (or moderator) may create top-level rooms"),
            spec!("admin-token-file", Str, admin_token_file, [], [], "File holding a token that signs in as the user admin from any origin, without a passkey; at least 16 bytes (default: $APRON_ADMIN_TOKEN; unset or empty disables it)"),
        ],
    },
    Group {
        name: "Passkeys",
        namespace: "webauthn",
        options: &[
            spec!("rp-id", Str, webauthn.rp_id, ["localhost"], [], "Passkey relying party domain; empty disables passkeys"),
            spec!("origin", List, webauthn.origins, ["http://localhost:5173", "http://localhost:8080"], [], "Exact frontend origin for passkeys; repeat for more. One outside --webauthn.rp-id is a WebAuthn related origin, which this server lists for browsers at /.well-known/webauthn on the rp-id host"),
            spec!("passkey-page", Str, webauthn.passkey_page, ["true"], ["true", "false"], "Serve the passkey page at /passkey on hosts that are --webauthn.rp-id or under it, and offer its URL in passkey begin results, so clients that cannot use the RP ID sign in with a passkey there"),
        ],
    },
    Group {
        name: "Uploads",
        namespace: "upload",
        options: &[
            spec!("dir", Str, upload.dir, [], [], "Directory holding uploaded files; upload files the store does not refer to are removed at start"),
            spec!("max-mb", Int64, upload.max_mb, ["5"], [], "Maximum size of one upload, in MiB"),
            spec!("max-avatar-kb", Int64, upload.max_avatar_kb, ["256"], [], "Maximum size of an /avatar image, in KiB"),
            spec!("type", List, upload.types, ["image/png", "image/jpeg", "image/gif", "image/webp", "audio/webm", "audio/ogg", "audio/mp4"], [], "Type an upload may be, as a MIME type, type/* or */*; repeat for more. A PNG, JPEG, GIF, WebP, WebM, Ogg or MP4 file is typed from its bytes, any other from its declared type"),
            spec!("max-message-mb", Int64, upload.max_message_mb, ["20"], [], "Maximum total size of one message's uploads, in MiB"),
            spec!("max-storage-mb", Int64, upload.max_storage_mb, ["1000"], [], "Total size of hosted uploads, in MiB, beyond which the oldest are removed from their messages"),
        ],
    },
    Group {
        name: "Email sign-in",
        namespace: "email",
        options: &[
            spec!("enable", Bool, email.enable, [], [], "Offer email sign-in (off by default)"),
            spec!("sender", Str, email.sender, ["smtp"], ["smtp", "http", "log"], "How email sign-in codes are delivered, with --email.enable: smtp sends them, http POSTs them to a mail API, log writes them to the server log (development only; refused with --public-url or --tls.domain)"),
            spec!("link-url", Str, email.link_url, [], [], "Page that sign-in links in emails open, such as https://chat.example/, with a sign-in token in its fragment (default: --public-url; empty sends codes without links)"),
            spec!("from", Str, email.from, [], [], "Sender address of sign-in emails, for --email.sender smtp or http"),
            spec!("smtp-addr", Str, email.smtp_addr, [], [], "SMTP relay as host:port, for --email.sender smtp: STARTTLS is required (such as :587), or TLS from the start on port 465"),
            spec!("smtp-user", Str, email.smtp_user, [], [], "SMTP user name; empty sends without authentication"),
            spec!("smtp-password", Str, email.smtp_password, [], [], "SMTP password"),
            spec!("smtp-insecure", Bool, email.smtp_insecure, [], [], "Send through a relay that does not offer STARTTLS, in cleartext (a relay on the same host only)"),
            spec!("http-url", Str, email.http_url, [], [], "Mail API that --email.sender http POSTs {\"from\", \"to\", \"subject\", \"text\"} to as JSON, such as https://api.cloudflare.com/client/v4/accounts/<account ID>/email/sending/send"),
            spec!("http-header", List, email.http_headers, [], [], "Header of each --email.sender http request, as Name: value, such as \"Authorization: Bearer <token>\"; repeat for more"),
        ],
    },
    Group {
        name: "Push",
        namespace: "push",
        options: &[
            spec!("disable", Bool, push.disable, [], [], "Do not offer push registration"),
            spec!("allow-insecure", Bool, push.allow_insecure, [], [], "Accept http push endpoints and ones on internal addresses, so any client can make the server POST into its network (tests only; refused with --public-url or --tls.domain)"),
            spec!("hosts", List, push.hosts, [], [], "Push service a webpush endpoint may name: a host name, a *.host suffix, or a standalone * for any; repeat for more (default: fcm.googleapis.com, *.push.services.mozilla.com, web.push.apple.com, *.push.apple.com and *.notify.windows.com)"),
            spec!("delay", Str, push.delay, ["30s"], [], "How long a message's push waits, so a user back at their screen by then is not pushed, from 0 (at once) to 60s"),
            spec!("vapid-private-key", Str, push.vapid_private_key, [], [], "Web Push VAPID private key, the P-256 scalar in base64url as web-push tools print it (default: one generated at the first start and kept in the store)"),
            spec!("vapid-subject", Str, push.vapid_subject, [], [], "Contact push services may use, a mailto: or https: URL, sent with Web Push (default: --public-url)"),
            spec!("webhook-key", List, push.webhook_keys, [], [], "Key that signs webhook calls, a whsk_ Ed25519 secret key; repeat to rotate, the newest first, at most 3 (default: one generated at the first start and kept in the store)"),
        ],
    },
    Group {
        name: "TLS",
        namespace: "tls",
        options: &[
            spec!("domain", List, tls.domains, [], [], "Serve HTTPS with Let's Encrypt certificates for this domain; repeat for more. Replaces --addr with --tls.addr"),
            spec!("addr", Str, tls.addr, [":443"], [], "HTTPS listen address when --tls.domain is set"),
            spec!("http-addr", Str, tls.http_addr, [":80"], [], "HTTP listen address for ACME challenges and redirects to HTTPS when --tls.domain is set"),
            spec!("cache-dir", Str, tls.cache_dir, [], [], "Directory caching certificates (default: aprond/autocert in the user cache directory)"),
            spec!("email", Str, tls.email, [], [], "Contact email given to Let's Encrypt"),
        ],
    },
    Group {
        name: "Apple",
        namespace: "apple",
        options: &[
            spec!("app-id", List, apple.app_ids, [], [], "iOS app allowed to use this server's passkeys, as <team ID>.<bundle ID>, listed in /.well-known/apple-app-site-association; repeat for more"),
        ],
    },
    Group {
        name: "Link previews",
        namespace: "unfurl",
        options: &[
            spec!("enable", Bool, unfurl.enable, [], [], "Fetch the pages that messages link to and attach their OpenGraph previews, with images hosted here; the server then requests any public http(s) URL a user posts (off by default)"),
            spec!("media-hosts", List, unfurl.media_hosts, [], [], "Host whose og image, video or audio a client's link embed may keep, at an https URL without credentials or a port: a host name, a *.host suffix, or a standalone * for any; repeat for more, or give an empty one for none (default: the image CDNs of YouTube, Vimeo, GitHub, X, Bluesky, Reddit, Wikimedia, Imgur, Twitch and Substack)"),
        ],
    },
    Group {
        name: "Guests",
        namespace: "guest",
        options: &[
            spec!("posting", Bool, guest.posting, [], [], "Let guests post, react, join, leave, and make rooms; without it they only read, and server.ext.settings says so"),
        ],
    },
    Group {
        name: "History",
        namespace: "history",
        options: &[
            spec!("retention", Str, history.retention, [], [], "Delete messages, reactions, and their uploads older than this, such as 168h, checking hourly; emptied threads and private rooms go, other rooms stay (default: keep forever)"),
        ],
    },
    Group {
        name: "Frames",
        namespace: "frame",
        options: &[
            spec!("max-bytes", Int, frame.max_bytes, ["32768"], [], "Largest WebSocket message a client may send, in bytes; a larger one closes the connection with 1009"),
            spec!("max-text-bytes", Int, frame.max_text_bytes, ["16384"], [], "Largest body.text of a message or command, in bytes"),
            spec!("max-depth", Int, frame.max_depth, ["8"], [], "Deepest nesting of objects and arrays in a frame, the frame itself at depth 1"),
            spec!("max-nodes", Int, frame.max_nodes, ["2048"], [], "Most JSON values in a frame, object keys not counted"),
            spec!("max-id-bytes", Int, frame.max_id_bytes, ["128"], [], "Longest request id, in bytes"),
        ],
    },
    Group {
        name: "Limits",
        namespace: "limit",
        options: &[
            spec!("connections-per-ip", Int, limit.connections_per_ip, ["32"], [], "Open WebSockets from one client address (an IPv4 address or an IPv6 /56); 0 is unlimited"),
            spec!("guest-connections-per-ip", Int, limit.guest_connections_per_ip, ["24"], [], "Open WebSockets from one client address that are not signed in to an account, guests included; 0 is unlimited"),
            spec!("connections-per-user", Int, limit.connections_per_user, ["8"], [], "Open WebSockets of one account; a sign-in past it closes the account's quiet or oldest connection; 0 is unlimited"),
            spec!("admissions-per-ip-minute", Int, limit.admissions_per_ip_minute, ["30"], [], "New WebSockets one client address may open a minute; 0 is unlimited"),
            spec!("auth-attempts-per-ip-minute", Int, limit.auth_attempts_per_ip_minute, ["64"], [], "auth requests one client address may send a minute, failed ones included; 0 is unlimited"),
            spec!("guest-posts-per-minute", Int, limit.guest_posts_per_minute, ["5"], [], "Posts of one client address's guests together a minute, as a burst refilled over the minute. A post is any message saved, reaction set changed, room saved, join, leave or profile change; 0 is unlimited"),
            spec!("guest-posts-per-day", Int, limit.guest_posts_per_day, ["200"], [], "Posts of one client address's guests together a UTC day; 0 is unlimited"),
            spec!("posts-per-minute", Int, limit.posts_per_minute, ["20"], [], "Posts of one account a minute; 0 is unlimited"),
            spec!("posts-per-day", Int, limit.posts_per_day, ["1000"], [], "Posts of one account a UTC day; 0 is unlimited"),
            spec!("trusted-posts-per-minute", Int, limit.trusted_posts_per_minute, ["100"], [], "Posts a minute of an account holding any role, in place of --limit.posts-per-minute, and of its client address when larger; 0 is unlimited"),
            spec!("trusted-posts-per-day", Int, limit.trusted_posts_per_day, ["4000"], [], "Posts a UTC day of an account holding any role, in place of --limit.posts-per-day, and of its client address when larger; 0 is unlimited"),
            spec!("ip-posts-per-minute", Int, limit.ip_posts_per_minute, ["120"], [], "Posts of everyone at one client address together a minute; 0 is unlimited"),
            spec!("ip-posts-per-day", Int, limit.ip_posts_per_day, ["5000"], [], "Posts of everyone at one client address together a UTC day; 0 is unlimited"),
            spec!("server-posts-per-minute", Int, limit.server_posts_per_minute, ["600"], [], "Posts of everyone on the server a minute; 0 is unlimited"),
            spec!("server-posts-per-day", Int, limit.server_posts_per_day, ["60000"], [], "Posts of everyone on the server a UTC day; 0 is unlimited"),
            spec!("room-lists-per-minute", Int, limit.room_lists_per_minute, ["6"], [], "room_list requests of one user a minute, besides the first joined listing after each sign-in; 0 is unlimited"),
            spec!("uploads-per-user-day", Int, limit.uploads_per_user_day, ["30"], [], "New uploads of one user a UTC day: a message's upload embeds, /avatar, /emoji add and /server avatar; 0 is unlimited"),
            spec!("uploads-per-day", Int, limit.uploads_per_day, ["500"], [], "New uploads of everyone on the server a UTC day; 0 is unlimited"),
            spec!("frames-per-connection-minute", Int, limit.frames_per_connection_minute, ["120"], [], "WebSocket messages one connection may send in a rolling minute, past which it is closed with 1008; pings do not count; 0 is unlimited"),
            spec!("frames-per-ip-minute", Int, limit.frames_per_ip_minute, ["480"], [], "WebSocket messages one client address may send a minute, past which its connection is closed with 1013; 0 is unlimited"),
            spec!("server-frames-per-minute", Int, limit.server_frames_per_minute, ["5000"], [], "WebSocket messages everyone may send a minute, past which requests get retry_after and notifications are dropped; 0 is unlimited"),
            spec!("policy-violations", Int, limit.policy_violations, ["3"], [], "Malformed or invalid requests within a minute that close a connection with 1008; 0 never closes"),
            spec!("idle-changes-per-minute", Int, limit.idle_changes_per_connection_minute, ["12"], [], "Changes to idle with status of one connection in a rolling minute; coming back is never refused; 0 is unlimited"),
            spec!("status-changes-per-minute", Int, limit.status_changes_per_minute, ["6"], [], "Mute changes with status and status changes with me of one user together in a rolling minute; 0 is unlimited"),
            spec!("status-coalesce-seconds", Int, limit.status_coalesce_seconds, ["60"], [], "Seconds between the status changes of one user that others are sent, the latest winning; a change made with me goes at once; 0 to 60"),
            spec!("history-per-minute", Int, limit.history_per_minute, ["20"], [], "History pages one user may request a minute, after a burst of --limit.history-burst; 0 is unlimited"),
            spec!("history-burst", Int, limit.history_burst, ["60"], [], "History pages a quiet user may request at once"),
            spec!("history-per-day", Int, limit.history_per_day, ["3000"], [], "History pages one user may request a UTC day; 0 is unlimited"),
            spec!("ip-history-per-minute", Int, limit.ip_history_per_minute, ["60"], [], "History pages one client address may request a minute, after a burst of --limit.ip-history-burst; 0 is unlimited"),
            spec!("ip-history-burst", Int, limit.ip_history_burst, ["120"], [], "History pages a quiet client address may request at once"),
            spec!("ip-history-per-day", Int, limit.ip_history_per_day, ["30000"], [], "History pages one client address may request a UTC day; 0 is unlimited"),
            spec!("server-history-per-day", Int, limit.server_history_per_day, ["400000"], [], "History pages everyone may request a UTC day; 0 is unlimited"),
            spec!("guest-history-depth", Int, limit.guest_history_depth, ["200"], [], "How many records back from a room's newest a guest may page with history's before alone; 0 is unlimited"),
            spec!("offline-grace-seconds", Int, limit.offline_grace_seconds, ["60"], [], "Seconds a status change a closed connection caused waits, so a reconnect within them shows others nothing; 0 to 60"),
            spec!("presence-alarm-seconds", Int, limit.presence_alarm_seconds, ["15"], [], "A registered user's waiting status change, or timed mute's end, goes out at the next multiple of these seconds since the epoch, unless a frame, a WebSocket request or a close comes after it is due; 0 to 60, 0 for none"),
            spec!("guest-presence-alarm-seconds", Int, limit.guest_presence_alarm_seconds, ["60"], [], "The same for a guest, a multiple of --limit.presence-alarm-seconds; 0 to 60"),
            spec!("registrations-per-ip-day", Int, limit.registrations_per_ip_day, ["20"], [], "Registrations from one client address a UTC day: new accounts, by passkey, email or invite, new bots and passkeys added to an account; 0 is unlimited"),
            spec!("registrations-per-day", Int, limit.registrations_per_day, ["5000"], [], "Registrations of everyone on the server a UTC day; 0 is unlimited"),
            spec!("identities", Int, limit.identities, ["50000"], [], "Accounts and bots the server holds, past which a new one is refused with registration_closed; 0 is unlimited"),
        ],
    },
    Group {
        name: "Server",
        namespace: "server",
        options: &[
            spec!("title", Str, server.title, [], [], "Plain name clients show for this server, as server.title, unless an admin's /server title sets one (default: none, so clients show the server's address)"),
            spec!("description", Str, server.description, [], [], "CommonMark of at most 500 bytes saying what this server is about, as server.description, unless an admin's /server description sets one (default: general's description)"),
            spec!("avatar", Str, server.avatar, [], [], "Server icon, as server.avatar: an https: URL or a small data:image/{png,jpeg,gif,webp};base64, URL, unless an admin's /server avatar sets one"),
        ],
    },
];

const HELP_DESCRIPTION: &str = "Show this help message";

/// Long names with their namespace, such as `upload.max-mb`.
pub fn long_name(group: &Group, spec: &Spec) -> String {
    if group.namespace.is_empty() {
        spec.long.to_string()
    } else {
        format!("{}.{}", group.namespace, spec.long)
    }
}

fn specs() -> impl Iterator<Item = (&'static Group, &'static Spec)> {
    GROUPS
        .iter()
        .flat_map(|g| g.options.iter().map(move |s| (g, s)))
}

impl Spec {
    fn can_argument(&self, options: &Options) -> bool {
        !matches!((self.get)(options), Field::Bool(_))
    }

    fn is_signed_number(&self, options: &Options) -> bool {
        matches!((self.get)(options), Field::Int(_) | Field::Int64(_))
    }
}

/// go-flags' `ErrorType`, for the kinds this parser produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    ExpectedArgument,
    UnknownFlag,
    Marshal,
    Help,
    NoArgumentForBool,
    InvalidChoice,
}

/// go-flags' `*flags.Error`. For [`ErrorKind::Help`] the message is the help
/// text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagError {
    pub kind: ErrorKind,
    pub message: String,
}

impl std::fmt::Display for FlagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FlagError {}

fn flag_error(kind: ErrorKind, message: String) -> FlagError {
    FlagError { kind, message }
}

/// The error of an option's `Set`: go-flags' own errors, or a conversion
/// error that its callers wrap differently.
#[derive(Debug)]
pub enum SetError {
    Flag(FlagError),
    Convert(String),
}

/// Per-option state go-flags keeps on `*Option`.
#[derive(Clone, Copy, Default)]
struct State {
    /// Go's `preventDefault`: set by the command line.
    set_on_command_line: bool,
    clear_reference_before_set: bool,
}

/// go-flags' `*flags.Parser` over [`Options`].
pub struct Parser {
    /// The program name in the usage line, `path.Base(os.Args[0])`.
    pub name: String,
    pub options: Options,
    state: Vec<State>,
    default_literals: Vec<String>,
}

enum Target {
    Option(usize),
    Help,
}

impl Parser {
    pub fn new(name: &str, options: Options) -> Parser {
        let count = specs().count();
        Parser {
            name: name.to_string(),
            options,
            state: vec![State::default(); count],
            default_literals: vec![String::new(); count],
        }
    }

    /// go-flags' `FindOptionByLongName`: the option's index.
    pub fn find(&self, name: &str) -> Option<usize> {
        specs().position(|(g, s)| long_name(g, s) == name)
    }

    pub fn spec(&self, index: usize) -> (&'static Group, &'static Spec) {
        specs().nth(index).expect("option index in range")
    }

    /// Go's `option.IsSet() && !option.IsSetDefault()` after parsing.
    pub fn set_on_command_line(&self, index: usize) -> bool {
        self.state[index].set_on_command_line
    }

    /// go-flags' `Parser.ParseArgs`: parses `args` into the options and
    /// returns the arguments that are not options.
    pub fn parse_args<S: AsRef<str>>(&mut self, args: &[S]) -> Result<Vec<String>, FlagError> {
        for (i, (_, spec)) in specs().enumerate() {
            self.state[i].clear_reference_before_set = true;
            self.default_literals[i] = default_literal(spec, &self.options);
        }
        let mut args: std::collections::VecDeque<String> =
            args.iter().map(|a| a.as_ref().to_string()).collect();
        let mut rest = Vec::new();
        while let Some(arg) = args.pop_front() {
            if arg == "--" {
                rest.extend(args.drain(..));
                break;
            }
            if !argument_is_option(&arg) {
                rest.push(arg);
                continue;
            }
            let (name, is_long) = match arg.strip_prefix("--") {
                Some(name) => (name, true),
                None => (&arg[1..], false),
            };
            let (name, argument) = match name.find('=') {
                Some(pos) if is_long || pos == 1 => {
                    (&name[..pos], Some(name[pos + 1..].to_string()))
                }
                _ => (name, None),
            };
            if is_long {
                let target = if name == "help" {
                    Target::Help
                } else {
                    match self.find(name) {
                        Some(i) => Target::Option(i),
                        None => {
                            return Err(flag_error(
                                ErrorKind::UnknownFlag,
                                format!("unknown flag `{name}'"),
                            ))
                        }
                    }
                };
                self.parse_option(&mut args, target, argument)?;
            } else {
                // The only short option is -h, which takes no argument, so
                // go-flags' splitShortConcatArg never splits.
                let mut argument = argument;
                for c in name.chars() {
                    if c != 'h' {
                        return Err(flag_error(
                            ErrorKind::UnknownFlag,
                            format!("unknown flag `{c}'"),
                        ));
                    }
                    self.parse_option(&mut args, Target::Help, argument.take())?;
                }
            }
        }
        for i in 0..self.state.len() {
            if self.state[i].set_on_command_line {
                continue;
            }
            let (_, spec) = self.spec(i);
            if !spec.defaults.is_empty() {
                empty((spec.get_mut)(&mut self.options));
                for d in spec.defaults {
                    self.set(i, Some(d)).map_err(|e| self.marshal_error(i, e))?;
                }
                self.state[i].set_on_command_line = false;
            }
        }
        Ok(rest)
    }

    fn parse_option(
        &mut self,
        args: &mut std::collections::VecDeque<String>,
        target: Target,
        argument: Option<String>,
    ) -> Result<(), FlagError> {
        let index = match target {
            Target::Help => {
                if argument.is_some() {
                    return Err(flag_error(
                        ErrorKind::NoArgumentForBool,
                        "bool flag `-h, --help' cannot have an argument".to_string(),
                    ));
                }
                return Err(flag_error(ErrorKind::Help, self.write_help()));
            }
            Target::Option(i) => i,
        };
        let (group, spec) = self.spec(index);
        let flag = format!("--{}", long_name(group, spec));
        if !spec.can_argument(&self.options) {
            if argument.is_some() {
                return Err(flag_error(
                    ErrorKind::NoArgumentForBool,
                    format!("bool flag `{flag}' cannot have an argument"),
                ));
            }
            return self
                .set(index, None)
                .map_err(|e| self.marshal_error(index, e));
        }
        let arg = match argument {
            Some(arg) => arg,
            None => {
                let Some(arg) = args.pop_front() else {
                    return Err(flag_error(
                        ErrorKind::ExpectedArgument,
                        format!("expected argument for flag `{flag}'"),
                    ));
                };
                let signed_number = spec.is_signed_number(&self.options)
                    && arg.len() > 1
                    && arg.as_bytes()[1].is_ascii_digit();
                if argument_is_option(&arg) && !signed_number {
                    return Err(flag_error(
                        ErrorKind::ExpectedArgument,
                        format!("expected argument for flag `{flag}', but got option `{arg}'"),
                    ));
                }
                if arg == "--" {
                    return Err(flag_error(
                        ErrorKind::ExpectedArgument,
                        format!("expected argument for flag `{flag}', but got double dash `--'"),
                    ));
                }
                arg
            }
        };
        let arg = if arg.starts_with('"') {
            match strconv::unquote(&arg) {
                Ok(unquoted) => String::from_utf8_lossy(&unquoted).into_owned(),
                Err(e) => return Err(self.marshal_error(index, SetError::Convert(e.to_string()))),
            }
        } else {
            arg
        };
        self.set(index, Some(&arg))
            .map_err(|e| self.marshal_error(index, e))
    }

    /// go-flags' `marshalError`: a conversion error, with the flag and its
    /// expected Go type.
    fn marshal_error(&self, index: usize, err: SetError) -> FlagError {
        match err {
            SetError::Flag(e) => e,
            SetError::Convert(text) => {
                let (group, spec) = self.spec(index);
                let expected = match (spec.get)(&self.options) {
                    Field::Str(_) => "string",
                    Field::Bool(_) => "bool",
                    Field::Int(_) => "int",
                    Field::Int64(_) => "int64",
                    Field::List(_) => "[]string",
                };
                flag_error(
                    ErrorKind::Marshal,
                    format!(
                        "invalid argument for flag `--{}' (expected {expected}): {text}",
                        long_name(group, spec)
                    ),
                )
            }
        }
    }

    /// go-flags' `Option.Set`. A `None` value sets a bool to true.
    pub fn set(&mut self, index: usize, value: Option<&str>) -> Result<(), SetError> {
        let (group, spec) = self.spec(index);
        let state = &mut self.state[index];
        let clear = state.clear_reference_before_set;
        state.set_on_command_line = true;
        state.clear_reference_before_set = false;
        if clear {
            if let FieldMut::List(list) = (spec.get_mut)(&mut self.options) {
                list.clear();
            }
        }
        if !spec.choices.is_empty() {
            let value = value.unwrap_or_default();
            if !spec.choices.contains(&value) {
                let (last, init) = spec.choices.split_last().expect("choices not empty");
                let mut allowed = init.join(", ");
                if spec.choices.len() > 1 {
                    allowed += " or ";
                    allowed += last;
                }
                return Err(SetError::Flag(flag_error(
                    ErrorKind::InvalidChoice,
                    format!(
                        "Invalid value `{value}' for option `--{}'. Allowed values are: {allowed}",
                        long_name(group, spec)
                    ),
                )));
            }
        }
        let value = value.unwrap_or_default();
        match (spec.get_mut)(&mut self.options) {
            FieldMut::Str(s) => *s = value.to_string(),
            FieldMut::Bool(b) => {
                *b = value.is_empty()
                    || strconv::parse_bool(value).map_err(|e| SetError::Convert(e.to_string()))?
            }
            FieldMut::Int(n) | FieldMut::Int64(n) => {
                *n = strconv::parse_int(value, 0, 64)
                    .map_err(|e| SetError::Convert(e.to_string()))?
            }
            FieldMut::List(list) => list.push(value.to_string()),
        }
        Ok(())
    }

    /// Marks an option as not given on the command line, after
    /// [`Parser::set`] applies a value from elsewhere.
    pub(crate) fn clear_command_line_mark(&mut self, index: usize) {
        self.state[index].set_on_command_line = false;
    }

    /// go-flags' `Parser.WriteHelp`, with the 80 columns it uses when
    /// standard input is not a terminal.
    pub fn write_help(&self) -> String {
        const COLUMNS: usize = 80;
        let mut max_long_len = HELP_LONG.len();
        for (g, s) in specs() {
            let mut l = long_name(g, s).chars().count();
            if !s.choices.is_empty() {
                l += format!("[{}]", s.choices.join("|")).chars().count();
            }
            max_long_len = max_long_len.max(l);
        }
        // go-flags' descriptionStart with a short option (-h) present.
        let desc_start = max_long_len + 2 + 2 + 4 + 2;
        let mut out = format!("Usage:\n  {} [OPTIONS]\n", self.name);
        let write_option = |out: &mut String,
                            short: bool,
                            long: &str,
                            arg: Option<&str>,
                            description: &str,
                            default: &str| {
            let mut line = String::from("  ");
            line += if short { "-h, " } else { "    " };
            line += "--";
            line += long;
            if let Some(arg) = arg {
                line += "=";
                line += arg;
            }
            let written = line.len();
            out.push_str(&line);
            out.push_str(&" ".repeat(desc_start.saturating_sub(written)));
            let description = if default.is_empty() {
                description.to_string()
            } else {
                format!("{description} (default: {default})")
            };
            out.push_str(&wrap_text(
                &description,
                COLUMNS - desc_start,
                &" ".repeat(desc_start),
            ));
            out.push('\n');
        };
        let mut index = 0;
        for group in GROUPS {
            out.push_str(&format!("\n{}:\n", group.name));
            for spec in group.options {
                let choices = if spec.choices.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", spec.choices.join("|"))
                };
                let arg = spec.can_argument(&self.options).then_some(choices.as_str());
                write_option(
                    &mut out,
                    false,
                    &long_name(group, spec),
                    arg,
                    spec.description,
                    &self.default_literals[index],
                );
                index += 1;
            }
        }
        out.push_str("\nHelp Options:\n");
        write_option(&mut out, true, HELP_LONG, None, HELP_DESCRIPTION, "");
        out
    }
}

const HELP_LONG: &str = "help";

fn empty(field: FieldMut<'_>) {
    match field {
        FieldMut::Str(s) => s.clear(),
        FieldMut::Bool(b) => *b = false,
        FieldMut::Int(n) | FieldMut::Int64(n) => *n = 0,
        FieldMut::List(l) => l.clear(),
    }
}

/// go-flags' `updateDefaultLiteral`: the `default` tags, or else the value
/// the field holds before parsing.
fn default_literal(spec: &Spec, options: &Options) -> String {
    if !spec.defaults.is_empty() {
        return spec
            .defaults
            .iter()
            .map(|d| quote_if_needed(d))
            .collect::<Vec<_>>()
            .join(", ");
    }
    match (spec.get)(options) {
        Field::Bool(_) => String::new(),
        Field::Str(s) => s.clone(),
        Field::Int(n) | Field::Int64(n) if *n != 0 => n.to_string(),
        Field::Int(_) | Field::Int64(_) => String::new(),
        Field::List(l) if l.is_empty() => String::new(),
        Field::List(l) => format!("[{}]", l.join(", ")),
    }
}

fn quote_if_needed(s: &str) -> String {
    if s.chars().all(strconv::is_print) {
        s.to_string()
    } else {
        strconv::quote(s)
    }
}

/// go-flags' `argumentIsOption` on Unix.
fn argument_is_option(arg: &str) -> bool {
    let b = arg.as_bytes();
    (b.len() > 1 && b[0] == b'-' && b[1] != b'-')
        || (b.len() > 2 && b[0] == b'-' && b[1] == b'-' && b[2] != b'-')
}

/// go-flags' `wrapText`, byte for byte, including its hyphenated break of a
/// word longer than the line.
pub fn wrap_text(s: &str, l: usize, prefix: &str) -> String {
    let l = l.max(10);
    let mut ret: Vec<u8> = Vec::new();
    for line in s.split('\n') {
        let mut retline: Vec<u8> = Vec::new();
        let mut line = line.trim().as_bytes().to_vec();
        while line.len() > l {
            let mut suffix: &[u8] = b"";
            let pos = match line[..l].iter().rposition(|&c| c == b' ') {
                Some(pos) => pos,
                None => {
                    suffix = b"-\n";
                    l - 1
                }
            };
            if !retline.is_empty() {
                retline.push(b'\n');
                retline.extend_from_slice(prefix.as_bytes());
            }
            retline.extend_from_slice(trim_bytes(&line[..pos]));
            retline.extend_from_slice(suffix);
            line = trim_bytes(&line[pos..]).to_vec();
        }
        if !line.is_empty() {
            if !retline.is_empty() {
                retline.push(b'\n');
                retline.extend_from_slice(prefix.as_bytes());
            }
            retline.extend_from_slice(&line);
        }
        if !ret.is_empty() {
            ret.push(b'\n');
            if !retline.is_empty() {
                ret.extend_from_slice(prefix.as_bytes());
            }
        }
        ret.extend_from_slice(&retline);
    }
    String::from_utf8_lossy(&ret).into_owned()
}

fn trim_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &b[start..end]
}
