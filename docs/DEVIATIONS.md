# Deviations

This file lists every known way a client can tell this server from
apron-server-cloudflare, the reference: its `SPEC.md` and its behavior,
with its defaults. Each section names the server it compares against.

- [Deviations from apron-server-cloudflare](#deviations-from-apron-server-cloudflare)
  lists where both servers do the same job and this one does it
  differently.
- [Extensions and choices where Cloudflare is silent](#extensions-and-choices-where-cloudflare-is-silent)
  lists what apron-server-cloudflare does not have. apron-server-go is the
  fallback there, and its behavior is named where this server differs from
  it.

When this server matches apron-server-cloudflare in an area, delete that
section. A client-visible difference that is not listed here is a bug.

## Deviations from apron-server-cloudflare

### `server.agent`

**Reference.** apron-server-cloudflare sends `apron-cloudflare-demo/9`.

**This server.** Sends `apron-rust/9`.

**Why.** The agent names the implementation. Clients key nothing on it.
`apron` carries the protocol version.

### Display names (§3.3)

**Reference.** apron-server-cloudflare trims a name and refuses one longer
than 80 code points or 320 bytes with `too_large`. It does not normalize
the name.

**This server.** Drops Cc, Cf, Co and Cs characters, maps Zs to a space,
collapses and trims spaces, and cuts the name to 64 code points instead of
refusing it. It does not apply NFKC or the PRECIS FreeformClass check, so a
name with fullwidth letters is kept as sent.

**Why.** The cleanup follows the PRECIS Nickname profile (RFC 8266) that
apron-server-go applies. rust-stdlib has no Unicode normalization, and a
third-party crate needs the owner's approval. The Go test
`TestNamesAreNormalized` is ignored for this reason.

### Account user_ids from a guest's passkey registration (§3.2, §3.3.3)

**Reference.** apron-server-cloudflare gives a guest that registers a
passkey a new account, `<slug>_<4 digits>` or `u_<random>`, with an NFKD
slug of the requested name (auth.ts `userIdSlug`, `candidateUserIdFor`).
It keeps guest memberships out of the log, so the rooms see no guest
leaves.

**This server.** Picks the user_id the same way, with these differences:

- The slug skips NFKD, so `Zoë Ångström` gives `zo_ngstr_m` here and
  `zoe_angstrom` on Cloudflare. A fullwidth letter is a separator.
- The slug also refuses `user`, the prefix of email accounts.
- The taken check ignores case and covers room names and `--role` holders.
  A renamed or purged user_id stays in `used_ids`, so it is taken too.
- A name over 64 code points is cut, not refused with `too_large`.
- The guest's leaves are logged and go to the rooms' other members before
  the account's joins, each join with the account's status. Everyone in
  those rooms then gets `user` `{new, old}`.
- A passkey added to an existing account names the user in the creation
  options as apron-server-go does. Cloudflare's `user.name` is the
  account's user_id.
- What a Cloudflare guest cannot hold (mutes, pushes, avatar) stays with the
  retired guest.

Accounts made before 2026-10-28 keep `guest_<n>` user_ids until an admin
moves them with `/rename` (docs/PORT.md, Migrating a guest_<n> account).

**Why.** The owner chose Cloudflare's user_ids on 2026-10-28. The
differences come from logging guest memberships and from the missing
Unicode normalization. Two Go Playwright tests fail by design
(`tools/interop/expected-failures.md`).

### Guests (§3.2, §3.3)

**Reference.** apron-server-cloudflare denies a guest's `me` with `ext`
with `Only registered users keep ext`.

**This server.** Says `Only registered users may change their profile`. The switch is
`--guest.posting` (`[guest] posting = true`) instead of `GUEST_POSTING`. A
malformed requested `user_id` is still `invalid_params`. A guest may mute
with `status`, which Cloudflare denies with `Only registered users can
mute`.

**Why.** The texts and guest mutes predate the reference.

### Passkey attestation formats

**Reference.** apron-server-cloudflare verifies registrations with
`@simplewebauthn/server`, which verifies every attestation format that
library supports.

**This server.** Verifies `none` and `packed` self attestation only. The
other formats fail with `Passkey verification failed`.

**Why.** Both servers request no attestation (`attestationType: "none"`),
so a conforming client sends `none` or self attestation. Porting the X.509,
TPM and SafetyNet checks would serve only clients that ignore the
preference (docs/PORT.md).

### `/logins` (§4.1)

**Reference.** apron-server-cloudflare's `/logins` lists passkeys and
Ethereum or Bluesky sign-ins, and always knows when each was added and
last used. Its forms read "List the ways you sign in: passkeys, and
Ethereum or Bluesky accounts" and "Remove one of the ways you sign in, but
not the last". An account with none is told "Your account has no way to
sign in but this session. Add another way to sign in while signed in."

**This server.**

- Lists passkeys only. Its forms read "List the passkeys you sign in with"
  and "Remove one of your passkeys, but not the last".
- Leaves out the email sign-in address, which neither counts as a way to
  sign in for removal nor can be removed here.
- Tells an account with no passkey "Your account has no passkey. Register
  one while signed in to add it."
- Shows `unknown` for both days of a passkey stored before these times
  were kept.

**Why.** This server has no Ethereum or Bluesky sign-in, and Cloudflare has
no email sign-in ([Email sign-in](#email-sign-in-411)). The times did not
exist when the older passkeys were stored.

### Session tokens (§3.2)

**Reference.** apron-server-cloudflare denies an expired or unknown passkey
session token with `Session expired; sign in with your passkey`, and one
presented from an origin not configured for passkeys with `Frontend origin
is not configured for passkeys`.

Cloudflare keeps every session until it expires.

**This server.** Has the same 30-day lifetime and renewal, and says
`Session expired; sign in again` in both cases. An account keeps at most
100 sessions: a sign-in past that forgets the ones that expire soonest,
which were used least recently, and their tokens no longer resume.

**Why.** An email sign-in makes the same sessions here
([Email sign-in](#email-sign-in-411)), so the text names no passkey. Every
sign-in adds a session, and Cloudflare's budgets bound what its store
holds; here nothing else does, so an account signing in again and again
could grow the store without end. apron-server-go bounds it the same way.

### Identity switching (§3.2)

**Reference.** apron-server-cloudflare denies a passkey login, or a
session, bot, device or invite token, on a connection already signed in to
an account, with `You are already signed in, reconnect to switch
accounts`.

**This server.** Denies it for invite and join tokens only. A passkey login
or a session, bot or device token signs the connection in as that user
instead. A code from the passkey page is the exception: on a connection
signed in to an account, a sign-in or new-account code is denied with
Cloudflare's text and kept for a connection that can take it
([The passkey page](#the-passkey-page-4101-4123---webauthnpasskey-page)).

**Why.** apron-server-go switched identities on one connection, and the
iOS client Ladle switches with its device token (see
[`/invite-device`](#invite-device-41-32)).

### The passkey page (§4.10.1, §4.12.3), `--webauthn.passkey-page`

**Reference.** apron-server-cloudflare serves the passkey page at
`/passkey` on hosts that are the RP ID or under it (`AUTH_PASSKEY_PAGE`,
default on with passkeys). The same pages serve `/oauth/authorize`, its
token endpoint and metadata, the `external` scheme with Ethereum and
Bluesky, and a legacy RP ID. With `signalUnknownPasskeys` on, the page
tells a passkey no account has from one that fails.

**This server.** Serves the passkey page, its begin and finish, and
`webauthn` codes the same way, with these differences:

- The switch is `--webauthn.passkey-page` (`passkey-page` under
  `[webauthn]`), `true` or `false`, default `true`.
- A `webauthn` register begin from a connection that is not signed in gets
  `external` alone, without a ceremony, even from one of
  `--webauthn.origin`. A registration in the client still needs a guest
  first ([Account user_ids](#account-user_ids-from-a-guests-passkey-registration-32-333)).
  Where the page is not offered, it is still denied with `Sign in as a
  guest before adding a passkey`. A code from the page creates an account
  on any connection.
- Codes, page ceremonies and addition handles are capped at 10,000 each.
  Past the cap a begin's addition is refused with `retry_after` (`Too many
  sign-ins in progress`), and the page answers 503 `Something went wrong.
  Try again.`.
- The answer a repeated finish gets is kept in memory only. After a
  restart, the same finish again gets `This passkey request expired. Try
  again.`.
- An unknown passkey is answered as any failed one, as Cloudflare answers
  it by default. There is no `unknown_credential`.
- `redirect_uri` is parsed as Go parses URLs, so `https:evil.example` is
  refused. A browser's URL parser reads it as `https://evil.example/`.
- The server's origin, which the page runs on and codes name as
  `resource`, comes from `--public-url` or the request's host. Go's URL
  parser splits that address into scheme, host and port, and only then
  is the host written out as a browser's URL parser writes it: IPv4 in
  any number form, IPv6 compressed, names lowercased, the default port
  dropped. The split itself is Go's, not a browser's, so an address a
  browser reads differently gives another origin or none: for example
  `ws:example.org` and `ws:///example.org`, which a browser reads as host
  `example.org` and Go reads with no host. Of the hosts themselves, three
  kinds differ. A host that is not ASCII, such as `bücher.example` in
  `--public-url`, has no origin, so the page is not offered; a browser
  would use `xn--bcher-kva.example`. rust-stdlib has no public IDNA (its
  cookie jar's Punycode is internal and skips the IDNA mapping), and an
  origin left in Unicode would match nothing a browser sends. An `xn--`
  label is not checked, where a browser refuses one that is not valid
  Punycode. A host that Go's URL parser refuses has no origin either,
  where a browser would accept it: for example one with an ASCII
  percent-escape (`ch%41t.example`), `{` or a backquote.
- The page's title is the server title from `/server`, else
  `--server.title`, else `Apron`.
- There is no `/oauth/authorize`, token endpoint or metadata document.
  `external` stays unsupported, and there is no legacy RP ID
  (docs/PORT.md, The passkey page).

**Why.** The owner scoped phase 1 to the passkey page. Guests first is
this server's registration flow. The cap bounds what a stranger can make
the store hold, which Cloudflare's storage budget bounds there.

### Admin token (§3.2), `--admin-token-file`

**Reference.** apron-server-cloudflare reads the Worker secret
`APRON_ADMIN_TOKEN`.

**This server.** Reads the token at start from the file
`--admin-token-file` names, else from `$APRON_ADMIN_TOKEN`, without
surrounding whitespace. A token shorter than 16 bytes stops the server.
Only its SHA-256 is kept. If the store already holds a different user
`admin`, made before the user_id was reserved, the token fails with
`internal_error`.

**Why.** A file keeps the token out of `--print-config`. The length check
guards a token anyone on the internet may try.

### `/invite-token` (§4.1, §3.2)

**Reference.** apron-server-cloudflare's notice links to the URL the
connection reached.

**This server.** Links to the `/ws` endpoint under `--public-url`, or the
first `--tls.domain`. Without one, the notice has no link line. A user_id
that `--role` grants is free for `/invite-token`, and the new account gets
the granted roles.

**Why.** This server builds links one way for every command, from
configuration and not from the request's `Host`, so it never links to an
address it may not be reachable at.

### `/invite-code` and `server.signup` (§3.2, §4.1, Appendix B)

**Reference.** apron-server-cloudflare lists `signup` as `webauthn` and
`token`, refuses a sign-up `name` over the limit with `too_large`, and
reserves storage budget before each sign-up.

**This server.** `signup` lists `webauthn` where passkeys are offered,
`email` where email sign-in is on, and always `token`. A long `name` is cut.
The link follows `--public-url`, as for `/invite-token`. `server.welcome`
does not mention invite tokens. There is no storage budget.

**Why.** Email sign-in exists only here. A sign-up runs as one step under
the state lock, so uses never exceed the count without a budget.

### `/invite-device` (§4.1, §3.2)

**Reference.** apron-server-cloudflare closes a replaced or removed
token's connections with close code 1008 and deletes all of the account's
push registrations. Its link names the URL the connection reached. A
connection already signed in that presents a device token is `denied`, so
a connection counts as signed in with the credential of its one sign-in.

**This server.** Closes them as described in
[Closing a connection](#closing-a-connection). The link follows
`--public-url`, as for `/invite-token`. A connection already signed in
may present a device token, which switches it as a session token would.
A replacement or a removal deletes only the push registrations made under
the old token. A registration stored before the server recorded the token
is kept. A connection that signed in with a device token keeps counting as
signed in with it after a later session token, as after adding a passkey.

**Why.** A native client (the iOS app Ladle) signs in with these tokens.
Keeping the account's other devices' registrations keeps their pushes
working. A connection that signed in with a device token is still that
device after it switches.

### `/invite-reset` (§4.1, §3.2)

**Reference.** apron-server-cloudflare closes the user's connections with
close code 1008. Its link names the URL the connection reached. A passkey
login whose proof was being verified when the reset ran is `denied` with
`This passkey is no longer on the account`.

**This server.** Closes them as described in
[Closing a connection](#closing-a-connection). The link follows
`--public-url`, as for `/invite-token`. A login that finishes after the
reset, with a passkey it removed, fails as any unknown passkey does
(`denied`, `Passkey verification failed`). The user keeps their email
address, so email sign-in still works for them.

**Why.** A ceremony here finishes under the state lock, so no reset lands
while one is verifying. An email address is the account's, like its posts
and roles, and proves its owner with a code, which a stolen token does not
give.

### `/invite-bot` and bot users (§4.1, §3.2, §3.3)

**Reference.** apron-server-cloudflare ends the token notice with a `Say
hello when you join and listen for messages, reply to messages that
mention you` line and closes the bot's connections with 1008, those a
webhook call's token signed in included.

**This server.**

- No `Say hello` line, so bots do not greet rooms.
- The bot's connections close as described in
  [Closing a connection](#closing-a-connection).
- The `Connect to` line names the `/ws` endpoint under `--public-url`, and
  reads `Connect to this server's WebSocket URL` without one.
- If `bot_<owner>` is held by someone else, a user_id taken before the
  prefix was reserved, `/invite-bot` is `denied`.

### Idle bot sweep (§3.2)

**Reference.** apron-server-cloudflare runs the sweep from its alarm at most
daily and closes a swept bot's connections with 1008.

**This server.** Runs it from the hourly maintenance thread. A swept bot's
connections get a connection-level `denied` error (`Signed out after 60 days
without signing in or posting`) and close. Its push registrations go too. A
bot stored before activity was kept counts as active from the first start
that keeps it.

**Why.** The hourly thread already exists. The close follows
[Closing a connection](#closing-a-connection).

### Account upkeep (SPEC §5; Cloudflare's configuration, Server tiers)

The hourly maintenance thread marks idle accounts dormant after 60 days.
Cloudflare scans daily and can optionally delete dormant accounts or expire
unused device tokens. This server keeps dormant accounts and device tokens
until explicit removal. It reserves retired ids permanently and keeps the
identity changes used for replay. Upload retention is independent.

### Command error cuts (§4.1)

**Reference.** apron-server-cloudflare cuts the errors that quote what a
client typed to 200 UTF-16 code units: an unknown command, a user_id that
names no one (`/purge`, `/invite-reset`, `/rename`, `/merge-accounts`),
`/avatar override`'s unknown user and `/kick`'s user not in the room.
Where the cut falls inside a surrogate pair, the message ends in a lone
high surrogate, sent as an escape from `\uD800` through `\uDBFF`.

**This server.** Cuts at the same 200 units, but leaves the split
character out, so that message is one unit shorter.

**Why.** A Rust string holds only whole characters.

### `/users dormant` (SPEC §5)

**Reference.** apron-server-cloudflare's `/users dormant` says "Dormancy is
off on this server: set DORMANT_ACCOUNT_DAYS to turn it on." while
dormancy is off. Its `auth` lists `external (ethereum)` or
`external (bluesky)` for external sign-ins, and with `idleAccountSeconds`
set leaves out a device token unused that long. It leaves out an account
waking, signed in with its memberships not yet cleared.

**This server.**

- Dormancy is always on at 60 days, so the "off" notice never appears. The
  form's description still names `DORMANT_ACCOUNT_DAYS`, as Cloudflare's
  does.
- `auth` lists `email` for an account with an email sign-in address, after
  its passkeys. It never lists `external`, and lists every device token.
- An account stored as dormant before the time it went dormant was kept
  counts as dormant from 60 days after its last activity.

**Why.** This server has no dormancy setting, no external sign-in, and no
device token expiry ([Account upkeep](#account-upkeep-spec-5-cloudflares-configuration-server-tiers)).
Email sign-in exists only here, and an email-only account would otherwise
read `none`. Waking clears an account's dormancy at once, so no account is
waking.

### `/users online` (SPEC §5)

**Reference.** apron-server-cloudflare's `/users online` names how a
connection signed in as `guest`, `webauthn`, `external`, or a kind of
token. It leaves out a connection stale by `pingTimeoutSeconds` (after a
ping) or `unpingedTimeoutSeconds`, and counts push registrations not past
`pushExpiryDays` (7 days with dormancy off, the dormancy period with it
on).

**This server.**

- A connection that signed in by email says `via email`, whether its
  link's token came with scheme `email` or `token`. None says
  `via external`.
- A connection is stale, and left out, by this server's own rule, the one
  that closes it: after a ping, three ping intervals and the ping timeout
  with no frame; before one, `unpinged_timeout`.
- Push registrations count while not past the 60-day expiry, which is
  Cloudflare's with dormancy on at 60 days, and never its 7 days
  ([Push registration](#push-registration-49)).

**Why.** Email sign-in exists only here, and external sign-in only there
([Email sign-in](#email-sign-in-411)). The stale rule is this server's
own ([Liveness](#liveness-1-spec-3-socket-lifecycle)), and dormancy has no
setting here, so neither has push expiry.

### Closing a connection

**Reference.** apron-server-cloudflare closes a revoked, purged or swept
connection with WebSocket close code 1008 and a reason.

**This server.** Queues a connection-level error frame (no `id`, code
`denied`, the reason as its message) and then closes the TCP connection
without a close frame. Policy closes (frame rate, repeated violations,
authentication timeout) still use close code 1008. As on Cloudflare, the
server runs no frame the connection sends after the error is queued.

**Why.** The error frame tells the client why in the protocol. A close
handshake would wait on a peer that may not be reading, behind up to 128
queued batches.

### Liveness (§1; SPEC §3, Socket lifecycle)

**Reference.** apron-server-cloudflare advertises `server.ping` as 45
seconds and closes a connection that pinged and then sent nothing for 150
seconds. It cannot send WebSocket pings.

**This server.** Advertises 30 seconds and closes a connection that pinged
and then sent nothing for three intervals and the 10-second WebSocket ping
timeout, 100 seconds. It also sends WebSocket pings every interval and
closes a connection that misses a pong. A connection that never pings is
closed after 15 minutes without a frame, after the same `~private` notice
as Cloudflare's, and both closes use 1001 as Cloudflare's do.

**Why.** The interval and timeouts are Go's defaults, kept from the port.
WebSocket pings find a vanished peer that the protocol ping alone would
miss.

### Roles (§3.3), `--role`

**Reference.** apron-server-cloudflare stores roles with the identity and
changes them only with `/admin` and `/role`.

**This server.** Also seeds roles from `--role role=user_id` or
`role=email`. Each grant is given once, when the server starts or the
account is made, and the grants given are remembered, so a role an admin
took away does not come back at the next restart. `--role moderator=…`
grants `mod`. A malformed role name stops the server.
A grant for a user_id or email not yet taken goes to the first account to
take it, so on a server where anyone can sign up it is safe only for an
account that already exists; `/admin` from the admin token grants it
without that race.

**Why.** `--role` predates the reference.

### `/admin`, `/role`, `/kick`, `/help` and `ext:command_list` (§4.1, §3.3)

**Reference.** apron-server-cloudflare's `/help` and `ext:command_list`
list one form a line, alphabetically, with `/status`, `/history` and its
other commands among them. Its `/role` form names `threader` and says any
role raises posting limits. Every command's usage error names each of its
forms.

**This server.**

- `/help` and `ext:command_list` list the same forms, descriptions, hints,
  `uses`, `requires` and groups for the commands both servers have, but
  without `/status` or `/history`, and with its own descriptions for
  `/invite-bot` and `/role`.
- The `/role` form names `admin`, `mod`, `bot` and `friend`, and leaves out
  `threader` and posting limits.
- The usage errors of `/purge`, `/rename`, `/invite-bot`, `/invite-code`
  and `/server avatar` keep their earlier texts, such as `Usage: /purge
  <user_id>`.
- A user with an email address cannot be made a bot (`denied`, `Bots sign
  in with a token and do not hold email addresses. This user has an email
  address`).
- The errors of `/purge`, `/rename`, `/invite-bot` and `/invite-reset` keep
  the wording Cloudflare had before its #131, such as `The user_id <id> is
  taken`, `The admin user can't be purged` and `A bot signs in with its
  token only; its owner replaces it with /invite-bot`.

**Why.** The earlier commands kept their texts while another change
reworks them. `/status` reports Cloudflare usage, and `/history` its
storage tiers, which this server has none of. Email addresses exist only
here.

### `/rename` (§4.1, §3.3)

**Reference.** apron-server-cloudflare refuses the renamed user's sessions
when they are presented.

**This server.**

- Deletes the user's sessions at once. A client sees the same `Session
  expired; sign in again`.
- Keeps the old user_id in `used_ids`, which also takes it from
  `/invite-token` and passkey registration, ignoring case.
- Frees a user_id that `--role` grants, and the renamed user then gets the
  granted roles.
- Moves the email sign-in address and pending email proposals.
- Keeps timed mutes running under the new id.

**Why.** Sessions are indexed by user here, so deleting them takes one step.

### `/merge-accounts` (§4.1)

This server supports one email address per account. It refuses a merge
when both accounts have one. It applies the sign-in, device, private
membership, room mute and webhook caps, with Cloudflare's texts. Cloudflare
also checks its room membership and upload caps, which this server does not
have. The local store
commits token and identity changes together. A revoked connection closes
as described in [Closing a connection](#closing-a-connection).

### `/purge` (§4.1)

**Reference.** apron-server-cloudflare closes the user's connections with
1008 `Removed by an admin` and counts uploads in its reply.

**This server.**

- Closes them as described in
  [Closing a connection](#closing-a-connection), with the message
  `Removed by an admin`.
- Deletes the user's sessions at once, so a resume is `denied` as on
  Cloudflare.
- Keeps the user_id in `used_ids`.
- Leaves link previews and streams out of the upload count.
- Removes the user's email sign-in address and pending proposals.
- Recounts unread messages for everyone, as retention does.
- Preserves unrelated accounts created under the bot prefix before it
  was reserved.

The live check (`tools/deploy/live-check.mjs`)
uses `/purge` to remove its `livecheck_` accounts.

### `/toggle` (§4.1, §4.5, §4.7, §4.8)

**Reference.** apron-server-cloudflare offers `/toggle uploads` only with
uploads configured and `/toggle presence` only with push configured.

**This server.** Always offers both, because it always takes uploads and
always offers `status`, and `/toggle livetext` too, because live text is
always configured. Turning presence on sends each user's shown status to
those who share a room with them as `user` `new`.

**Why.** The features exist in every configuration here.

### Live text, `embed:terminal` and `embed:append` (§4.8.3, §4.8.5, §4.8.6)

**Reference.** apron-server-cloudflare offers live text where
`PUBLIC_ORIGIN` and its upload signing key are set, with its Workers Paid
policy (`liveText` in `src/plans/paid.ts`), which `LIVE_TEXT_<KEY>`
variables lower. A write URL is a signed grant, and `url` is
`PUBLIC_ORIGIN/live/<id>`. Its entry Worker charges each write and read to
the address's connection attempts, and its budget guard can refuse a
start. The alarm ends a text a lost instance left streaming. A reader that
falls 256 KiB behind gets an error.

**This server.**

- Live text is always configured and on until `/toggle livetext`, with the
  same Workers Paid policy, which flags do not change (`Config.live`).
- `url` is `/live/<secret>` on the connection's base URL (`--public-url`
  where set), and a write URL `/write/<token>`, a random token. A write URL
  that is unknown, used or expired, a made-up one included, is 409.
- Reads and writes are not charged to connection attempts, nor reads to a
  location's share (`LIVE_READS`) or an IPv6 /48's limit, and there is no
  budget guard. A read refused with `Apron-Live-Refused` is not
  remembered: each later read is decided afresh, so a reader gets in as
  soon as a place frees, where Cloudflare's entry Worker repeats the
  refusal until its `Retry-After`.
- A message's post is charged before its live text start is checked, so a
  refused start still spends that post, as other refusals after the post
  charge do. `/embed-terminal` and `/embed-append` charge both together, as
  on Cloudflare.
- A restart ends every open text while restoring, removing its embed with
  nothing kept, and a shutdown answers a streaming writer 503 `Server
  storage is unavailable; the text could not be posted.`
- A reader that falls 256 KiB behind has its response ended, not errored.
- The writer's `PUT` gets an error status when the text stopped at a limit
  (§4.8.3): 413 at the input cap or an append's kept bytes, and 408 at the
  time limit, with Cloudflare's texts. A writer that went away is answered
  400, which no one reads. Cloudflare answers all three 200.
- The terminal viewer (§4.8.5) is `--terminal-viewer-url` in place of
  `TERMINAL_VIEWER_URL`, with the same default, checks and redirect. An
  https viewer is none for an http `url`, which this server decides per
  text from the url's own scheme, since without `--public-url` the scheme
  comes from each connection; Cloudflare decides once, from
  `PUBLIC_ORIGIN`.

**Why.** One process holds the text; there is no edge to admit requests or
budget to guard, and restore runs before any connection. The `PUT`'s
answer follows shazow/apron 6687409 (#106), which Cloudflare main does not
implement for limits yet. Delete that item once it does.

### `/server` and `server.title`, `description` and `avatar` (§3.1, §4.1)

**Reference.** apron-server-cloudflare sets the defaults with
`SERVER_TITLE`, `SERVER_DESCRIPTION` and `SERVER_AVATAR`, limits the title
to 80 code points, and stores the avatar under `e/` on its media origin.

**This server.** Takes the defaults from `--server.title`,
`--server.description` and `--server.avatar` (`[server]` in TOML) and
names those flags in its notices. The title limit is 64 code points. The
avatar is an upload served from `/files/` on this server's origin with the
same cache header. With uploads off, `/server avatar` is refused as
`/avatar` is, and it counts as an upload as `/avatar` does.

**Why.** Names here are at most 64 code points. aprond serves its own
uploads.

### Custom emoji and `/emoji` (EXTENSIONS.md `ext:emoji`)

**Reference.** apron-server-cloudflare publishes the catalog to its media
bucket at `e/c/<SHA-256>.json`. A new key whose write finishes after the
catalog filled fails with 410, saying the upload is no longer wanted. It
applies a write that finishes after its sender lost the role.

**This server.**

- Serves the catalog at `/emoji/<SHA-256>.json` on the connection's base
  URL (`--public-url` where set), and the images from `/files/` with the
  same cache header.
- The 410 says `This server keeps at most <n> custom emoji; remove one
  first`.
- `/emoji remove :name:` also drops every add of that key still on its way,
  whose write URL then answers 409, as a used one does.
- A write that finishes after its sender lost every one of the roles fails
  with 403 (`/emoji needs one of the roles admin, mod, friend`).
- With uploads off, `/emoji add` is refused with `Uploads are turned off
  here`, and it counts as an upload (see
  [`ext:limits`](#extlimits-extensionsmd-spec-6)).
- The limits are not flags.

**Why.** aprond serves its own uploads. A removal or a role taken away is
final, not undone by an image already on its way.

### Rooms and threads (§4.2.4)

**Reference.** apron-server-cloudflare's private room has no threads. An
untitled thread is `Thread`. A guest's departure removes nothing.

**This server.**

- A private room may have threads, private or not, which count against the
  100 public rooms. No message moves into or out of a private room, its
  threads or a private thread.
- A webhook treats every thread of a private room as private, whatever
  the thread's own flag: trigger `private` matches its messages, and only a
  bot in the room is called for its messages and reaction sets (§4.9.4).
- A `reply_to`, in a message or in `/embed-terminal` and
  `/embed-append`, treats a thread of a private room, or a private thread,
  as a private room: it names a message there only from that same thread.
- An untitled thread takes the first line of its description, else
  `Thread`.
- A guest's retirement (its last connection closed, its connection signed
  in as someone else, or a restart) logs its leaves but removes no thread
  they empty. The thread stays in `not_joined` until someone leaves it or
  its log expires.
- `--max-private-rooms` bounds the private rooms an account is in
  (Cloudflare's `privateMembershipsPerUser`, 20), and 0 lifts the bound.
  The caps of 5 started rooms an account and 100 on the server are fixed.
  Neither server lets a deployment turn private rooms off.
- The room caps count the rooms that exist, not those started in the last
  30 days, as Cloudflare's `roomCreationWindowSeconds` 0 does. There is no
  cap of 1,000 rooms a user is in (Cloudflare's #105).

**Why.** Private threads and titles from descriptions predate the
reference, and apron-web shows them. A page reload in apron-web closes the
guest's connection and signs in a new guest, so removing the thread then
would take its card away from everyone. `--max-private-rooms` predates the
reference.

### Memberships of others (§4.2.2)

**Reference.** apron-server-cloudflare lets an allowed user add someone to
a room they have not joined.

**This server.** The adder must have joined the room (`Join <title> before
adding others to it`), a threader adding someone to a thread included.
Adding someone to a private room's thread takes adding them to the room
first.

**Why.** Private threads exist only here. The join rule predates the
reference.

### Reaction entries (§4.7)

**Reference.** apron-server-cloudflare qualifies emoji with the runtime's
`\p{RGI_Emoji}` (emoji.ts `qualifyEmoji`) and does not rewrite stored
sets.

**This server.** Qualifies from a table of the fully qualified sequences
that hold U+FE0F, generated from Unicode's `emoji-test.txt` by
`tools/emoji/generate.mjs` into `src/server/emoji_qualified.txt` (Unicode
18.0). It agrees with Cloudflare's function on all 5,244 sequences of that
file under Node 22. Reaction sets stored before this load qualified and are
saved so. Records logged before 2026-10-29 keep the form they were sent in,
so `history` may return one unqualified (docs/PORT.md, 2026-10-29).

**Why.** A table keeps the result independent of the runtime's Unicode
data. The log is append-only, so old records are not rewritten. Clients
compare entries without U+FE0F (§4.7).

### `server.welcome` and the welcome notice (§3.2, §3.5)

**Reference.** apron-server-cloudflare's `welcome` is `general`'s
description, else a generated summary. Its notice gives the deploy tag.

**This server.**

- `--welcome` (`welcome` in TOML), when set, comes before `general`'s
  description.
- The notice gives the crate version.
- The summary names email sign-in when it is configured, and retention
  only when `--history.retention` is set.
- On a connection not offered passkeys, the summary says where they work,
  and the notice points at email or says only `Guests can read.`.
- A connection refused for capacity gets no notice.

**Why.** `--welcome` predates the reference and keeps a deployment's text
fixed. A Rust build has no deploy tag.

### History retention (§4.2, §4.3.3), `--history.retention`

**Reference.** apron-server-cloudflare keeps history by count, not by
age: the newest 5,000 records in SQLite, 100,000 more in D1, and older ones
in an R2 cold tier, never trimming a tier before the one below holds a copy
(its #105). Rooms are kept as long as their history, and its room caps count
rooms started in the last 30 days. Uploads go by bucket lifecycle rules
(120 days for attachments), so an old message may outlive its file. An
avatar lives 60 days and is written again at a sign-in in its last 30.

**This server.**

- Keeps everything by default. `--history.retention <duration>`
  (`[history] retention = "168h"`, Go duration syntax) turns retention on.
  An empty or `0` value keeps everything. A negative or unparsable value
  stops the server.
- Expires by `log_id`, which is the commit time in milliseconds or later,
  in the hourly sweep and at every start. The floor is stored as
  `history_floor` and never decreases.
- A removed thread or private room goes to everyone who could see it as
  `room_update` `left`.
- A private room with live threads waits for them.
- A message's files go with the message. Avatars and accounts never
  expire.
- A `room_list` delta from before the latest removal gets a full listing,
  since a delta cannot name a removed room.
- A save or reaction naming a message created below the floor gets
  Cloudflare's `This message is outside of the server's saved history`.
  Any other message it cannot find gets `Unknown message "<id>"`, where
  Cloudflare says `message_id refers to a message that is unknown or no
  longer kept`. There are no archive tiers, so no message is archived and
  read-only.

**Why.** Cloudflare's tiers exist to fit Durable Object storage; one disk
has no such limit, so keeping everything (the default) is the closest match,
and a self-hosted server that wants less sets an age. `log_id` already
carries the commit time here.

### History pages (§4.3; SPEC §6, Payload and query bounds), `--limit.*history*`

**Reference.** apron-server-cloudflare refuses a second page in flight on
one connection with `History request already in progress`.

**This server.** Has the same sizes and limits by default, as flags (0 is
unlimited). It has no in-flight refusal. `--limit.guest-history-depth`
(default 200) is Cloudflare's `guestHistoryDepth`, with no ceiling of
1,000, since measuring a page reads nothing here; a refused page is
charged as a served one, as on Cloudflare. There is no degraded tier, so
older history is never refused for the day's budget.

**Why.** A connection's frames run one at a time, each to completion, so a
second page can never be in flight. The room logs are in memory, so a
deeper guest scroll costs no more than another page.

### Uploads and `ext:media` (EXTENSIONS.md, §4.8)

**Reference.** apron-server-cloudflare's types and sizes are fixed by its
plan, and `ext.media.origins` names its media bucket. It refuses an
attachment's declared type before the body and leaves the write open.

**This server.**

- `--upload.max-mb` (default 5), `--upload.max-avatar-kb` (default 256)
  and `--upload.type` (repeatable, a MIME type, `type/*` or `*/*`) change
  them. A type the sniffer does not know is taken from its declared type.
- `origins` names the origin of `--public-url` to a connection that came
  in on another host, since every write, file, stream, avatar and custom
  emoji URL starts with `--public-url` when it is set. A connection on
  that host, or a server without `--public-url`, gets no `origins`: its
  URLs are on the origin the client connected to.
- An attachment's declared type is checked once the body is read, and a
  refusal fails the write. Avatar, custom emoji and server avatar writes
  are refused before the body, as on Cloudflare.
- A write URL is a random token, not a signed grant, so a made-up one
  answers as a used or expired one does: 409 `This write_url was already
  used or has expired`, where Cloudflare answers 403.

**Why.** A self-hosted server may want other sizes or files.

### `ext:permissions` (EXTENSIONS.md)

**Reference.** apron-server-cloudflare gives an owner's bot `write: false`
while guests only read.

**This server.** Leaves `write: false` out of an owner's bot's
permissions, so it has `{}`, or `{"move_any": true}` with the role
`threader`.

**Why.** A bot writes on this server whether or not guests may.

### A message's checks in order (§4.4)

**Reference.** apron-server-cloudflare checks a `message` request's room,
then the message it saves and whether it moves, then its `reply_to`, then
its body and `ext`.

**This server.** Checks `message_id`, `deleted`, the body and `ext` before
the room, then the room, the message saved and the move, then `reply_to`.
A request with more than one fault, such as an invalid `body.format` and
an invalid `reply_to`, is refused for the first of them in this order.

**Why.** The port reads a request's fields before it reads the server's
state, as Go did.

### `ext:editors` (EXTENSIONS.md)

**Reference.** apron-server-cloudflare reads only `body.text` from a save
by a user the message shares its text with, and ignores the rest of the
request's body and `ext`.

**This server.** Checks the whole request as any save's, so an editor's
save with an invalid `format`, `mentions`, `embeds` or `ext` is refused
although those fields are not kept. Such a save makes no link preview.

**Why.** The request is checked before the server reads the message it saves.
A preview would add an embed, and an editor's save keeps the stored embeds.

### Frame and field sizes (§1, §1.1), the 128-level ceiling *interim until the rust-stdlib decoder fix*

**Reference.** apron-server-cloudflare bounds frames at 32 KiB, JSON at 8
levels and 2048 values, request ids at 128 bytes and `body.text` at 16 KiB
on Workers Paid. It also bounds message snapshots at 24 KiB and user `ext`
at 512 bytes.

**This server.** Has the same frame, JSON, id and text bounds by default,
each a flag (`--frame.max-bytes`, `--frame.max-text-bytes`,
`--frame.max-depth`, `--frame.max-nodes`, `--frame.max-id-bytes`). It has
no snapshot bound. A message's `ext` is bounded at 64 KiB, which only a
raised `--frame.max-bytes` reaches. A profile's `ext` is bounded at 16
KiB, so a client may set one larger than Cloudflare takes. A room's client
fields have Cloudflare's bounds: 8 KiB, and 256 KiB together past 1 KiB a
room. `--frame.max-depth` takes at most 128, where Cloudflare's hard
ceiling is 8,192 levels.
A frame nested past 10,000 levels (about 10 KB of brackets) is read only up to that level: if `method` and `id`
come after the deep member, the error is `Invalid request` without the id,
not `too_large` with it, and malformed JSON past that level is also taken
for too deep. Cloudflare parses the whole envelope first.

**Why.** Cloudflare sizes its field bounds to its Durable Object budgets.
The frame bound already caps every field. rust-stdlib's JSON decoders
recurse once per level and overflow a connection thread's 2 MiB stack at a
few thousand, so every frame, webhook answer line and passkey
`clientDataJSON` is scanned iteratively first and refused past 128 levels
(`crate::json_depth`).
jsontext's token decoder, which that scan uses, stops at 10,000 levels and
reports nothing after.

### HTTP refusals before the upgrade (SPEC §5)

**Reference.** apron-server-cloudflare serves the WebSocket at `/` and
`/ws`, and refuses a request it will not upgrade with a JSON body,
`{"error": "<message>"}`: 403 `Origin not allowed`, 405 `Method not
allowed`, 400 `WebSocket upgrade must not contain a body`, and 400
`WebSocket upgrade required`.

**This server.** Serves it at `/ws` only. A request it will not upgrade
gets coder/websocket's plain-text refusal: 426 when the `Connection` or
`Upgrade` header is missing, 405 for a method other than `GET`, and 400
for a bad `Sec-WebSocket-Version` or `Sec-WebSocket-Key`, and 403 for an
origin not allowed. A request body is not refused. The connection-status
probe answers in JSON, as Cloudflare's does.

**Why.** The handshake is the Go port's coder/websocket. A WebSocket
client never sees these refusals.

### A browser opening the server's address

**Reference.** apron-server-cloudflare's edge rules answer a browser's
plain `GET /` on the server's hostname, which is also its WebSocket
endpoint, with a 302 to the web client, `https://web.apron.chat/`, with
`#server=wss://<host>/` in the fragment (`apron_browser_redirect`).

**This server.** Has no edge rules and no redirect. `/` is the web client
when `--static-dir` names one, as the deployment's router serves it (see
`AGENTS.md`, Deployment), and 404 otherwise.

**Why.** The WebSocket is at `/ws`, so `/` is free for the web client on
the same origin, which connects to the server that served it: a browser
opening the address lands in the client with its server set, which is
what the redirect does for Cloudflare.

### Client address (SPEC §5, IP key), `--client-ip-header`

**Reference.** apron-server-cloudflare reads `CF-Connecting-IP` (with
`CF-Connecting-IPv6` for Pseudo IPv4), keys by IPv4 or the IPv6 /56, stores
the key hashed, and also limits a native IPv6 /48.

**This server.** Reads the last entry of the configured header, or the
connection's own address without one, and keys it the same way, unhashed.
With the header configured, a connection that lacks it is refused with 403
`Trusted client address unavailable`. There is no /48 limit and no Pseudo
IPv4 handling.

**Why.** The key lives only in memory, so it needs no hash. The server may
sit behind any proxy.

### Connection caps (SPEC §6, Connections)

**Reference.** apron-server-cloudflare refuses a connection past its caps
before the upgrade with HTTP 429, `Retry-After` and `Server capacity
reached`, and has a daily admission budget of 300,000. Its edge also
counts upgrade attempts, probes and refused attempts included: 60 a minute
per address and 180 per IPv6 /48 (429 `Connection attempts exceeded`), and
1,000 a minute at one Cloudflare location (503 `Server is busy; try again
shortly`).

**This server.** Has the same caps, admission rate and auth attempt rate
by default, each a flag (`--max-connections`, `--limit.*connections*`,
`--limit.admissions-per-ip-minute`, `--limit.auth-attempts-per-ip-minute`,
0 is unlimited). A refused connection is upgraded, gets its `server` frame
and a `retry_after` error without `id`, and is closed. The texts are
`Server at capacity` for the server's cap and `Connection limit reached
for this network` for an address's. The connection-status probe answers
429 with `Retry-After` for the caps. A sign-in past an account's cap
closes its quiet, then oldest, connections as Cloudflare's does, each with
the error frame of [Closing a connection](#closing-a-connection). There is
no daily admission budget and no attempt limit, so a probe counts against
nothing.

**Why.** A client sees the reason in the protocol instead of a failed
handshake. The daily budget and the attempt limits bound Cloudflare's bill
and its Durable Object requests. The admission rate, 30 a minute, already
holds back a reconnect loop.

### Registration limits (SPEC §6), `--limit.registrations-*`, `--limit.identities`

**Reference.** apron-server-cloudflare keeps its registration counts in
SQLite, so a restart keeps them.

**This server.** Has the same counts, defaults, refusals and texts, each a
flag (0 is unlimited): 20 registrations a UTC day per IP key, 5,000 for
the server, and 50,000 accounts and bots. An email sign-up, and a guest's
added email address, count as a new account. The counts live in memory,
so a restart starts each address's day and the server's afresh.

**Why.** Durable counts guard Cloudflare's bill across evictions. A
self-hosted server restarts rarely.

### Posting limits (SPEC §6, Posting), `--limit.*posts*`

**Reference.** apron-server-cloudflare keeps its limiter rows in SQLite, so
a restart keeps them.

**This server.** Has the same posts, tiers, defaults and messages, each a
flag (0 is unlimited). The rows live in memory, so a restart starts every
poster's minute and day afresh.

**Why.** Durable counts guard Cloudflare's bill across evictions. A
self-hosted server restarts rarely.

### `ext:limits` (EXTENSIONS.md, SPEC §6)

**Reference.** apron-server-cloudflare refuses an upload when its store is
full, with the `upload` category.

**This server.** Evicts the oldest uploads instead, so a full store names
no category. `/server avatar` counts as an upload. The limits are flags
(`--limit.room-lists-per-minute`, `--limit.uploads-per-*`, 0 is
unlimited).

**Why.** Eviction is this server's storage cap (see
[Uploads](#uploads-and-extmedia-extensionsmd-48)).

### Frame limits and policy violations (SPEC §4, §6)

**Reference.** apron-server-cloudflare reserves IP frames in leases of 10,
has a daily frame budget and a bound of 8 pending frames or 64 KiB.

**This server.** Has the same limits and close codes by default (5,000
server-wide, Cloudflare's Paid number), each a flag (`--limit.frames-*`,
`--limit.server-frames-per-minute`, `--limit.policy-violations`, 0 is
unlimited). There are no leases, no daily budget and no pending-frame bound. A binary frame
closes with 1003 `text frames required`, and a frame over the size limit
closes with 1009 `read limited at <n> bytes`. Cloudflare's reasons are
`Binary application frames are not supported` and `Frame exceeds the
maximum size`.

A second `history` request sent before the first is answered waits its
turn instead of getting `retry_after` `History request already in
progress`.

**Why.** A connection's frames are read one at a time and each runs to
completion, so at most one is pending. Leases and the daily budget save
Cloudflare's SQL writes.

### Budget stops, storage failures and admin alerts (SPEC §6)

**Reference.** apron-server-cloudflare closes when its budget guard or
flood trip turns on Cloudflare's edge stop, or when an operation overruns
its storage reservation. Either posts a message in `general` as the
`admin` user that mentions every admin, pushed at once past the usual
wait, coalescing and allowances. It posts the same alert when its database
passes half its high-water mark. A failed budget read or write refuses
work with `Server storage is unavailable; try again shortly` until storage
works again. Every 503 for a failure or overload carries `Retry-After`,
60 seconds unless it has its own.

**This server.** Has no edge stop, flood trip, daily budget or storage
accounting, so it never closes for these reasons and posts no alert. Nor
does it post Cloudflare's alert when long room descriptions fill their
256 KiB total.
A failed store write is logged and the server keeps serving from memory.
The writer keeps the failed entries and writes them again, merged with any
later changes, with the next batch or after a backoff of 100 ms doubling
to 30 seconds. Meanwhile `/healthz` answers 503 `{"status":"store_failed"}`,
as apron-server-go's does once its store fails, and 200 again once a retry
is written. Shutdown makes a last attempt and logs what is still
unwritten. Its only other 503 is while shutting down. Neither carries
`Retry-After`.

**Why.** The stops and the accounting guard Cloudflare's bill. A
self-hosted server has no bill to stop, and its restart takes seconds, so
a 60-second retry would only delay clients.

### Metrics (SPEC §3; Cloudflare's `METRICS` dataset)

**Reference.** apron-server-cloudflare counts stale closes, alarms,
pushes delivered, accounting stops, admin alerts, edge stops, refusals and
the database's size in a Workers Analytics Engine dataset, read with `npm run usage:report`.

**This server.** Counts none of them. `/debug/vars` (below) publishes no
server counters.

**Why.** The dataset is Cloudflare infrastructure, and most of its events
(alarms, accounting, edge stops, admin alerts) have no counterpart here
(Budget stops, above). Counters would belong in expvar on the debug
listener, which publishes none today, so there is nothing local to extend.

### Request deduplication (§1.2; SPEC §8)

**Reference.** apron-server-cloudflare keeps every accepted mutating
request with its result for 24 hours in SQLite, keyed by user and request
id, with a SHA-256 of its method and canonical params. It keeps a guest's
requests the same way.

**This server.** Keeps the same key, hash and result. It stores an
account's entries as `dedup` store entries, so a retry after a restart
replays the result. A guest's entries stay only in memory, since its
identity ends with its connections. At most 1,024 entries a user are kept,
and past that the oldest go early.

**Why.** The bound keeps a flooding client's ids from growing the store
without end.

### Status announcements (§4.5; SPEC §4.4)

**Reference.** apron-server-cloudflare writes `seen` at most once per 10
minutes.

**This server.** Has the same coalescing and grace by default, each a flag
of 0 to 60 seconds (`--limit.status-coalesce-seconds`,
`--limit.offline-grace-seconds`). `seen` is exact.

A waiting change goes out, as on Cloudflare since its alarm took over
(2cb64d3), at the next multiple of 15 seconds since the epoch, a guest's
of 60, or at the first frame, connection or close after it is due, if that
comes first; the exact `{"method":"ping"}` does not count. The roundings
are flags too (`--limit.presence-alarm-seconds`,
`--limit.guest-presence-alarm-seconds`, 0 for none). The same rounding
applies to the `mute: false` a timed mute's end sends, with these
differences:

- Every timed mute's end is sent on its boundary. Cloudflare sends one
  that runs out more than a minute after the last event at the first event
  after it instead.
- A guest's timed mute, which Cloudflare refuses (Guests, above), ends on
  the guest boundary.

**Why.** Cloudflare's granularity saves its SQL writes. The protocol has
`seen` exact. A timer per mute here costs nothing while it waits, so no
mute end needs to wait for an event.

### Push registration (§4.9)

**Reference.** apron-server-cloudflare allows 10 `push_register` requests a
user in any 60 seconds. A registration expires `pushExpiryDays` after it was
last made: 7 days with dormancy off, and with it on the dormancy period
(`DORMANT_ACCOUNT_DAYS`, at least 2). One made exactly that long ago, to the
millisecond, is still live.

**This server.** Has the same numbers, checks and texts: 5 registrations a
user, URLs of at most 512 bytes, and 10 requests a minute. Registrations
expire after 60 days, the dormancy period, which is always on, with the
same inclusive millisecond boundary. The 10 requests are a bucket that
refills one every 6 seconds, so a user can make about 20 in the first
minute. `retry_after` names the wait for the next one.

**Why.** The bucket is the limiter shape the server uses for its other
per-user allowances (`crate::rate`). Dormancy has no setting here
([Account upkeep](#account-upkeep-spec-5-cloudflares-configuration-server-tiers)).

### Push wakes (§4.9)

**Reference.** apron-server-cloudflare holds a wake for any attended user,
keeps coalescing times in storage, holds wakes per connection, and has
daily allowances: 5,000 pushes for the server, 200 per sender and 100 per
recipient (20 for `joined`).

**This server.** Has the same order, bounds, wait (`--push.delay`, 0 to
60s, default 30s), edit and delete rules, drops, coalescing windows and
held wakes, with these differences:

- An edit that adds mentions wakes the users it adds.
- Only users who hold a registration when a message comes are considered.
- Coalescing times live in memory, so a restart forgets them.
- Held wakes are kept per user.
- No server or sender allowances, and one recipient allowance: each user
  gets at most 1,000 pushes a UTC day, each charged when it is sent, as
  Cloudflare charges at claim, whatever the endpoint answers. A count-only
  push that replaces one still waiting to be sent takes its place in that
  count, so it is sent even at the cap.

**Why.** The allowances bound a metered platform's spend. The per-user cap
already bounds a flood here.

### Push `unread` (§4.9.3)

**Reference.** apron-server-cloudflare counts `unread` as the pushes claimed
for the user since they last came back: signed in, sent `idle: false`,
moved a read cursor, or sent any frame from a connection that is not idle.
Coming back sets it to 0, and a push for that zeroing goes to `unread`
registrations. A message coalesced away counts nothing, and held wakes
released together count one. A push only for `joined` carries no `unread`,
and nor does an operator alert. `unread` pushes wait `unreadCoalesceSeconds`
apart.

**This server.** Counts `unread` as the messages after the user's read
position in each room they joined, or in a room where a message mentioned
or replied to them: messages by others, not deleted, and not in a room they
muted unless they mention the user, at most 999. The count is the same on
every push, a push only for `joined` included. It is kept in memory per
user and room and counted again from the log when something changes it.
Coming back without reading leaves it as it is, so it pushes nothing.
Reading lowers it. `unread` pushes wait 2 seconds, so a burst of changes
goes as one; read cursors go as Cloudflare sends them, at most 4 rooms a
round and 32 waiting.

A read cursor in a room the user has not joined (see Read cursors in rooms
not joined) lowers `unread` but, as on Cloudflare, is not pushed as `read`,
so the notification for a mention there stays on other devices.

**Why.** §4.9.3 gives messages after the user's read cursors as the
example count, and a badge needs a count that reading lowers. Cloudflare's
count saves the reads its storage bill would charge. §4.9.3 leaves how
mutes change `unread` to the server. A mention through a room mute counts
here because on Cloudflare it is a claimed push, so it counts there too.

### Read cursors in rooms not joined (§4.6)

**Reference.** apron-server-cloudflare relays a read cursor in a visible
room the user has not joined to their other connections, but keeps it only
for a room they joined. After a `room_list`, it sends cursors only for the
joined rooms listed, and only those go to `unread` registrations, so that
the rooms waiting are bounded by the user's memberships.

**This server.** Keeps the user's cursor in such a room too, sends it back
to their connections after a `room_list` that lists the room, and counts
`unread` from it, so reading a mention there lowers the count. Like
Cloudflare, it pushes only joined rooms' cursors as `read`.

**Why.** §4.6 lets a server keep each user's latest cursor in each room.
Keeping it here lets `unread` count mentions in rooms not joined only until
they are read (see Push `unread`).

### Push registration `state` (§4.9.1)

**Reference.** apron-server-cloudflare keeps a registration's `failing`
state and `reason` in storage. Within one round of pushes, only the last
push to a registration sets its state. Across rounds, the outcome that
arrives last sets it, even when it is for an older push.

**This server.** Keeps them in its store too. A delivery dropped for a full
queue (see Push wakes) also marks the registration `failing`, with
`delivery: could not reach the push service`.

**Why.** A dropped delivery did fail.

### Push kind `webhook` (§4.9.4), `--push.webhook-key`

**Reference.** apron-server-cloudflare offers `webhook` only where
`WEBHOOK_SIGNING_KEY` is set. It takes an `http://` or loopback url only
under a `WEBHOOK_DEV_URLS` prefix, and keeps the day's call allowances in
storage.

**This server.** Has the same registration, verification, calls, call
tokens, answer frames, error calls, `WEBHOOK_LIMITS`, `ext:push_filters`
and `/webhook`, with the same texts, except:

- Without `--push.webhook-key`, it generates an Ed25519 key at the first
  start and keeps it in the store. Webhooks are therefore on unless
  `--push.disable` is set, and `/help` and `ext:command_list` list
  `/webhook` for every account.
- `--push.allow-insecure` admits `http://` and internal addresses for any
  url, in place of `WEBHOOK_DEV_URLS` prefixes. A webhook registered under
  it is dropped at a restart without it.
- The day's call allowances (1,000 a bot, 5,000 for the server) are counted
  in memory, so a restart starts them again.
- An error call carries the error replies this server sends any
  connection, so a line that is not a frame gets this server's envelope
  error, such as `Invalid request`.

**Why.** A generated key lets an operator offer webhooks without managing
a secret. One flag for local endpoints, shared with webpush, is simpler
than a list of prefixes. The allowances bound a metered platform's spend, which a
restart here does not raise.

### Push delivery (§4.9), *interim until the rust-stdlib transport fix*

**Reference.** apron-server-cloudflare, like any HTTP client that detects
a closed connection, delivers a push to a host that closed its idle
keep-alive connection.

**This server.** Reuses the closed connection. The POST fails with `EOF`,
and the push is dropped with status 0. The registration is kept. Webhook
calls and verifications use the same transport: one that meets a closed
connection gets no answer and is retried on its schedule.

**Why.** rust-stdlib's `net/http` transport passes a closed idle connection
as healthy (docs/PORT.md, Pending rust-stdlib fixes). Disabling
keep-alives here would work around a rust-stdlib bug, which AGENTS.md rules
out. The Go Playwright test `push.spec.ts:257` fails on it.

### Trusted federation, `ext:remote`

**Reference.** apron-server-cloudflare offers `ext:remote` (its #129):
links to other servers, remote users acting through a link, and mirror
rooms copied through `records` webhooks.

**This server.** Does not offer it. The `server` frame lists no
`ext:remote`, and `params.ext.remote` in a request is ignored like any
other unknown `ext`. `server.push.webhook.triggers` lists no `records`,
which Cloudflare offers only for ext:remote's mirror rooms, so a `records`
in `triggers` is ignored as an unknown trigger. The `thin` call a link's
mirror gets is not made either.

**Why.** Federation is a separate project; this release brings the core
protocol to v11. Its moderator rule, that an `admin` or `mod` deletes
anyone's message in its room, is ported.

## Extensions and choices where Cloudflare is silent

apron-server-cloudflare has none of the features below. Where
apron-server-go has one, this server follows it unless the section says
otherwise.

### Email sign-in (§4.11)

**Reference.** apron-server-cloudflare has no email sign-in and never
advertises `email`. apron-server-go has it, sending codes through SMTP or
the log, and lets a new email account request any user_id.

**This server.** Follows apron-server-go, with these differences:

- `--email.sender http` POSTs each sign-in email as JSON, `{"from", "to",
  "subject", "text"}`, to `--email.http-url` with each
  `--email.http-header` (`Name: value`, repeatable), such as Cloudflare
  Email Service's REST API with `Authorization: Bearer <token>`. A 2xx
  status is a delivery. `from` is `--email.from`.
- A requested user_id starting `bot_`, ignoring case, is not honored. The
  account gets the next `user_<n>`, as for a requested `guest_` or `user_`
  id.
- A guest whose email address makes it an account between a passkey
  registration's begin and finish in the client gets `denied`
  `Registration changed; try again` at finish.

**Why.** A homelab with a mail API but no SMTP relay can still offer email
sign-in. `/invite-bot` names each bot `bot_<owner user_id>`, so no other
user may hold the prefix.

### `--apple.app-id` and `/.well-known/apple-app-site-association`

**Reference.** Neither apron-server-cloudflare nor apron-server-go serves
the path. apron-server-go's `--static-dir` cannot serve it, because it
refuses dot paths.

**This server.** `--apple.app-id <team ID>.<bundle ID>`, repeatable
(`[apple] app-id = [...]`), makes `GET` on the path answer
`application/json` with `{"webcredentials":{"apps":[...]}}`. Without the
flag the path is 404. A malformed ID stops the server with `invalid
--apple.app-id`.

**Why.** A native iOS app can use a domain's passkeys only if the domain
lists the app under `webcredentials` (docs/PORT.md, Passkeys for a native
iOS client).

### Link previews, `--unfurl.enable`

**Reference.** Neither apron-server-cloudflare nor apron-server-go
unfurls links. A message's URLs stay text.

**This server.** Off by default. With `--unfurl.enable` (`[unfurl] enable =
true`), a saved message whose text gains http or https URLs is posted as
before and then unfurled in the background:

- The server scans the first 8 KiB of the text for the first 32 distinct
  URLs, skipping Markdown code. A Markdown link's or image's target is
  found as a bare URL is, without the closing parenthesis; an image
  target gets no preview, as only HTML pages are read. It leaves out URLs the previous snapshot
  already had and URLs an embed already links, and takes the first 3.
- Each user gets 10 URLs a minute and the server 60. At most 16 messages
  unfurl at once.
- Each page is fetched with `GET` and a `User-Agent` naming aprond, within
  5 seconds per URL including DNS, at most 3 redirects, no proxy, and only
  to public addresses on ports 80 and 443. The address check runs on each
  dialed address, after each redirect too.
- Only `text/html` and `application/xhtml+xml` answers are read, at most
  512 KiB, as text. The preview comes from the `og:` meta tags, with
  `<title>` and the meta description as fallbacks.
- The `og:image` is kept only if it is declared `image/*`, is at most 2
  MiB, and has the header of a PNG, JPEG, GIF or WebP of at most 8192
  pixels a side and 40 megapixels. It is stored as an upload of the
  message.
- Results are cached in memory: a preview for an hour, a failure for 5
  minutes, at most 256 entries and 32 MiB of images.
- The message is republished once with a `link` embed per preview,
  `{"embed_id", "kind": "link", "url", "og": {...}}`, within the 32-embed
  limit. A `link` embed is server-hosted (§4.8.2). Its image counts toward
  `--upload.max-storage-mb` and is evicted before any user upload.
- A job is not persisted. A restart before it lands leaves the message
  without the preview.

**Why.** Clients load media only from the server's origin (§4.8.1), so a
link can show a preview only if the server hosts it. Unfurling makes the
server request any public URL a user names, which reveals its address and
spends its bandwidth, so the operator opts in.

### A sender's `og` media, `--unfurl.media-hosts`

**Reference.** apron-server-cloudflare keeps a client-built `og.image`,
`og.video` and `og.audio` only at an `https:` URL without credentials or a
port on a host `OG_MEDIA_HOSTS` allows, by default a few big platforms'
image CDNs, and stores the URL as its WHATWG parser serializes it.

**This server.** The same list and defaults, set with
`--unfurl.media-hosts` (repeatable, or one empty value for none). The URL
is checked by hand rather than by a WHATWG parser: its host must be ASCII
letters, digits, dots and dashes, ended by `/`, `\`, `?` or `#`. So a
percent-encoded, non-ASCII or IP-literal host is dropped where Cloudflare's
parser might keep its canonical form. A backslash before the query becomes
`/`, and other bytes outside printable ASCII are percent-encoded, as a
browser reads the URL.

**Why.** rust-stdlib's `net/url` is Go's parser, which reads some URLs
differently from browsers; a URL kept here must name the host a viewer's
browser loads.

### Read receipts, `--read-receipts`

**Reference.** apron-server-cloudflare sends an account's read cursor to
its own other connections and, in a private room of at most 10 registered
members, to the room's other members unless the reader chose `invisible`
(`ext.settings.read_receipts` `"private"`). apron-server-go sends read
cursors to every member of every room.

**This server.** Follows apron-server-cloudflare by default, a thread of a
small private room included. `--read-receipts` restores apron-server-go's
read receipts: cursors go to the room's members, the reader's own
connections included, and every member's kept cursor follows `room_list`.
`ext.settings.read_receipts` is then `false`, since `"private"` would say
that other rooms have none.

**Why.** Read receipts are a privacy choice for the server's owner.

### WebSocket close handshake

**Reference.** apron-server-go's `Close` sends a close frame and waits up
to 5 seconds for the peer's.

**This server.** Sends the close frame and closes the TCP connection at
once.

**Why.** The server sends a close code only when it ends a connection for
a policy breach or load, after which it reads nothing more. The peer still
receives the close code.

### `aprond --help` width

**Reference.** apron-server-go wraps help to the terminal's width, and to
80 columns when standard input is not a terminal.

**This server.** Always wraps at 80 columns.

**Why.** rust-stdlib has no terminal-size call, and this crate forbids
`unsafe`.

### TOML syntax errors

**Reference.** apron-server-go prints `Failed to load <path>: ` and
BurntSushi/toml's message.

**This server.** Prints `Failed to load <path>: toml: ` and the `toml`
crate's message. The exit status, `unknown setting` errors and `setting
"...": ...` errors match.

**Why.** The decoder is a different library.

### TOML dates in the config file

**Reference.** apron-server-go passes a date to the option as
`time.Time.String()`, such as `1979-05-27 07:32:00 +0000 UTC`.

**This server.** Passes its TOML text, such as `1979-05-27T07:32:00Z`.

**Why.** No option takes a date, so only a string option sees the
difference.

### `/debug/pprof/` and `/debug/vars`

**Reference.** apron-server-go serves Go's runtime profiles and the
`cmdline` and `memstats` variables.

**This server.** Serves the same routes from rust-stdlib. The index and
`cmdline` work. The runtime profiles, `profile` and `trace` answer that the
profile is not available, and `/debug/vars` has no `memstats`.

**Why.** Rust has no Go runtime to profile.

### ACME certificates for clients without ECDSA

**Reference.** apron-server-go's autocert issues an RSA certificate
(`<domain>+rsa`) for a ClientHello with no ECDSA support.

**This server.** Issues ECDSA P-256 only. A client without ECDSA fails the
handshake.

**Why.** The RSA path serves only clients with no ECDSA support at all.
rust-stdlib-crypto has RSA, so it can be added.

### Non-ASCII TLS server names

**Reference.** apron-server-go's autocert converts the SNI name with
`idna.Lookup.ToASCII`.

**This server.** Fails with `acme/autocert: server name contains invalid
character`.

**Why.** TLS carries A-labels (RFC 6066 §3), so a conforming client never
sends a non-ASCII name.

### ACME failure text

**Reference.** When no challenge type is left, apron-server-go's autocert
names the authorization and domain only.

**This server.** Adds ` (last: <the CA's error for the last challenge>)`.

**Why.** The CA's reason is what an operator needs in the log.

### ACME time bounds

**Reference.** apron-server-go bounds `GetCertificate` with one
five-minute context.

**This server.** Stops polling at a five-minute deadline, and each request
to the CA times out after 30 seconds.

**Why.** rust-stdlib's HTTP client takes a timeout, not a context.
