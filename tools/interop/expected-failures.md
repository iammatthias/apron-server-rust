# Interop: expected failures

`tools/interop/run.sh` runs apron-server-go's Playwright suites, which encode
the Go server's behavior. Where this server follows apron-server-cloudflare
instead (docs/DEVIATIONS.md), those tests fail by design. The shim
(`bin/go`) turns off what is configurable, such as the limits, status
coalescing and read-only guests. The tests below still fail, and they are the
expected result.

Last full run: 2026-12-19, at 66f439c (protocol v11 with push kind webhook,
Cloudflare b8e6f86): desktop 22 to 23 passed and 14 to 15 failed, push 2 to 3
passed and 1 to 2 failed, all listed here. `chat.spec.ts:220`,
`chat.spec.ts:555`, `chat.spec.ts:590` and `push.spec.ts:566` are flaky
rather than failing by design. :220 failed once in a full run at 1806dbc
and passed in three of three runs on its own, and ten of ten on another
machine. The first two fail at a browser reload against the web client's dev
server after the test turns the network off and on, past every protocol
step: :590 passed in two of three runs on its own, and :555 in two of two.
:566 fails on d8b8c68 too, in one of three runs.

| Test | Why it fails |
|---|---|
| `chat.spec.ts:27` previews thread descriptions and edits shared thread titles | The client clears a thread's description by leaving it out of `room_set`. Protocol v10's `room_set` merges, so a field left out keeps its value and an empty one clears it, as Cloudflare #118 does; the description stays and the test waits for it to go at chat.spec.ts:116. |
| `chat.spec.ts:220` shows the jump prompt only when the latest timeline item is outside the viewport | Flaky: times out waiting for the floating day label's opacity while the page scrolls, a client scroll timing. |
| `chat.spec.ts:555` recovers history once after an offline browser reload | Flaky: `page.reload` fails with `net::ERR_FAILED` after the test takes the browser offline and back. |
| `chat.spec.ts:590` starts a thread, moves messages into it and back | Flaky: `page.reload` fails with `net::ERR_FAILED` after the test takes the browser offline and back, at chat.spec.ts:670. |
| `chat.spec.ts:424` shows who joined as a quiet line | Guests are named `Guest <n>` and their requested name is ignored, as on Cloudflare (DEVIATIONS.md, Guests). The test expects `guest_<n> joined`. |
| `chat.spec.ts:793` mentions someone by name or user_id | The test signs in a guest with a name of its own and looks for it in the profile button. The server names it `Guest <n>`. |
| `chat.spec.ts:959` turns the jump bar rust when a mention lands above the fold | The same requested guest name. |
| `chat.spec.ts:1064` inserts an emoji at the composer caret | The same: the mention chip shows `Guest <n>`, which has a space, where the test expects one word. |
| `reference.spec.ts:320` marks where you stopped reading | The same requested guest name. |
| `reference.spec.ts:64` sends images and files as uploads | A `text/plain` file is not an upload type. Cloudflare takes images, audio and `text/markdown` only, and `ext:media` tells the client, which refuses the file before staging it (DEVIATIONS.md, Uploads and `ext:media`). |
| `webauthn.spec.ts:54` passkeys preserve identity | A guest that registers a passkey becomes a new `u_` account, as on Cloudflare. It does not keep its `guest_<n>` user_id (DEVIATIONS.md, Account user_ids from a guest's passkey registration). |
| `webauthn.spec.ts:111` a rejected passkey verification leaves the guest usable | The same user_id rule. |
| `push.spec.ts:566` status online, idle, offline | Flaky: waits 10 s for the page to report idle after simulated time passes (push.spec.ts:241), a client timer; it fails on d8b8c68 as well, in one of three runs. |
| `push.spec.ts:256` web push delivery | The test reads protocol v10's `server.push.webpush.key`; v11 names it `vapid_key` and registers with `triggers` and `subscription_keys` (shazow/apron#143, Cloudflare #126), and this server keeps no v10 shape. Past that, a delivery to a host that closed its idle keep-alive connection is lost: the rust-stdlib transport gap in docs/PORT.md, "Pending rust-stdlib fixes". |
| `reference.spec.ts:284` leaves and rejoins rooms and threads | The guest that started the thread is its only member and leaves it with `room_leave`. The server answers `room_update` `left` and `{}`, and the thread is gone: a `room_list` with `parent_room_id: "general"` lists it in neither array, so the client renders no card at reference.spec.ts:297. That is `leave_locked` calling `remove_if_empty_locked` (src/server/rooms.rs), as Cloudflare's `handleRoomLeave` calls `removeIfEmpty` and `Store.removeEmptyThread` (src/index.ts, src/store.ts; SPEC.md: a thread is removed "when a leave ... leaves nobody in it, whatever messages it holds"). Go keeps an empty thread. |
| `reference.spec.ts:212` uploads an avatar | The test's user is a guest. The profile dialog's avatar input sends `command` `/avatar` with one upload embed, and the server answers `denied`, `Sign in or register to use /avatar` (`Audience::Registered` in src/server/commands.rs: registered users, bots included), as Cloudflare's `avatar` is a `registeredCommand` and its command dispatch refuses a guest with the same message (src/index.ts, src/commands/registry.ts). No `user` frame follows, so the earlier message shows no avatar at reference.spec.ts:182. |
| `reference.spec.ts:118` appends live text to a message | The test expects `204` when its `PUT` finishes; the server answers `200` with the outcome as text, as Cloudflare does (its test/live-text.integration.test.ts expects 200). |
| `reference.spec.ts:153` streams a terminal into a message | The same `200` for a finished `PUT`. |
| `reference.spec.ts:241` runs commands from the composer | A guest's `/help` notice lists `/embed-append`, `/embed-terminal` and ``- `/help`: List the commands that you can use``, in the DOM and on the wire. `help_command` lists what `Audience::lists` allows the sender (src/server/commands.rs), as Cloudflare's help filters `COMMANDS` to `everyone`, plus `owners` for registered users and all for admins (src/index.ts). The test waits for a notice containing `/avatar` at reference.spec.ts:207, which a guest never gets. |

The `passkey-page` project (`specs/passkey-page.spec.ts`, this repository's
own) has no expected failures.

A test that fails and is not in this table is a regression.
