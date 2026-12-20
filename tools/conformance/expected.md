# Conformance: expected results

`tools/conformance/run.sh` runs shazow/apron's `tests/conformance/conform.py`,
at the REFERENCE pin, against a fresh aprond. These checks fail or warn by
design, where this server follows apron-server-cloudflare or a difference in
docs/DEVIATIONS.md. A row matches a result only by its check, its status,
and a message that contains its Message text (check.py), so any other FAIL
or WARN fails the script, even under a listed check. A listed check that
passes is fine.

Last run: 2026-12-19 at shazow/apron 3b8e66b: 81 pass, 2 fail, 1 warn, 57
skip, 5 manual.

| Check | Status | Message | Why |
|---|---|---|---|
| `core.shape.large-frame` | WARN | `(close code 1009, 'read limited at 32769 bytes')` | §1's SHOULD is 256 KiB frames; this server, like Cloudflare, closes past 32 KiB with 1009 (DEVIATIONS.md, Frame and field sizes). |
| `push.webpush.mention` | FAIL | `which mentions the user, who is idle reached the url within` | With `--token`, conform.py's second user is a guest whenever the server offers guest sign-in, and a guest's message wakes no one here or on Cloudflare (its SPEC: "only a registered user's new message wakes anyone"). The push that comes is the count-only `unread` one. |
| `status.seen.offline` | FAIL | `the complete user object of bot_conformance has a shown offline and no seen (in ` | The bot `/invite-bot` makes has never been online, so it is listed `offline` with no `seen`. Cloudflare leaves `seen` out the same way where none is recorded (index.ts `shownFields`); §4.5.2 asks for it on every complete user object with a shown `offline`. |
