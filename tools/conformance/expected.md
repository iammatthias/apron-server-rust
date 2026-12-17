# Conformance: expected results

`tools/conformance/run.sh` runs shazow/apron's `tests/conformance/conform.py`,
at the REFERENCE pin, against a fresh aprond. These checks fail or warn by
design, where this server follows apron-server-cloudflare or a difference in
docs/DEVIATIONS.md. The script fails on any other FAIL or WARN. A listed
check that passes is fine.

Last run: 2026-12-17 at shazow/apron 3b8e66b: 71 pass, 2 fail, 1 warn, 72
skip.

| Check | Status | Why |
|---|---|---|
| `core.shape.large-frame` | WARN | §1's SHOULD is 256 KiB frames; this server, like Cloudflare, closes past 32 KiB with 1009 (DEVIATIONS.md, Frame and field sizes). |
| `push.webpush.mention` | FAIL | With `--token`, conform.py's second user is a guest whenever the server offers guest sign-in, and a guest's message wakes no one here or on Cloudflare (its SPEC: "only a registered user's new message wakes anyone"). The push that comes is the count-only `unread` one. |
| `status.seen.offline` | FAIL | The bot `/invite-bot` makes has never been online, so it is listed `offline` with no `seen`. Cloudflare leaves `seen` out the same way where none is recorded (index.ts `shownFields`); §4.5.2 asks for it on every complete user object with a shown `offline`. |
