# apron-server-rust

`aprond`, a Rust server for the [Apron](https://github.com/shazow/apron) chat protocol v11.

## Reference

The reference is
[apron-chat/apron-server-cloudflare](https://github.com/apron-chat/apron-server-cloudflare): its
`SPEC.md`, its behavior and its defaults. Go
([apron-server-go](https://github.com/apron-chat/apron-server-go)), where the port began, is a
fallback only where Cloudflare says nothing. There is no Go upstream work.

- **Port behavior, not just structure.** When you port a Cloudflare behavior, port its tests too:
  edge cases, codes and error text. A feature is not done until those tests pass.
- **Record every difference.** If this server behaves differently from Cloudflare in a way a
  client could see, or adds something Cloudflare lacks, add a section to `docs/DEVIATIONS.md`.
  Delete the section once the behavior matches. Prose anywhere else does not count.
- **Check `REFERENCE` at the start of every session and before every pull request** with
  `tools/reference/check.sh`. Its list is a review queue, not an order to port every commit. For
  each commit, do one of three things: port the behavior with its tests, record a difference you
  keep in `docs/DEVIATIONS.md`, or skip a commit that changes nothing a client sees. Move the pin
  in the same change. If it reports rewritten history (exit 2), stop and compare by hand.
- Protocol changes are discussed on the demo server ("Apron Chefs") before they land upstream.
  Read `tools/reference/demo-room.mjs` alongside `check.sh`.
- Two Go-era shapes stay on purpose. The CLI keeps go-flags' layout (namespaced groups, Go's
  `--help` format and error texts, TOML tables per group), and new groups follow it. The store
  keeps Go's entry kinds. A Go `aprond` opening this store is not supported.
- Keep the Go clone at `$APRON_GO_DIR` (default `~/Developer/forks/apron-server-go`) unmodified.
  Tests and tools read its fixtures and browser suites.
- `docs/PORT.md` holds the port's history and decision log.

## Rules

- **No async runtime.** rust-stdlib serves HTTP with one thread per connection. For background
  work, start a thread or reuse a worker. For timers, use rust-stdlib's `time::after_func`.
- **Use rust-stdlib for Go standard packages, and fix it upstream.** If rust-stdlib is missing
  something or gets it wrong, do not work around it here. Fix it in rust-stdlib, following that
  repo's `AGENTS.md`, as a squash-merged PR to its `main`. While the PR is in review, a `[patch]`
  section may point at the branch; never commit that. After the merge, move every rust-stdlib
  crate's `rev` to the new commit, `cargo update` them, and record the fix in `docs/PORT.md`.
- **No first-party cryptography.** SHA-1, VAPID (P-256 ECDH, HKDF, AES-GCM), ECDSA and WebAuthn
  signature checks go through `rust-stdlib-crypto`. WebSocket framing and CBOR are not
  cryptography, so they can live here.
- **Third-party crates need an allowlist entry below,** with the Go dependency each replaces and
  why rust-stdlib cannot do it. Pin exact versions.
- Keep doc comments that carry protocol references such as `(§4.2.1)`.
- No `todo!()` or `unimplemented!()` in code that ships.
- A Rust `target/` reaches several GB. Remove merged or abandoned worktrees
  (`git worktree remove --force`), delete throwaway crates once they have answered their question,
  `cargo clean` idle worktrees, and report what you removed and what you left, with sizes.
- Keep `main` current on origin.

## Third-party allowlist

| Crate | Replaces | Why |
|---|---|---|
| `rust-stdlib`, `-crypto`, `-derive`, `-tls`, `-sys`, `-sysnet` | Go's standard library (`-derive` stands in for `reflect` with `encoding/json` tags; `-sys` holds `os/signal`, per its ADR 0004) | The dogfooding target |
| `rusqlite` (bundled) | `modernc.org/sqlite` | rust-stdlib has `database/sql` but no SQLite driver |
| `toml` (`parse` and `serde` features only) | `github.com/BurntSushi/toml` (decoding only) | Go's standard library has no TOML. The `--print-config` encoder is hand-written to match BurntSushi byte for byte |

## Verification

- A gate whose tool is missing fails, so a green run proves the gate ran. `APRON_SKIP_GO=1` and
  `APRON_SKIP_PEBBLE=1` skip a gate on purpose. The test then prints `SKIPPED` and passes, but the
  run does not count as that gate passing.
- `tests/golden` holds `--help`, `--print-config` and the startup errors. Regenerate it with
  `APRON_UPDATE_GOLDEN=1` only when a flag change is intended, and review the diff.
- In conformance, FAILs and WARNs listed in `tools/conformance/expected.md` are by design. Any
  other is a regression.
- In browser interop, failures listed in `tools/interop/expected-failures.md` are failures by
  design, where this server follows Cloudflare. Any other failure is a regression.

## Deployment

`tools/deploy/deploy.sh` deploys the committed `HEAD` to the public test server
(https://apron.farfield.systems), which exists so Ladle can be tested against a real deployment.
Its header documents its settings.

- A new route in `Server::handler` also needs its path in `deploy/router.Caddyfile`'s `@aprond`
  matcher, or the router sends it to the web container.
- `--client-ip-header` is `Cf-Connecting-IP`, not `X-Forwarded-For`. Each proxy appends to
  `X-Forwarded-For`, so its last entry is the same for every visitor.
- The Cloudflare edge buffers a live-text `PUT` until it ends, so text written through the public
  URL appears only when its writer finishes. Live checks that need an open stream write to the
  router's port.
- The shipped web build must be same-origin. A plain apron-web build points at
  `wss://server.apron.chat/`, so empty `VITE_DEFAULT_SERVER_URL` and `VITE_TRUSTED_MEDIA_ORIGINS`.
- The admin token lives on the host outside the bundle. The script never prints or replaces it;
  don't either.
- The homelab ships `APRON_WEB_BUILD` from the apron-web fork's `homelab-3` branch (upstream `main`
  plus the hide-deleted, og:video and sign-in QR branches), set in the gitignored `local.env`.
- Each `tools/deploy/proof/run.sh` run leaves one more `ladle-proof` account on the live server.
- The reverse proxy, the tunnel route and DNS are set up by hand, not by the script.

## Verify

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
tools/smoke/run.sh
tools/interop/run.sh --project desktop
tools/conformance/run.sh
```
