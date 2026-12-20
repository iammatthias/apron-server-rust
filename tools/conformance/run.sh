#!/usr/bin/env bash
# Runs shazow/apron's conformance suite (tests/conformance/conform.py) at the
# REFERENCE pin against a fresh release aprond, signed in as an account an
# admin makes with /invite-token and that account's /invite-bot bot, with
# conform.py's Web Push and webhook endpoints. Fails
# on any FAIL or WARN that tools/conformance/expected.md does not list, or if
# the suite or the server cannot run. Needs uv, curl, and the reference
# clone in $APRON_REFERENCE_DIR (default ~/.cache/apron-reference) that
# tools/reference/check.sh keeps.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
here="$root/tools/conformance"
cache=${APRON_REFERENCE_DIR:-$HOME/.cache/apron-reference}
pin=$(awk '$1 == "shazow/apron" { print $2 }' "$root/REFERENCE")
clone="$cache/shazow_apron.git"
command -v uv >/dev/null || { echo "uv is required" >&2; exit 1; }
git -C "$clone" cat-file -e "$pin^{commit}" || { echo "shazow/apron $pin is not in $clone; run tools/reference/check.sh" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/apron-conformance.XXXXXX")
pid=
cleanup() {
	if [[ -n $pid ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp/suite" "$tmp/store/up"
git -C "$clone" archive "$pin" tests/conformance schema tests/fixtures | tar -x -C "$tmp/suite"

cargo build --release --locked --bin aprond --manifest-path "$root/Cargo.toml"
port=$(uv run --no-project -q python -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
head -c 32 /dev/urandom | base64 | tr -d '/+=' >"$tmp/store/admin.token"
# The suite opens many connections from one address and posts faster than a
# person, and its push endpoint is on 127.0.0.1: the limits are off and
# loopback push allowed, as tools/interop/bin/go has it.
"$root/target/release/aprond" --addr "127.0.0.1:$port" --store "sqlite:$tmp/store/aprond.db" \
	--upload.dir "$tmp/store/up" --admin-token-file "$tmp/store/admin.token" \
	--guest.posting --push.hosts='*' --push.allow-insecure \
	--limit.connections-per-ip=0 --limit.guest-connections-per-ip=0 --limit.connections-per-user=0 \
	--limit.admissions-per-ip-minute=0 --limit.auth-attempts-per-ip-minute=0 \
	--limit.guest-posts-per-minute=0 --limit.guest-posts-per-day=0 \
	--limit.posts-per-minute=0 --limit.posts-per-day=0 \
	--limit.trusted-posts-per-minute=0 --limit.trusted-posts-per-day=0 \
	--limit.ip-posts-per-minute=0 --limit.ip-posts-per-day=0 \
	--limit.server-posts-per-minute=0 --limit.server-posts-per-day=0 \
	--limit.room-lists-per-minute=0 --limit.frames-per-connection-minute=0 \
	--limit.frames-per-ip-minute=0 --limit.server-frames-per-minute=0 \
	--limit.policy-violations=0 --limit.idle-changes-per-minute=0 \
	--limit.status-changes-per-minute=0 --limit.status-coalesce-seconds=0 \
	--limit.offline-grace-seconds=0 \
	--limit.history-per-minute=0 --limit.history-per-day=0 \
	--limit.ip-history-per-minute=0 --limit.ip-history-per-day=0 --limit.server-history-per-day=0 \
	--limit.registrations-per-ip-day=0 --limit.registrations-per-day=0 --limit.identities=0 \
	>"$tmp/aprond.log" 2>&1 &
pid=$!
for _ in $(seq 100); do
	curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break
	sleep 0.1
done
curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null || { cat "$tmp/aprond.log" >&2; exit 1; }

# On localhost, the RP ID's own host, so the passkey page (§4.10.1) is
# served on the origin conform.py derives from this address.
url="ws://localhost:$port/ws"
mint() { uv run --no-project -q --with 'websockets>=14,<17' python -I "$here/mint.py" "$url" "$@"; }
token=$(mint "$(cat "$tmp/store/admin.token")" "/invite-token conformance" apron_invite_)
bot=$(mint "$token" /invite-bot apron_bot_)
status=0
(cd "$tmp/suite" && uv run -q tests/conformance/conform.py "$url" --token "$token" --webpush \
	--webhook --bot-token "$bot" \
	--hide-skips --json "$tmp/report.json") || status=$?
[[ -s $tmp/report.json ]] || { echo "conform.py wrote no report (exit $status)" >&2; exit 1; }

uv run --no-project -q python -I "$here/check.py" "$tmp/report.json" "$here/expected.md"
