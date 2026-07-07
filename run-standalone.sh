#!/usr/bin/env bash
# run-standalone.sh - build sandbox-probe and run it inside a representative
# bubblewrap sandbox that mirrors the launcher's real game profile closely
# enough to be useful WITHOUT the launcher.
#
# It constructs the sandbox contract for you: a tmpfs $HOME, read-only /usr and
# /etc, an rw "game dir" under /tmp bound 1:1, wayland/pipewire/pulse/X11 socket
# binds, unshared pid/ipc/uts/cgroup namespaces, and NO --unshare-net (network
# must stay open). It also drops a host sentinel in your REAL $HOME and passes
# PROBE_HOST_SENTINEL + PROBE_HOST_PID=$$ so the isolation checks are meaningful.
#
# Usage:  ./run-standalone.sh [--json]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
probe="$here/target/release/sandbox-probe"

echo "==> building release binary"
( cd "$here" && cargo build --release )

# --- host-side fixtures -----------------------------------------------------
# A sentinel in the REAL home, outside every bind: it MUST be invisible inside.
sentinel="$HOME/.sandbox-probe-sentinel-$$"
echo "top-secret-$$-$(date +%s)" > "$sentinel"
cleanup() { rm -f "$sentinel"; }
trap cleanup EXIT

# An rw "game dir" bound 1:1 at the same absolute path inside and out.
game_dir="$(mktemp -d /tmp/sandbox-probe-game.XXXXXX)"
trap 'cleanup; rm -rf "$game_dir"' EXIT
echo "placeholder game payload" > "$game_dir/game.bin"

runtime="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

# --- optional socket binds: only bind what the host session actually has ----
sock_binds=()
add_bind() { [ -e "$1" ] && sock_binds+=( --ro-bind "$1" "$1" ); }
shopt -s nullglob
for w in "$runtime"/wayland-*; do
  case "$w" in *.lock) continue;; esac
  add_bind "$w"
done
shopt -u nullglob
add_bind "$runtime/pipewire-0"
add_bind "$runtime/pulse/native"
[ -d /tmp/.X11-unix ] && sock_binds+=( --ro-bind /tmp/.X11-unix /tmp/.X11-unix )

echo "==> host sentinel : $sentinel"
echo "==> game dir bind : $game_dir"
echo "==> runtime dir   : $runtime"
echo "==> launching probe inside bwrap"
echo

# --- the sandbox ------------------------------------------------------------
# NOTE: deliberately NO --unshare-net; network must remain open.
# Not 'exec': we want the EXIT trap to clean up the host fixtures afterwards.
rc=0
/usr/bin/bwrap \
  --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup \
  --new-session \
  --die-with-parent \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind /etc /etc \
  --symlink usr/lib /lib \
  --symlink usr/lib64 /lib64 \
  --symlink usr/bin /bin \
  --symlink usr/sbin /sbin \
  --tmpfs "$HOME" \
  --tmpfs "$runtime" \
  "${sock_binds[@]}" \
  --bind "$game_dir" "$game_dir" \
  --ro-bind "$probe" /sandbox-probe \
  --setenv HOME "$HOME" \
  --setenv XDG_RUNTIME_DIR "$runtime" \
  --setenv PROBE_GAME_DIR "$game_dir" \
  --setenv PROBE_EXPECT_NETWORK 1 \
  --setenv PROBE_HOST_SENTINEL "$sentinel" \
  --setenv PROBE_HOST_PID "$$" \
  /sandbox-probe "$@" || rc=$?

exit "$rc"
