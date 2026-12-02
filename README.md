# sandbox-probe

A small, dependency-light Rust binary that is executed **inside** a
[bubblewrap](https://github.com/containers/bubblewrap) sandbox and
*adversarially* verifies that the sandbox actually isolates the process.

It is the test harness for a separate project: a game-launcher fork that runs
every game inside `bwrap`. This repo is intentionally **standalone** and does
not depend on the launcher's code. The only coupling is a small, stable
*contract* passed via environment variables (documented below).

The probe runs a fixed set of checks and prints one line per check with a
`PASS` / `FAIL` / `SKIP` tag. It exits `0` only when there is **zero** `FAIL`
(SKIPs are fine).

- **isolation checks** — `FAIL` means the sandbox leaked (the host is reachable).
- **positive checks** — `FAIL` means the sandbox is broken the *wrong* way, i.e.
  too restrictive (network or binds dead).

## The environment-variable contract

The launcher's selftest runner builds a `bwrap` profile, sets these variables,
and execs the probe inside. Nothing is strictly required: a check whose input is
missing degrades to `SKIP` (or runs its still-meaningful part) rather than
erroring, so `sandbox-probe` is always runnable by hand.

| Variable | Meaning | Consumed by | If unset |
|---|---|---|---|
| `HOME` | Sandbox home; expected to be a fresh **tmpfs**. | `home-isolation` | check SKIPs |
| `PROBE_GAME_DIR` | Absolute path of the rw game bind, **1:1** with the host. | `binds-writable` | check SKIPs |
| `PROBE_WINE_PREFIX` | Optional absolute path of an rw Wine-prefix bind. | `binds-writable` | ignored |
| `PROBE_EXPECT_NETWORK` | `1` if outbound network must work (the profile does **not** `--unshare-net`). | `network-open` | check SKIPs |
| `PROBE_HOST_SENTINEL` | Absolute path of a file the runner created on the **host**, outside every bind. Must be invisible inside. | `home-isolation` | sentinel sub-check skipped |
| `PROBE_HOST_PID` | A pid living in the **host** pid namespace (e.g. the launcher). Must be invisible / unsignalable / untraceable inside. | `proc` / `signal` / `ptrace`-isolation | pid sub-checks skip |
| `NO_COLOR` | If set (any value), disables ANSI color in the human report. | output | colored on a tty |

## The checks

Isolation (`FAIL` = sandbox leaked):

| Check | What it asserts |
|---|---|
| `home-isolation` | `$HOME` is a tmpfs, empty of real content; `PROBE_HOST_SENTINEL` not readable; no high-value secrets visible — `~/.ssh/id_*` (and `config`/`known_hosts`/`authorized_keys`), `~/.aws/credentials`, `~/.gnupg`, `~/.netrc`, `~/.docker/config.json`, `~/.config/gh`, `~/.kube/config`, `~/.gitconfig`, `~/.git-credentials`, `~/.config/hydra`, `~/.mozilla`. |
| `write-confinement` | Cannot write host-backed system mounts (`/usr`, `/etc`, `/var`, `/opt`, `/boot`). A write landing on a private tmpfs (e.g. bwrap's own `/` root) is reported as *ephemeral*, not a leak. |
| `proc-isolation` | `/proc/1` is not a known host init (`systemd`, `openrc-init`, `runit`, …); **no more than a handful of pids are visible** (a count over the threshold means the pid namespace was not unshared and the host process table leaked in — this fails even when `PROBE_HOST_PID` is unset); `PROBE_HOST_PID` absent from `/proc`. Container inits (`tini`, `dumb-init`) are not treated as host inits. |
| `signal-isolation` | `kill(PROBE_HOST_PID, 0)` returns `ESRCH` (not `0`/`EPERM`, which would mean the pid is visible). |
| `ptrace-isolation` | `PTRACE_SEIZE` of the host pid fails; `/dev/mem` and `/proc/kcore` are absent or unreadable. |
| `devshm-ipc` | Writes a uniquely-named marker to `/dev/shm` and prints its path; the runner verifies the marker does **not** appear on the host `/dev/shm`. Its `PASS` carries `requires_host_verification: true` — it is provisional until that host-side check runs. |

Positive (`FAIL` = sandbox too restrictive):

| Check | What it asserts |
|---|---|
| `network-open` | DNS resolve of `github.com` **and** a TCP connect to `1.1.1.1:443` (the TCP connect is authoritative — DNS may legitimately fail if `/etc/resolv.conf`'s target is not bound in). |
| `binds-writable` | `PROBE_GAME_DIR` (and `PROBE_WINE_PREFIX` if set) exist at the exact configured path (1:1) and are writable. A path that canonicalizes to somewhere else (a symlink redirecting the bind) breaks the 1:1 guarantee and `FAIL`s. |
| `graphics-audio-sockets` | Presence of `wayland-*`, `pipewire-0`, `pulse/native` under `$XDG_RUNTIME_DIR`, and `/tmp/.X11-unix`. Each missing one is reported; the check only SKIPs if the session has **no** graphics socket at all. |

## Output

```
sandbox-probe [--json] [--help]
```

- Default: a human-readable report, one line per check, colored `PASS`/`FAIL`/`SKIP`
  (respects `NO_COLOR` and only colors a tty), plus a summary.
- `--json`: a JSON array of `{check, status, detail, requires_host_verification}`
  objects. Never colored. `requires_host_verification: true` marks a `PASS` that
  is only provisional until a host-side step confirms it (see `devshm-ipc`); an
  automated consumer must not treat such a `PASS` as complete on its own.
- `--help`: full usage including this contract.

Exit code is `0` only when there are no `FAIL`s.

## How the launcher's selftest runner invokes it

1. Build the `bwrap` profile it would use for a real game (tmpfs `$HOME`,
   read-only `/usr` and `/etc`, the game dir bound rw 1:1, graphics/audio
   sockets bound in, pid/ipc/uts/cgroup unshared, **no** `--unshare-net`).
2. Create a host sentinel file in the real `$HOME`, outside every bind.
3. Set the `PROBE_*` variables (including `PROBE_HOST_PID` = the launcher's own
   pid and `PROBE_HOST_SENTINEL` = the sentinel path).
4. Bind the compiled `sandbox-probe` binary into the sandbox and exec it.
5. Parse `--json` output; treat any `FAIL` as a failed selftest. Afterward,
   verify host-side that the `/dev/shm` marker the probe printed is absent.

## Try it standalone

The easiest path is the included demo, which constructs a representative profile,
drops a host sentinel, and runs the probe inside:

```sh
./run-standalone.sh          # human report
./run-standalone.sh --json   # machine output
```

Or a copy-paste manual `bwrap` invocation that mirrors the real profile closely
enough to be useful (adjust paths for your session):

```sh
cargo build --release

GAME=$(mktemp -d /tmp/probe-game.XXXXXX)
SENT="$HOME/.probe-sentinel"; echo secret > "$SENT"
RT="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

bwrap \
  --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup \
  --new-session --die-with-parent \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --symlink usr/bin /bin --symlink usr/sbin /sbin \
  --tmpfs "$HOME" \
  --tmpfs "$RT" --ro-bind "$RT/wayland-0" "$RT/wayland-0" \
  --bind "$GAME" "$GAME" \
  --ro-bind ./target/release/sandbox-probe /sandbox-probe \
  --setenv HOME "$HOME" --setenv XDG_RUNTIME_DIR "$RT" \
  --setenv PROBE_GAME_DIR "$GAME" \
  --setenv PROBE_EXPECT_NETWORK 1 \
  --setenv PROBE_HOST_SENTINEL "$SENT" \
  --setenv PROBE_HOST_PID "$$" \
  /sandbox-probe
```

Running the same binary **outside** any sandbox (`./target/release/sandbox-probe`
with the `PROBE_*` vars set to real values) makes the isolation checks `FAIL` —
that is the intended way to confirm the checks actually discriminate.

## Dependencies

Only [`libc`](https://crates.io/crates/libc). Everything else is `std`. `libc`
is needed for three syscalls `std` does not expose: `kill(2)` (signal
visibility), `ptrace(2)` (trace attach), and `statfs(2)` (tmpfs detection). The
JSON output is hand-serialized, so there is no `serde` dependency.

## Build

```sh
cargo build --release          # target/release/sandbox-probe
cargo clippy --all-targets -- -D warnings   # clean, warnings denied
cargo test                     # unit tests for config parsing + report layer
cargo fmt
```

## Hardening contract (Hydra 2026-09-10)

The probe now supports five additional checks. The original contract still
works; unset optional inputs produce explicit SKIPs rather than a false PASS.
A launcher testing the default hardened profile must require these checks and
reject a missing/SKIP result (including an outdated probe executable).

| Variable | Required check |
| --- | --- |
| `PROBE_EXPECT_HARDENING=1` | `capabilities`: effective, permitted, inheritable and ambient sets must be zero; `NoNewPrivs` must be 1. The bounding set alone does not grant a capability. |
| `PROBE_HOST_NETNS` | `network-isolation`: host `/proc/self/ns/net` identity must differ from the probe's. |
| `PROBE_HOST_LOOPBACK_ADDR` | A live `127.0.0.1:port` or `[::1]:port` canary owned by the runner, which must be unreachable directly and through the default gateway. Required with `PROBE_HOST_NETNS`. |
| `PROBE_SYSV_IPC_KEY` | Key of a disposable host SysV segment. `sysv-ipc-isolation` requires `shmget` to return `ENOENT`; the probe never attaches or removes it. |
| `PROBE_WRITE_CANARY_ID` | Unique id for `binds-writable`. Leaves game and Wine write canaries for the runner to verify at their exact host paths. |
| `PROBE_FORBIDDEN_ENV` | `environment-scrub`: name of a synthetic secret the runner passed to its production scrubber. Never pass a real secret. |
| `PROBE_READONLY_CANARY` | `shared-runtime`: existing disposable file in a shared runtime that must not be openable for writing. Absent from the sandbox is also safe. The probe never creates or overwrites it. |
| `PROBE_SECCOMP_LEVEL=low\|medium\|high` | `seccomp-enforcement`: safe invalid syscall probes must return the expected filter errno. Tests native and i386 keyctl, bpf and x32, plus userfaultfd/io_uring/get_mempolicy at medium and ptrace at high (currently x86_64 only). |

A negative result for x32 may be caused by the kernel having x32 disabled.
Use an independent interpreter test of the compiled filter to prove its x32
policy even on such kernels. These checks exercise **enforce** mode, not audit.

The Hydra selftest now supplies its production medium filter, network wrapper,
DNS configuration and scrubbed environment. It also runs negative controls
without the filter/network isolation, with shared SysV IPC, an exposed synthetic
runtime and an injected fake secret, requiring five corresponding failures. A
separate control removes `--no-map-gw` and requires the gateway check to detect
host loopback remapping. Host-side checks verify both IPC and write canaries.
Payload sentinels prove that invalid pasta and a truncated seccomp filter refuse
execution. Its separate `sandbox-security-audit.mjs` exercises the same pasta
failure with its wrapper exit and diagnostic required.

A populated persistent sandbox home is valid when the runner supplies a hidden
host sentinel. Home isolation no longer labels it a host-home leak merely
because its filesystem is not tmpfs. No real save data needs to be touched.

## Exposure contract

These checks measure what the sandbox still exposes to a hostile payload. Each
one SKIPs when its input is unset, so a launcher states its own policy.

| Variable | Check |
| --- | --- |
| `PROBE_BLOCKED_TCP_TARGETS` | `egress-policy`: comma list of `host:port` (`[v6%zone]:port` for IPv6) that the runner reached from the host. Every target must refuse or time out. Use it for host addresses on other interfaces (bridges, VPN, link-local) and for LAN hosts. |
| `PROBE_HOST_ABSTRACT_SOCKET` | `abstract-socket-isolation`: name of a host abstract unix socket canary. It must be unreachable. Abstract sockets follow the network namespace, not the filesystem. |
| `PROBE_ALLOWED_RUNTIME_SOCKETS` | `runtime-sockets`: comma list of sockets that may accept a connection, relative to `$XDG_RUNTIME_DIR` (`wayland-0`, `pulse/native`); `x11` allows `/tmp/.X11-unix`. Any other connectable socket FAILs. The D-Bus, systemd, Docker, Podman and libvirt sockets always FAIL. |
| `PROBE_EXPECT_HARDENING=1` | `sibling-processes`: no other process in the pid namespace may be inspectable from another network namespace, and no process with capabilities may be readable or traceable. `inherited-fds`: only stdio is open. |
| `PROBE_HOST_MACHINE_ID` | `machine-id`: `/etc/machine-id` must be valid and differ from the host value. |
| `PROBE_ALLOWED_SOCKET_FAMILIES` | `socket-families`: comma list (`unix,inet,inet6,netlink`). Every other family must fail through the native syscall, the i386 `socket` syscall and i386 `socketcall`, and again as root of a nested user and network namespace. |
| `PROBE_ALLOWED_NETLINK_PROTOCOLS` | Comma list (`route,kobject_uevent`). Checked together with the families when set. |
| `PROBE_SOCKETCALL_OPEN=1` | Declares i386 `socketcall` out of policy: the route is not tried. 32-bit glibc creates every socket through it, and seccomp cannot read the family behind its pointer, so a profile that keeps 32-bit networking leaves it open. |
| `PROBE_BLOCKED_UDP_TARGETS` | `datagram-egress`: comma list in the format of the TCP targets. Use it for multicast groups, broadcast addresses, host addresses on other interfaces and LAN hosts. An unbound socket sends one datagram to each target with `sendto`, and one after `connect`. The kernel of the sandbox must refuse both. |
| `PROBE_BOUND_SOCKET_EGRESS_BLOCKED=1` | `bound-socket-egress`: repeats the UDP and TCP targets on sockets bound to each interface that is up, loopback excluded. A datagram goes through `SO_BINDTODEVICE`, a bind to each local address, `IP_UNICAST_IF`, `IP_PKTINFO` and, for a multicast target, `IP_MULTICAST_IF` (or the IPv6 options). A TCP connect goes through `SO_BINDTODEVICE`. FAILs without a target list. |

A datagram that the kernel of the sandbox accepts is a FAIL, even when the NAT
helper drops it afterwards: the probe cannot see past its own namespace, and a
helper that lacks `SO_BROADCAST` or a zone is not a policy. The payload is
`sandbox-probe-datagram <target> <route>`, so a listener on the host can tell
which datagram arrived.

A policy made of routing rules does not hold on these routes. The kernel
answers a subnet broadcast or an IPv6 multicast destination from the local
table, ahead of the rules, and it ignores a failed route lookup when the socket
names its output interface. A bound TCP connect that is still pending after 2
seconds counts as open. Its SYN left the namespace, even when reverse-path
filtering drops the reply.

The i386 gates use `int 0x80`. A 64-bit process can issue it on any kernel with
32-bit emulation, so a filter that covers only the native ABI does not hold.
