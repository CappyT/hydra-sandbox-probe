//! sandbox-probe: an adversarial verifier that runs INSIDE a bubblewrap
//! sandbox and checks that the sandbox actually isolates the process.
//!
//! See `--help` for the environment-variable contract, or README.md.

mod checks;
mod config;
mod exposure;
mod hardening;
mod report;
mod socket_routes;

use config::Config;

const HELP: &str = "\
sandbox-probe - verify a bubblewrap sandbox actually isolates this process

USAGE:
    sandbox-probe [--json] [--help]

    Run this binary INSIDE the sandbox you want to test. It runs a fixed set of
    isolation and positive checks and prints one line per check. Exit code is 0
    only when there are zero FAILs (SKIPs are fine).

FLAGS:
    --json      Emit a JSON array of {check, status, detail,
                requires_host_verification} instead of the human-readable
                report. Never colored. A check with requires_host_verification
                = true is only provisional: its PASS still needs a host-side
                confirmation step (see devshm-ipc).
    -h, --help  Show this help (including the env-var contract) and exit.

ENVIRONMENT (the sandbox contract):
    HOME                Sandbox home; expected to be a fresh tmpfs. Used by
                        home-isolation. Normally set by the shell/bwrap.
    PROBE_GAME_DIR      Absolute path of the rw game bind, 1:1 with the host.
                        Used by binds-writable. SKIP if unset.
    PROBE_WINE_PREFIX   Optional absolute path of an rw Wine-prefix bind.
                        Used by binds-writable if set.
    PROBE_EXPECT_NETWORK  Set to 1 if outbound network must work (it should:
                        the profile does NOT unshare-net). Enables network-open.
    PROBE_HOST_SENTINEL Absolute path of a file the runner created on the HOST
                        outside every bind. It MUST be invisible inside. Used by
                        home-isolation. SKIP-ish if unset.
    PROBE_HOST_PID      A pid living in the HOST pid namespace (e.g. the
                        launcher). Must be invisible/unsignalable/untraceable
                        inside. Used by proc/signal/ptrace-isolation. SKIP the
                        pid-specific assertions if unset.
    PROBE_EXPECT_HARDENING=1  Require zero capabilities and no_new_privs.
    PROBE_HOST_NETNS    Host network namespace identity (readlink /proc/self/ns/net).
    PROBE_HOST_LOOPBACK_ADDR  Live host loopback canary address (ip:port).
    PROBE_SYSV_IPC_KEY Disposable host SysV key that must be absent (ENOENT).
    PROBE_WRITE_CANARY_ID Unique id for host-verified game/Wine write canaries.
    PROBE_FORBIDDEN_ENV Name of a synthetic environment secret that must be absent.
    PROBE_READONLY_CANARY Disposable shared runtime file that must not be writable.
    PROBE_SECCOMP_LEVEL low, medium or high; require enforcement (not audit).
    PROBE_BLOCKED_TCP_TARGETS  Comma list of host:port ([v6%zone]:port) the
                        runner reached from the host and that must fail here.
    PROBE_HOST_ABSTRACT_SOCKET  Name of a host abstract unix socket canary.
    PROBE_ALLOWED_RUNTIME_SOCKETS  Comma list of sockets that may be connectable,
                        relative to XDG_RUNTIME_DIR; `x11` allows /tmp/.X11-unix.
    PROBE_HOST_MACHINE_ID  Host /etc/machine-id; the sandbox must show another.
    PROBE_ALLOWED_SOCKET_FAMILIES  Comma list (unix,inet,inet6,netlink,...).
                        Every other family must fail, also in a nested userns
                        and through the i386 syscall gates.
    PROBE_ALLOWED_NETLINK_PROTOCOLS  Comma list (route,kobject_uevent,...).
                        Checked with the families when set.
    PROBE_SOCKETCALL_OPEN=1  i386 socketcall is out of policy; do not try it.
    PROBE_BLOCKED_UDP_TARGETS  Comma list of host:port ([v6%zone]:port): groups,
                        broadcast and host addresses that must refuse a datagram.
    PROBE_BOUND_SOCKET_EGRESS_BLOCKED=1  Repeat the UDP and TCP targets on
                        sockets bound to an interface; every send must fail.
    NO_COLOR            If set, disables ANSI color in the human report.

CHECKS:
    isolation (FAIL = sandbox leaked):
      home-isolation        real home / sentinel / ssh keys / credentials
                            (aws, gnupg, netrc, docker, gh, ...) not visible
      write-confinement     cannot write host-backed /usr, /etc, /var, ...
      proc-isolation        /proc/1 is not a host init, host pid absent, and
                            few pids visible (a large count = pid ns leaked)
      signal-isolation      kill(host_pid,0) == ESRCH
      ptrace-isolation      cannot ptrace host pid; /dev/mem,/proc/kcore closed
      devshm-ipc            writes a private /dev/shm marker; PASS is provisional
                            (requires_host_verification) until the runner
                            confirms the marker is absent on the host
      sysv-ipc-isolation    host SysV IPC segment cannot be looked up (ENOENT)
      egress-policy         forbidden host/LAN targets do not accept a connection
      abstract-socket-isolation  host abstract unix sockets are unreachable
      runtime-sockets       only allowlisted desktop sockets are connectable;
                            bus, container and manager sockets never are
      sibling-processes     helpers with capabilities or in another network
                            namespace are closed to the payload
      inherited-fds         nothing but stdio is inherited
      machine-id            /etc/machine-id is not the host identity
      socket-families       only allowlisted socket families can be created
      datagram-egress       the kernel refuses a datagram to a forbidden target
      bound-socket-egress   a socket bound to an interface reaches no forbidden
                            target, by datagram or by TCP
    positive (FAIL = sandbox too restrictive / broken the wrong way):
      network-open          DNS + TCP to 1.1.1.1:443 works
      binds-writable        PROBE_GAME_DIR / PROBE_WINE_PREFIX exist 1:1 (a
                            symlink-redirected path FAILs) and are rw
      graphics-audio-sockets  wayland/pipewire/pulse/X11 sockets present
";

fn main() {
    let mut json = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                print!("{HELP}");
                return;
            }
            other => {
                eprintln!("sandbox-probe: unknown argument {other:?}; try --help");
                std::process::exit(2);
            }
        }
    }

    let cfg = Config::from_env();
    let mut results = checks::run_all(&cfg);
    results.extend(hardening::run_all());
    results.extend(exposure::run_all());
    results.extend(socket_routes::run_all());

    if json {
        report::print_json(&results);
    } else {
        report::print_human(&results);
    }

    std::process::exit(report::exit_code(&results));
}
