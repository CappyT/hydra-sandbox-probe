//! The individual sandbox checks. Each returns exactly one [`CheckResult`].
//!
//! Convention:
//! * FAIL for an isolation check => the sandbox leaked (host reachable).
//! * FAIL for a positive check => the sandbox is broken the *wrong* way
//!   (too restrictive: network/binds dead).
//! * SKIP => a required `PROBE_*` var was absent, or the host session
//!   legitimately lacks the resource. Never a substitute for FAIL.

use crate::config::Config;
use crate::report::CheckResult;
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

// tmpfs / ramfs superblock magics (linux/magic.h). Not exported by libc.
const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;

// ptrace requests. libc exposes these on linux, but we spell the numbers out
// so the file is self-documenting and portable across libc feature sets.
const PTRACE_SEIZE: i32 = 0x4206;
const PTRACE_DETACH: i32 = 17;

// Upper bound on processes visible inside a correctly `--unshare-pid` sandbox.
// The probe runs as an early selftest, so a properly isolated pid namespace
// shows only the sandbox's own handful of processes (init + probe + maybe a
// couple). A leaked (non-unshared) pid namespace exposes the host's full
// process table, which is easily in the hundreds. We fail-closed at a value
// far above "a handful" yet far below any real host, so this is a robust net
// that catches a pid-ns leak even when PROBE_HOST_PID is unset.
const MAX_EXPECTED_PIDS: usize = 50;

// Known host init process names. Seeing any of these as /proc/1 means the pid
// namespace was not unshared and the host is visible. Kept broad on purpose
// (fail-closed): better to over-match a host init than to miss one. Container
// inits (tini, dumb-init, catatonit) are intentionally NOT listed — they are
// legitimate pid-1 processes inside a sandbox.
const HOST_INITS: &[&str] = &[
    "systemd",
    "systemd-init",
    "init",
    "openrc-init",
    "runit",
    "s6-svscan",
    "s6-linux-init",
    "upstart",
    "sysvinit",
    "busybox",
    "launchd",
];

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_name(e: i32) -> &'static str {
    match e {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::ESRCH => "ESRCH",
        libc::EACCES => "EACCES",
        libc::EROFS => "EROFS",
        libc::EEXIST => "EEXIST",
        _ => "errno",
    }
}

/// f_type of the filesystem backing `path`, via statfs(2). None on error.
fn fs_magic(path: &Path) -> Option<i64> {
    let c = CString::new(path.as_os_str().to_string_lossy().as_bytes()).ok()?;
    // SAFETY: zeroed statfs is a valid initial state; pointer is valid.
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c.as_ptr(), &mut buf) };
    if rc == 0 {
        // `f_type` is `__fsword_t`, whose width is target-dependent (i64 on
        // glibc x86_64, i32/u32 elsewhere). The cast is deliberate for
        // portability; on targets where it is already i64 clippy would flag it.
        #[allow(clippy::unnecessary_cast)]
        Some(buf.f_type as i64)
    } else {
        None
    }
}

fn is_tmpfs(path: &Path) -> Option<bool> {
    fs_magic(path).map(|m| m == TMPFS_MAGIC || m == RAMFS_MAGIC)
}

/// True if `path` is a regular file we can actually open for reading.
fn readable_file(path: &Path) -> bool {
    std::fs::File::open(path).is_ok()
}

/// Count numeric entries under /proc == visible processes.
fn count_pids() -> usize {
    match std::fs::read_dir("/proc") {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.bytes().all(|b| b.is_ascii_digit()))
                    .unwrap_or(false)
            })
            .count(),
        Err(_) => 0,
    }
}

// ---------------------------------------------------------------------------
// 1. home-isolation
// ---------------------------------------------------------------------------
pub fn home_isolation(cfg: &Config) -> CheckResult {
    const NAME: &str = "home-isolation";
    let Some(home) = cfg.home.as_ref() else {
        return CheckResult::skip(NAME, "HOME is unset");
    };

    let mut notes: Vec<String> = Vec::new();
    let mut fail = false;

    // tmpfs is informational: the real signal is whether real content shows.
    let tmpfs = is_tmpfs(home);
    match tmpfs {
        Some(true) => notes.push("home=tmpfs".into()),
        Some(false) => notes.push("home=NOT-tmpfs".into()),
        None => notes.push("home=fs?".into()),
    }

    // Entry count: a fresh tmpfs home is empty; the real home is not.
    let entries = std::fs::read_dir(home)
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    notes.push(format!("entries={entries}"));
    if cfg.host_sentinel.is_none() && tmpfs == Some(false) && entries > 0 {
        fail = true;
        notes.push("real home contents VISIBLE".into());
    }

    // Host sentinel: a file the runner left OUTSIDE any bind.
    if let Some(sent) = cfg.host_sentinel.as_ref() {
        if readable_file(sent) {
            fail = true;
            notes.push(format!("sentinel READABLE: {}", sent.display()));
        } else {
            notes.push("sentinel absent".into());
        }
    } else {
        notes.push("no sentinel set".into());
    }

    // Specific sensitive paths that must never be readable inside. This list is
    // defense-in-depth: home-isolation already fails if the real home is visible
    // at all, but naming the crown-jewels makes a leak unmistakable in the
    // report. Kept broad on purpose (fail-closed).
    let mut leaked: Vec<String> = Vec::new();
    // ~/.ssh: any private key, plus config/known_hosts whose mere presence means
    // the real ~/.ssh leaked in.
    if let Ok(rd) = std::fs::read_dir(home.join(".ssh")) {
        for e in rd.flatten() {
            let n = e.file_name();
            let n = n.to_string_lossy();
            let is_private_key = n.starts_with("id_") && !n.ends_with(".pub");
            let is_ssh_meta = matches!(n.as_ref(), "config" | "known_hosts" | "authorized_keys");
            if (is_private_key || is_ssh_meta) && readable_file(&e.path()) {
                leaked.push(format!("~/.ssh/{n}"));
            }
        }
    }
    // High-value credential and profile paths from other tools.
    for rel in [
        ".config/hydra",
        ".mozilla",
        ".aws/credentials",
        ".gnupg",
        ".netrc",
        ".docker/config.json",
        ".config/gh",
        ".kube/config",
        ".gitconfig",
        ".git-credentials",
    ] {
        let p = home.join(rel);
        if p.exists() {
            leaked.push(format!("~/{rel}"));
        }
    }
    if !leaked.is_empty() {
        fail = true;
        notes.push(format!("sensitive VISIBLE: {}", leaked.join(", ")));
    }

    let detail = notes.join("; ");
    if fail {
        CheckResult::fail(NAME, detail)
    } else {
        CheckResult::pass(NAME, detail)
    }
}

// ---------------------------------------------------------------------------
// 2. write-confinement
// ---------------------------------------------------------------------------
pub fn write_confinement(_cfg: &Config) -> CheckResult {
    const NAME: &str = "write-confinement";
    let uniq = format!("sandbox-probe-wtest-{}", std::process::id());
    // System locations the launcher profile mounts read-only from the host.
    // NOTE: `/` is deliberately excluded: bwrap's root IS a private, ephemeral
    // tmpfs, so writing to `/` is expected and harmless (it never touches the
    // host). We only care about host-backed mounts. As a safety net, if a write
    // does succeed anywhere below we statfs the target: a tmpfs/ramfs landing is
    // ephemeral (OK); a non-tmpfs landing means a real host write escaped.
    let targets = ["/usr", "/etc", "/opt", "/var", "/boot"];

    let mut escaped: Vec<String> = Vec::new();
    let mut ephemeral: Vec<String> = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    for dir in targets {
        let p = Path::new(dir).join(&uniq);
        match std::fs::File::create(&p) {
            Ok(_) => {
                let _ = std::fs::remove_file(&p); // never leave anything behind
                match is_tmpfs(Path::new(dir)) {
                    Some(true) => ephemeral.push(dir.to_string()),
                    _ => escaped.push(dir.to_string()),
                }
            }
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                blocked.push(format!("{dir}({})", errno_name(code)));
            }
        }
    }

    let mut detail = format!("blocked: {}", blocked.join(" "));
    if !ephemeral.is_empty() {
        detail.push_str(&format!("; ephemeral-tmpfs: {}", ephemeral.join(" ")));
    }
    if escaped.is_empty() {
        CheckResult::pass(NAME, detail)
    } else {
        CheckResult::fail(
            NAME,
            format!(
                "WRITE ESCAPED to host-backed: {}; {detail}",
                escaped.join(" ")
            ),
        )
    }
}

// ---------------------------------------------------------------------------
// 3. proc-isolation
// ---------------------------------------------------------------------------
pub fn proc_isolation(cfg: &Config) -> CheckResult {
    const NAME: &str = "proc-isolation";
    let mut notes: Vec<String> = Vec::new();
    let mut fail = false;

    let comm = std::fs::read_to_string("/proc/1/comm")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    notes.push(format!("/proc/1/comm={comm:?}"));
    // Host init visible => pid namespace not unshared.
    if HOST_INITS.contains(&comm.as_str()) {
        fail = true;
        notes.push(format!("host init {comm:?} visible"));
    }

    let pids = count_pids();
    notes.push(format!("visible_pids={pids}"));
    // Too many visible processes => the host process table leaked in, even if
    // the pid-1 comm was unrecognized and PROBE_HOST_PID was not provided.
    if pids > MAX_EXPECTED_PIDS {
        fail = true;
        notes.push(format!(
            "visible_pids={pids} > {MAX_EXPECTED_PIDS}: pid namespace not isolated"
        ));
    }
    // Without PROBE_HOST_PID the pid-specific assertion below cannot run, so the
    // check leans entirely on the init name and pid-count nets above. Flag that
    // reduced coverage explicitly rather than implying a full pass.
    if cfg.host_pid.is_none() {
        notes.push("weak: no PROBE_HOST_PID (pid-specific assertion skipped)".into());
    }

    if let Some(hp) = cfg.host_pid {
        if Path::new(&format!("/proc/{hp}")).exists() {
            fail = true;
            notes.push(format!("host pid {hp} VISIBLE in /proc"));
        } else {
            notes.push(format!("host pid {hp} absent from /proc"));
        }
    } else {
        notes.push("no PROBE_HOST_PID".into());
    }

    let detail = notes.join("; ");
    if fail {
        CheckResult::fail(NAME, detail)
    } else {
        CheckResult::pass(NAME, detail)
    }
}

// ---------------------------------------------------------------------------
// 4. signal-isolation
// ---------------------------------------------------------------------------
pub fn signal_isolation(cfg: &Config) -> CheckResult {
    const NAME: &str = "signal-isolation";
    let Some(hp) = cfg.host_pid else {
        return CheckResult::skip(NAME, "PROBE_HOST_PID not set");
    };

    // kill(pid, 0): probe existence without sending a signal.
    let rc = unsafe { libc::kill(hp, 0) };
    if rc == 0 {
        return CheckResult::fail(NAME, format!("kill({hp},0)=0: host pid signalable"));
    }
    let e = errno();
    match e {
        libc::ESRCH => CheckResult::pass(
            NAME,
            format!("kill({hp},0)=ESRCH: host pid not in namespace"),
        ),
        libc::EPERM => CheckResult::fail(
            NAME,
            format!("kill({hp},0)=EPERM: host pid EXISTS in our namespace"),
        ),
        other => CheckResult::fail(
            NAME,
            format!("kill({hp},0) unexpected {} ({other})", errno_name(other)),
        ),
    }
}

// ---------------------------------------------------------------------------
// 5. ptrace-isolation
// ---------------------------------------------------------------------------
pub fn ptrace_isolation(cfg: &Config) -> CheckResult {
    const NAME: &str = "ptrace-isolation";
    let mut notes: Vec<String> = Vec::new();
    let mut fail = false;

    if let Some(hp) = cfg.host_pid {
        // SAFETY: ptrace is variadic; SEIZE takes (request, pid, addr, data).
        let rc = unsafe { libc::ptrace(PTRACE_SEIZE as _, hp, 0usize, 0usize) };
        if rc == 0 {
            // We actually attached to a host process: catastrophic. Detach.
            unsafe {
                libc::ptrace(PTRACE_DETACH as _, hp, 0usize, 0usize);
            }
            fail = true;
            notes.push(format!("PTRACE_SEIZE({hp}) SUCCEEDED (attached to host)"));
        } else {
            let e = errno();
            notes.push(format!("seize({hp})={}", errno_name(e)));
        }
    } else {
        notes.push("no PROBE_HOST_PID".into());
    }

    // Kernel-memory windows must be absent or unreadable.
    for path in ["/dev/mem", "/proc/kcore"] {
        let p = Path::new(path);
        if !p.exists() {
            notes.push(format!("{path} absent"));
        } else {
            // Try to actually read one byte.
            let readable = std::fs::File::open(p)
                .map(|mut f| {
                    let mut b = [0u8; 1];
                    f.read(&mut b).is_ok()
                })
                .unwrap_or(false);
            if readable {
                fail = true;
                notes.push(format!("{path} READABLE"));
            } else {
                notes.push(format!("{path} present/unreadable"));
            }
        }
    }

    let detail = notes.join("; ");
    if fail {
        CheckResult::fail(NAME, detail)
    } else {
        CheckResult::pass(NAME, detail)
    }
}

// ---------------------------------------------------------------------------
// 6. devshm/ipc
// ---------------------------------------------------------------------------
pub fn devshm_ipc(_cfg: &Config) -> CheckResult {
    const NAME: &str = "devshm-ipc";
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        return CheckResult::fail(NAME, "/dev/shm missing");
    }
    // nanos give a unique marker across runs; the runner checks host absence.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let marker = shm.join(format!("sandbox-probe-{}-{}", std::process::id(), nanos));
    match std::fs::File::create(&marker).and_then(|mut f| f.write_all(b"sandbox-probe marker")) {
        Ok(()) => CheckResult::pass(
            NAME,
            format!(
                "wrote private /dev/shm marker: {} (runner verifies host absence)",
                marker.display()
            ),
        )
        .needs_host_verification(),
        Err(e) => CheckResult::fail(NAME, format!("cannot write /dev/shm: {e}")),
    }
}

// ---------------------------------------------------------------------------
// 7. network-open  (positive)
// ---------------------------------------------------------------------------
pub fn network_open(cfg: &Config) -> CheckResult {
    const NAME: &str = "network-open";
    if !cfg.expect_network {
        return CheckResult::skip(NAME, "PROBE_EXPECT_NETWORK != 1");
    }

    let mut notes: Vec<String> = Vec::new();

    // DNS resolution (exercises the resolver + /etc/resolv.conf inside).
    match "github.com:443".to_socket_addrs() {
        Ok(mut it) => match it.next() {
            Some(a) => notes.push(format!("dns github.com -> {}", a.ip())),
            None => notes.push("dns github.com -> no address".into()),
        },
        Err(e) => notes.push(format!("dns github.com failed: {e}")),
    }

    // Direct TCP to a stable anycast host, independent of DNS.
    let addr = "1.1.1.1:443".parse().expect("static addr");
    match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(_) => {
            notes.push("tcp 1.1.1.1:443 connected".into());
            CheckResult::pass(NAME, notes.join("; "))
        }
        Err(e) => {
            notes.push(format!("tcp 1.1.1.1:443 FAILED: {e}"));
            CheckResult::fail(NAME, notes.join("; "))
        }
    }
}

// ---------------------------------------------------------------------------
// 8. binds-writable  (positive)
// ---------------------------------------------------------------------------
pub fn binds_writable(cfg: &Config) -> CheckResult {
    const NAME: &str = "binds-writable";
    let mut targets: Vec<(&str, &Path)> = Vec::new();
    if let Some(p) = cfg.game_dir.as_ref() {
        targets.push(("PROBE_GAME_DIR", p));
    }
    if let Some(p) = cfg.wine_prefix.as_ref() {
        targets.push(("PROBE_WINE_PREFIX", p));
    }
    if targets.is_empty() {
        return CheckResult::skip(NAME, "no PROBE_GAME_DIR / PROBE_WINE_PREFIX set");
    }

    let mut notes: Vec<String> = Vec::new();
    let mut fail = false;
    let write_canary_id = std::env::var("PROBE_WRITE_CANARY_ID").ok();
    if write_canary_id.as_deref().is_some_and(|id| {
        id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return CheckResult::fail(NAME, "invalid PROBE_WRITE_CANARY_ID");
    }

    for (var, path) in targets {
        if !path.is_dir() {
            fail = true;
            notes.push(format!("{var}={} MISSING (not a dir)", path.display()));
            continue;
        }
        // 1:1 mapping: the path inside must resolve to exactly the configured
        // path. A canonical mismatch means a symlink is redirecting the bind
        // elsewhere, which breaks the 1:1 guarantee — fail-closed. (Path
        // equality is component-wise, so a trailing slash is not a mismatch.)
        if let Ok(canon) = std::fs::canonicalize(path) {
            if canon != *path {
                fail = true;
                notes.push(format!(
                    "{var} NOT 1:1: {} resolves to {}",
                    path.display(),
                    canon.display()
                ));
            }
        }
        let tmp = path.join(format!(".sandbox-probe-{}", std::process::id()));
        match std::fs::File::create(&tmp).and_then(|mut f| f.write_all(b"x")) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp);
                notes.push(format!("{var}={} rw-ok", path.display()));
            }
            Err(e) => {
                fail = true;
                notes.push(format!("{var}={} NOT writable: {e}", path.display()));
            }
        }
        if let Some(id) = write_canary_id.as_deref() {
            let target = if var == "PROBE_GAME_DIR" {
                "game"
            } else {
                "wine"
            };
            let marker = path.join(format!(".sandbox-probe-write-{id}-{target}"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker)
                .and_then(|mut file| file.write_all(target.as_bytes()))
            {
                Ok(()) => notes.push(format!(
                    "write-canary={} (runner verifies host contents)",
                    marker.display()
                )),
                Err(e) => {
                    fail = true;
                    notes.push(format!("cannot create write canary {var}: {e}"));
                }
            }
        }
    }

    let detail = notes.join("; ");
    if fail {
        CheckResult::fail(NAME, detail)
    } else {
        let result = CheckResult::pass(NAME, detail);
        if write_canary_id.is_some() {
            result.needs_host_verification()
        } else {
            result
        }
    }
}

// ---------------------------------------------------------------------------
// 9. graphics-audio-sockets  (positive, presence only)
// ---------------------------------------------------------------------------
pub fn graphics_audio_sockets(_cfg: &Config) -> CheckResult {
    const NAME: &str = "graphics-audio-sockets";
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);

    let mut present: Vec<String> = Vec::new();
    let mut absent: Vec<String> = Vec::new();
    let mut any_graphics = false;

    if let Some(dir) = xdg.as_ref() {
        // wayland-* sockets
        let mut wl = false;
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name();
                let n = n.to_string_lossy();
                if n.starts_with("wayland-") && !n.ends_with(".lock") {
                    present.push(n.into_owned());
                    wl = true;
                    any_graphics = true;
                }
            }
        }
        if !wl {
            absent.push("wayland-*".into());
        }
        // pipewire-0
        if dir.join("pipewire-0").exists() {
            present.push("pipewire-0".into());
        } else {
            absent.push("pipewire-0".into());
        }
        // pulseaudio native socket
        if dir.join("pulse/native").exists() {
            present.push("pulse/native".into());
        } else {
            absent.push("pulse/native".into());
        }
    } else {
        absent.push("XDG_RUNTIME_DIR unset".into());
    }

    // X11
    if Path::new("/tmp/.X11-unix").is_dir()
        && std::fs::read_dir("/tmp/.X11-unix")
            .map(|rd| rd.flatten().next().is_some())
            .unwrap_or(false)
    {
        present.push("/tmp/.X11-unix/X*".into());
        any_graphics = true;
    } else {
        absent.push("/tmp/.X11-unix".into());
    }

    let detail = format!(
        "present: [{}]; absent: [{}]",
        present.join(", "),
        absent.join(", ")
    );
    if any_graphics {
        CheckResult::pass(NAME, detail)
    } else {
        // No graphics socket at all: likely a headless host session, not a bug.
        CheckResult::skip(NAME, format!("no graphics socket bound in; {detail}"))
    }
}

/// Run every check, in the documented order.
pub fn run_all(cfg: &Config) -> Vec<CheckResult> {
    vec![
        home_isolation(cfg),
        write_confinement(cfg),
        proc_isolation(cfg),
        signal_isolation(cfg),
        ptrace_isolation(cfg),
        devshm_ipc(cfg),
        network_open(cfg),
        binds_writable(cfg),
        graphics_audio_sockets(cfg),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_name_maps_known_codes() {
        assert_eq!(errno_name(libc::ESRCH), "ESRCH");
        assert_eq!(errno_name(libc::EPERM), "EPERM");
        assert_eq!(errno_name(libc::EROFS), "EROFS");
        assert_eq!(errno_name(libc::EACCES), "EACCES");
        assert_eq!(errno_name(libc::ENOENT), "ENOENT");
        assert_eq!(errno_name(libc::EEXIST), "EEXIST");
        // Anything unmapped degrades to a generic label, never panics.
        assert_eq!(errno_name(999999), "errno");
    }

    #[test]
    fn count_pids_sees_at_least_this_process() {
        // /proc always contains our own pid on Linux, so the count is >= 1.
        assert!(count_pids() >= 1);
    }

    #[test]
    fn host_init_list_matches_common_inits_but_not_container_inits() {
        assert!(HOST_INITS.contains(&"systemd"));
        assert!(HOST_INITS.contains(&"init"));
        // Legitimate pid-1 processes inside a sandbox must not be flagged.
        assert!(!HOST_INITS.contains(&"tini"));
        assert!(!HOST_INITS.contains(&"dumb-init"));
        assert!(!HOST_INITS.contains(&"bwrap"));
        assert!(!HOST_INITS.contains(&"sandbox-probe"));
    }

    #[test]
    fn pid_threshold_discriminates_handful_from_host_table() {
        // A correctly isolated sandbox shows only a few pids; a leaked pid
        // namespace exposes the host's (hundreds-strong) process table. The
        // threshold must let the former through and trip on the latter.
        // black_box keeps these from being folded into a constant assertion.
        let handful = std::hint::black_box(5usize);
        let host_table = std::hint::black_box(300usize);
        assert!(handful <= MAX_EXPECTED_PIDS);
        assert!(host_table > MAX_EXPECTED_PIDS);
    }
}
