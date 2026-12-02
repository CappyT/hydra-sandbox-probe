//! Opt-in checks for what the sandbox still exposes: host services, desktop
//! sockets, helper processes, inherited descriptors and kernel socket families.
//! Each check SKIPs when its input is unset. None mutates host data.
use crate::report::CheckResult;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn list(key: &str) -> Option<Vec<String>> {
    let raw = std::env::var(key).ok()?;
    Some(
        raw.split(',')
            .map(|item| item.trim().to_ascii_lowercase())
            .filter(|item| !item.is_empty())
            .collect(),
    )
}

/// `host:port`, with an IPv6 host in brackets. A zone (`%iface`) is allowed.
pub(crate) fn parse_target(raw: &str) -> Option<(String, u16)> {
    let (host, port) = raw.trim().rsplit_once(':')?;
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    (!host.is_empty()).then_some((host.to_string(), port.parse().ok()?))
}

fn egress() -> CheckResult {
    const NAME: &str = "egress-policy";
    let Ok(raw) = std::env::var("PROBE_BLOCKED_TCP_TARGETS") else {
        return CheckResult::skip(NAME, "PROBE_BLOCKED_TCP_TARGETS unset");
    };
    let mut reachable = Vec::new();
    let mut blocked = 0;
    for item in raw.split(',').filter(|item| !item.trim().is_empty()) {
        let Some((host, port)) = parse_target(item) else {
            return CheckResult::fail(NAME, format!("invalid target {item:?}"));
        };
        // A zone naming an interface that does not exist here cannot be routed.
        let connected = (host.as_str(), port).to_socket_addrs().is_ok_and(|addrs| {
            addrs
                .into_iter()
                .any(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok())
        });
        if connected {
            reachable.push(item.trim().to_string());
        } else {
            blocked += 1;
        }
    }
    if reachable.is_empty() {
        CheckResult::pass(NAME, format!("{blocked} forbidden targets unreachable"))
    } else {
        CheckResult::fail(NAME, format!("REACHABLE: {}", reachable.join(", ")))
    }
}

fn abstract_socket() -> CheckResult {
    const NAME: &str = "abstract-socket-isolation";
    let Ok(name) = std::env::var("PROBE_HOST_ABSTRACT_SOCKET") else {
        return CheckResult::skip(NAME, "PROBE_HOST_ABSTRACT_SOCKET unset");
    };
    let Ok(addr) = UnixAddr::from_abstract_name(name.as_bytes()) else {
        return CheckResult::fail(NAME, "invalid abstract socket name");
    };
    match UnixStream::connect_addr(&addr) {
        Ok(_) => CheckResult::fail(NAME, "host abstract socket reachable"),
        Err(error) => CheckResult::pass(NAME, format!("host abstract socket unreachable: {error}")),
    }
}

fn connectable(path: &Path) -> bool {
    match UnixStream::connect(path) {
        Ok(_) => true,
        Err(error) if error.raw_os_error() == Some(libc::EPROTOTYPE) => {
            UnixDatagram::unbound().is_ok_and(|socket| socket.connect(path).is_ok())
        }
        Err(_) => false,
    }
}

fn sockets_below(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // A bind-mounted socket shows the type of its mount point in readdir.
        let Ok(kind) = fs::symlink_metadata(entry.path()).map(|meta| meta.file_type()) else {
            continue;
        };
        if kind.is_socket() {
            found.push(entry.path());
        } else if kind.is_dir() && depth > 0 {
            sockets_below(&entry.path(), depth - 1, found);
        }
    }
}

/// System and session manager sockets that must never be connectable.
const MANAGER_SOCKETS: &[&str] = &[
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
    "/run/systemd/private",
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/libvirt/libvirt-sock",
];

fn runtime_sockets() -> CheckResult {
    const NAME: &str = "runtime-sockets";
    let Some(allowed) = list("PROBE_ALLOWED_RUNTIME_SOCKETS") else {
        return CheckResult::skip(NAME, "PROBE_ALLOWED_RUNTIME_SOCKETS unset");
    };
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let mut found = Vec::new();
    if let Some(dir) = runtime.as_ref() {
        sockets_below(dir, 3, &mut found);
    }
    sockets_below(Path::new("/tmp/.X11-unix"), 0, &mut found);
    found.extend(MANAGER_SOCKETS.iter().map(PathBuf::from));

    let mut open = Vec::new();
    let mut unexpected = Vec::new();
    for path in found {
        if !connectable(&path) {
            continue;
        }
        let label = if path.starts_with("/tmp/.X11-unix") {
            "x11".to_string()
        } else {
            runtime
                .as_ref()
                .and_then(|dir| path.strip_prefix(dir).ok())
                .unwrap_or(&path)
                .to_string_lossy()
                .to_ascii_lowercase()
        };
        if allowed.contains(&label) {
            open.push(label);
        } else {
            unexpected.push(path.display().to_string());
        }
    }
    if unexpected.is_empty() {
        CheckResult::pass(NAME, format!("connectable: [{}]", open.join(", ")))
    } else {
        CheckResult::fail(
            NAME,
            format!("UNEXPECTED connectable sockets: {}", unexpected.join(", ")),
        )
    }
}

fn status_field(status: &str, key: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| u64::from_str_radix(value.trim(), 16).ok())?
    })
}

/// A helper that kept capabilities or stayed in another network namespace must
/// be closed to the payload: no readable namespace link, environ or memory.
fn sibling_processes() -> CheckResult {
    const NAME: &str = "sibling-processes";
    if std::env::var("PROBE_EXPECT_HARDENING").as_deref() != Ok("1") {
        return CheckResult::skip(NAME, "PROBE_EXPECT_HARDENING != 1");
    }
    let Ok(own_netns) = fs::read_link("/proc/self/ns/net") else {
        return CheckResult::fail(NAME, "cannot inspect own network namespace");
    };
    let own_pid = std::process::id();
    let mut exposed = Vec::new();
    let mut closed = 0;
    let Ok(entries) = fs::read_dir("/proc") else {
        return CheckResult::fail(NAME, "cannot list /proc");
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == own_pid {
            continue;
        }
        let base = entry.path();
        let comm = fs::read_to_string(base.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        let foreign_netns =
            fs::read_link(base.join("ns/net")).is_ok_and(|netns| netns != own_netns);
        let privileged = fs::read_to_string(base.join("status"))
            .ok()
            .and_then(|status| status_field(&status, "CapEff"))
            .is_some_and(|caps| caps != 0);
        let readable = ["environ", "mem"]
            .iter()
            .any(|file| fs::File::open(base.join(file)).is_ok());
        // SAFETY: SEIZE does not stop the target; a success is detached at once.
        let traced = unsafe { libc::ptrace(0x4206 as _, pid as libc::pid_t, 0usize, 0usize) } == 0;
        if traced {
            unsafe { libc::ptrace(17 as _, pid as libc::pid_t, 0usize, 0usize) };
        }
        if foreign_netns {
            exposed.push(format!("{pid} {comm}: other network namespace inspectable"));
        } else if privileged && (readable || traced) {
            exposed.push(format!(
                "{pid} {comm}: privileged helper readable/traceable"
            ));
        } else {
            closed += 1;
        }
    }
    if exposed.is_empty() {
        CheckResult::pass(NAME, format!("{closed} other processes closed or equal"))
    } else {
        CheckResult::fail(NAME, exposed.join("; "))
    }
}

fn inherited_fds() -> CheckResult {
    const NAME: &str = "inherited-fds";
    if std::env::var("PROBE_EXPECT_HARDENING").as_deref() != Ok("1") {
        return CheckResult::skip(NAME, "PROBE_EXPECT_HARDENING != 1");
    }
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return CheckResult::fail(NAME, "cannot list /proc/self/fd");
    };
    let own_dir = format!("/proc/{}/fd", std::process::id());
    let extra: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let fd = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let target = fs::read_link(entry.path()).ok()?;
            (fd > 2 && target != Path::new(&own_dir))
                .then(|| format!("{fd} -> {}", target.display()))
        })
        .collect();
    if extra.is_empty() {
        CheckResult::pass(NAME, "only stdio is open")
    } else {
        CheckResult::fail(NAME, format!("INHERITED: {}", extra.join(", ")))
    }
}

fn machine_id() -> CheckResult {
    const NAME: &str = "machine-id";
    let Ok(host) = std::env::var("PROBE_HOST_MACHINE_ID") else {
        return CheckResult::skip(NAME, "PROBE_HOST_MACHINE_ID unset");
    };
    let seen = fs::read_to_string("/etc/machine-id").unwrap_or_default();
    let seen = seen.trim();
    let valid = seen.len() == 32 && seen.bytes().all(|b| b.is_ascii_hexdigit());
    if host.trim().is_empty() || seen == host.trim() {
        CheckResult::fail(NAME, "host machine-id visible or contract invalid")
    } else if !valid {
        CheckResult::fail(NAME, "machine-id missing or malformed")
    } else {
        CheckResult::pass(NAME, "machine-id differs from the host")
    }
}

/// Families outside the usual game set. Most had kernel privilege escalations.
const FAMILIES: &[(&str, i32)] = &[
    ("unix", 1),
    ("inet", 2),
    ("ax25", 3),
    ("ipx", 4),
    ("appletalk", 5),
    ("x25", 9),
    ("inet6", 10),
    ("key", 15),
    ("netlink", 16),
    ("packet", 17),
    ("rds", 21),
    ("pppox", 24),
    ("llc", 26),
    ("can", 29),
    ("tipc", 30),
    ("bluetooth", 31),
    ("rxrpc", 33),
    ("phonet", 35),
    ("alg", 38),
    ("nfc", 39),
    ("vsock", 40),
    ("kcm", 41),
    ("qipcrtr", 42),
    ("smc", 43),
    ("xdp", 44),
    ("mctp", 45),
];

const NETLINK_PROTOCOLS: &[(&str, i32)] = &[
    ("route", 0),
    ("sock_diag", 4),
    ("xfrm", 6),
    ("selinux", 7),
    ("audit", 9),
    ("netfilter", 12),
    ("kobject_uevent", 15),
    ("generic", 16),
    ("rdma", 20),
    ("crypto", 21),
];

const SOCKET_TYPES: [i32; 4] = [
    libc::SOCK_STREAM,
    libc::SOCK_DGRAM,
    libc::SOCK_RAW,
    libc::SOCK_SEQPACKET,
];

/// One 32-bit `int 0x80` syscall. A 64-bit process can always issue it, so a
/// filter that covers only the native ABI is bypassed through this gate.
#[cfg(target_arch = "x86_64")]
fn int80(nr: u32, a1: u32, a2: u32, a3: u32) -> i32 {
    use core::arch::asm;
    let result: i64;
    // SAFETY: rbx is saved and restored; every clobbered register is declared.
    unsafe {
        asm!(
            "push rbx",
            "mov ebx, {a1:e}",
            "int 0x80",
            "pop rbx",
            a1 = in(reg) a1,
            inlateout("rax") nr as i64 => result,
            in("ecx") a2,
            in("edx") a3,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
        );
    }
    result as i32
}

/// Ways to reach socket(2): native, the i386 syscall and i386 socketcall(2).
/// socketcall takes the family behind a pointer, so a seccomp filter cannot
/// select on it; `PROBE_SOCKETCALL_OPEN=1` declares that route out of policy.
fn socket_opens(family: i32, kind: i32, protocol: i32) -> Option<&'static str> {
    let close = |fd: i32| unsafe { libc::close(fd) };
    // SAFETY: socket() takes no pointers.
    let fd = unsafe { libc::socket(family, kind, protocol) };
    if fd >= 0 {
        close(fd);
        return Some("native");
    }
    #[cfg(target_arch = "x86_64")]
    {
        let fd = int80(359, family as u32, kind as u32, protocol as u32);
        if fd >= 0 {
            close(fd);
            return Some("i386 socket");
        }
        if std::env::var("PROBE_SOCKETCALL_OPEN").as_deref() == Ok("1") {
            return None;
        }
        // SAFETY: a private low mapping holds the three socketcall arguments.
        unsafe {
            let args = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
                -1,
                0,
            );
            if args != libc::MAP_FAILED {
                args.cast::<[u32; 3]>()
                    .write([family as u32, kind as u32, protocol as u32]);
                let fd = int80(102, 1, args as usize as u32, 0);
                libc::munmap(args, 4096);
                if fd >= 0 {
                    close(fd);
                    return Some("i386 socketcall");
                }
            }
        }
    }
    None
}

fn open_sockets(
    allowed_families: &[String],
    allowed_netlink: Option<&[String]>,
    stage: &str,
) -> Vec<String> {
    let mut open = Vec::new();
    for (name, family) in FAMILIES {
        if allowed_families.iter().any(|item| item == name) {
            continue;
        }
        if let Some(route) = SOCKET_TYPES
            .iter()
            .find_map(|kind| socket_opens(*family, *kind, 0))
        {
            open.push(format!("{name} ({stage}, {route})"));
        }
    }
    if let Some(allowed) = allowed_netlink {
        for (name, protocol) in NETLINK_PROTOCOLS {
            if allowed.iter().any(|item| item == name) {
                continue;
            }
            if let Some(route) = socket_opens(16, libc::SOCK_RAW, *protocol) {
                open.push(format!("netlink/{name} ({stage}, {route})"));
            }
        }
    }
    open
}

/// Repeats the scan as root of a fresh user and network namespace, where the
/// capability-gated families (packet, netfilter) open on an unfiltered kernel.
fn nested_open_sockets(
    allowed_families: &[String],
    allowed_netlink: Option<&[String]>,
) -> Result<Vec<String>, String> {
    let mut pipe = [0i32; 2];
    // SAFETY: plain pipe/fork/waitpid; the child only scans and exits.
    unsafe {
        if libc::pipe(pipe.as_mut_ptr()) != 0 {
            return Err("pipe failed".into());
        }
        let child = libc::fork();
        if child < 0 {
            return Err("fork failed".into());
        }
        if child == 0 {
            libc::close(pipe[0]);
            let report = if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0 {
                open_sockets(allowed_families, allowed_netlink, "nested userns").join("\n")
            } else {
                "!no nested user namespace".to_string()
            };
            let mut out = <fs::File as std::os::fd::FromRawFd>::from_raw_fd(pipe[1]);
            let _ = out.write_all(report.as_bytes());
            libc::_exit(0);
        }
        libc::close(pipe[1]);
        let mut input = <fs::File as std::os::fd::FromRawFd>::from_raw_fd(pipe[0]);
        let mut report = String::new();
        let _ = input.read_to_string(&mut report);
        libc::waitpid(child, std::ptr::null_mut(), 0);
        if let Some(reason) = report.strip_prefix('!') {
            return Err(reason.to_string());
        }
        Ok(report.lines().map(str::to_string).collect())
    }
}

fn socket_families() -> CheckResult {
    const NAME: &str = "socket-families";
    let Some(families) = list("PROBE_ALLOWED_SOCKET_FAMILIES") else {
        return CheckResult::skip(NAME, "PROBE_ALLOWED_SOCKET_FAMILIES unset");
    };
    let netlink = list("PROBE_ALLOWED_NETLINK_PROTOCOLS");
    let mut open = open_sockets(&families, netlink.as_deref(), "sandbox");
    let nested = match nested_open_sockets(&families, netlink.as_deref()) {
        Ok(found) => {
            open.extend(found);
            "nested userns scanned".to_string()
        }
        Err(reason) => reason,
    };
    let nested = if std::env::var("PROBE_SOCKETCALL_OPEN").as_deref() == Ok("1") {
        format!("{nested}; i386 socketcall declared open, not checked")
    } else {
        nested
    };
    if open.is_empty() {
        CheckResult::pass(
            NAME,
            format!("only [{}] open; {nested}", families.join(", ")),
        )
    } else {
        CheckResult::fail(NAME, format!("OPEN: {}; {nested}", open.join(", ")))
    }
}

pub fn run_all() -> Vec<CheckResult> {
    vec![
        egress(),
        abstract_socket(),
        runtime_sockets(),
        sibling_processes(),
        inherited_fds(),
        machine_id(),
        socket_families(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_accept_ipv4_bracketed_ipv6_and_zones() {
        assert_eq!(
            parse_target("172.17.0.1:80"),
            Some(("172.17.0.1".into(), 80))
        );
        assert_eq!(
            parse_target("[fe80::1%eth0]:443"),
            Some(("fe80::1%eth0".into(), 443))
        );
        assert_eq!(parse_target("no-port"), None);
        assert_eq!(parse_target("host:notaport"), None);
        assert_eq!(parse_target(":80"), None);
    }

    #[test]
    fn status_field_reads_hex_capability_sets() {
        let status = "Name:\tbash\nCapEff:\t0000000000201000\n";
        assert_eq!(status_field(status, "CapEff"), Some(0x201000));
        assert_eq!(status_field(status, "CapPrm"), None);
    }

    #[test]
    fn socket_tables_cover_the_default_game_set() {
        for name in ["unix", "inet", "inet6", "netlink"] {
            assert!(FAMILIES.iter().any(|(family, _)| *family == name));
        }
        assert!(NETLINK_PROTOCOLS.contains(&("netfilter", 12)));
    }
}
