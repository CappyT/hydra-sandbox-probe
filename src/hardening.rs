//! Opt-in checks for the hardening contract. Never mutate host data.
use crate::report::CheckResult;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn enabled(key: &str) -> bool {
    std::env::var(key).as_deref() == Ok("1")
}

fn capability_status(content: &str) -> bool {
    ["CapInh", "CapPrm", "CapEff", "CapAmb"].iter().all(|key| {
        content.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == *key).then(|| u64::from_str_radix(value.trim(), 16).ok())
        }) == Some(Some(0))
    }) && content.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k == "NoNewPrivs" && v.trim() == "1")
    })
}

fn capabilities() -> CheckResult {
    const NAME: &str = "capabilities";
    if !enabled("PROBE_EXPECT_HARDENING") {
        return CheckResult::skip(NAME, "PROBE_EXPECT_HARDENING != 1");
    }
    match fs::read_to_string("/proc/self/status") {
        Ok(status) if capability_status(&status) => CheckResult::pass(
            NAME,
            "no effective/permitted/inheritable/ambient capabilities; no_new_privs=1",
        ),
        _ => CheckResult::fail(
            NAME,
            "capabilities retained, no_new_privs missing, or status unreadable",
        ),
    }
}

fn network() -> CheckResult {
    const NAME: &str = "network-isolation";
    let Ok(host) = std::env::var("PROBE_HOST_NETNS") else {
        return CheckResult::skip(NAME, "PROBE_HOST_NETNS unset");
    };
    let Ok(current) = fs::read_link("/proc/self/ns/net") else {
        return CheckResult::fail(NAME, "cannot inspect network namespace");
    };
    if host == current.to_string_lossy() {
        return CheckResult::fail(NAME, "host network namespace shared");
    }
    let addr = std::env::var("PROBE_HOST_LOOPBACK_ADDR")
        .ok()
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let Some(addr) = addr.filter(|a| a.ip().is_loopback() && a.port() != 0) else {
        return CheckResult::fail(NAME, "requires a live host loopback canary address");
    };
    if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
        CheckResult::fail(NAME, "host loopback canary reachable")
    } else {
        CheckResult::pass(
            NAME,
            "distinct network namespace; host loopback canary unreachable",
        )
    }
}

fn environment() -> CheckResult {
    const NAME: &str = "environment-scrub";
    let Ok(key) = std::env::var("PROBE_FORBIDDEN_ENV") else {
        return CheckResult::skip(NAME, "PROBE_FORBIDDEN_ENV unset");
    };
    if key.is_empty() || std::env::var_os(key).is_some() {
        CheckResult::fail(
            NAME,
            "forbidden environment variable present or contract invalid",
        )
    } else {
        CheckResult::pass(NAME, "forbidden environment variable absent")
    }
}

fn shared_runtime() -> CheckResult {
    const NAME: &str = "shared-runtime";
    let Ok(file) = std::env::var("PROBE_READONLY_CANARY") else {
        return CheckResult::skip(NAME, "PROBE_READONLY_CANARY unset");
    };
    if fs::OpenOptions::new().write(true).open(file).is_ok() {
        CheckResult::fail(NAME, "shared runtime canary writable")
    } else {
        CheckResult::pass(NAME, "shared runtime canary inaccessible or read-only")
    }
}

fn seccomp() -> CheckResult {
    const NAME: &str = "seccomp-enforcement";
    let Ok(level) = std::env::var("PROBE_SECCOMP_LEVEL") else {
        return CheckResult::skip(NAME, "PROBE_SECCOMP_LEVEL unset");
    };
    if !["low", "medium", "high"].contains(&level.as_str()) {
        return CheckResult::fail(NAME, "invalid seccomp level");
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Invalid commands/arguments cannot create objects when no filter exists.
        let mut probes: Vec<(libc::c_long, libc::c_long, i32)> = vec![
            (libc::SYS_bpf, -1, libc::ENOSYS),
            (libc::SYS_keyctl, -1, libc::ENOSYS),
            (0x40000000 | 39, 0, libc::ENOSYS),
        ];
        if level != "low" {
            probes.extend([
                (libc::SYS_userfaultfd, -1, libc::EPERM),
                (libc::SYS_io_uring_setup, 0, libc::ENOSYS),
            ]);
        }
        if level == "high" {
            probes.push((libc::SYS_ptrace, -1, libc::EPERM));
        }
        for (nr, arg, expected) in probes {
            // SAFETY: invalid operations use null pointers and have no side effects.
            let rc = unsafe { libc::syscall(nr, arg, 0usize, 0usize, 0usize, 0usize, 0usize) };
            let error = std::io::Error::last_os_error().raw_os_error();
            if rc != -1 || error != Some(expected) {
                return CheckResult::fail(
                    NAME,
                    format!("syscall {nr}: rc={rc}, errno={error:?}, expected {expected}"),
                );
            }
        }
        CheckResult::pass(
            NAME,
            format!("{level} syscall denials observed; x32 unavailable/denied"),
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    CheckResult::skip(NAME, "syscall checks currently require x86_64")
}

pub fn run_all() -> Vec<CheckResult> {
    vec![
        capabilities(),
        network(),
        environment(),
        shared_runtime(),
        seccomp(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capability_check_requires_every_field_and_no_new_privs() {
        let status = "CapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\nCapAmb:\t0000\nNoNewPrivs:\t1\n";
        assert!(capability_status(status));
        assert!(!capability_status(
            &status.replace("CapEff:\t0000", "CapEff:\t201000")
        ));
        assert!(!capability_status(
            &status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
        ));
        assert!(!capability_status("CapEff:\t0"));
    }
}
