//! The sandbox contract, read from the environment.
//!
//! This is the ONLY coupling between this probe and the launcher that runs it:
//! a handful of `PROBE_*` environment variables. Keep it small and stable.

use std::ffi::OsString;
use std::path::PathBuf;

pub struct Config {
    /// `$HOME` inside the sandbox (expected to be a fresh tmpfs).
    pub home: Option<PathBuf>,
    /// `PROBE_GAME_DIR`: rw bind expected at this exact absolute path (1:1).
    pub game_dir: Option<PathBuf>,
    /// `PROBE_WINE_PREFIX`: optional rw bind at this exact absolute path.
    pub wine_prefix: Option<PathBuf>,
    /// `PROBE_EXPECT_NETWORK=1`: outbound network must work (positive check).
    pub expect_network: bool,
    /// `PROBE_HOST_SENTINEL`: a host-side file OUTSIDE any bind that MUST be
    /// invisible inside the sandbox.
    pub host_sentinel: Option<PathBuf>,
    /// `PROBE_HOST_PID`: a pid living in the host pid namespace (e.g. the
    /// launcher). Must be invisible / unsignalable / untraceable inside.
    pub host_pid: Option<i32>,
}

impl Config {
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var_os(k))
    }

    /// Pure parser: takes a `name -> value` lookup so the parsing logic can be
    /// tested without mutating the process's real environment.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        let path = |k: &str| lookup(k).map(PathBuf::from);
        Self {
            home: path("HOME"),
            game_dir: path("PROBE_GAME_DIR"),
            wine_prefix: path("PROBE_WINE_PREFIX"),
            expect_network: lookup("PROBE_EXPECT_NETWORK")
                .map(|v| v == *"1")
                .unwrap_or(false),
            host_sentinel: path("PROBE_HOST_SENTINEL"),
            host_pid: lookup("PROBE_HOST_PID")
                .and_then(|v| v.to_str().and_then(|s| s.trim().parse::<i32>().ok())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> Config {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        Config::from_lookup(move |k| map.get(k).cloned())
    }

    #[test]
    fn empty_env_is_all_none() {
        let c = Config::from_lookup(|_| None);
        assert!(c.home.is_none());
        assert!(c.game_dir.is_none());
        assert!(c.wine_prefix.is_none());
        assert!(c.host_sentinel.is_none());
        assert!(c.host_pid.is_none());
        assert!(!c.expect_network);
    }

    #[test]
    fn expect_network_only_true_for_exactly_1() {
        assert!(cfg(&[("PROBE_EXPECT_NETWORK", "1")]).expect_network);
        assert!(!cfg(&[("PROBE_EXPECT_NETWORK", "0")]).expect_network);
        assert!(!cfg(&[("PROBE_EXPECT_NETWORK", "true")]).expect_network);
        assert!(!cfg(&[("PROBE_EXPECT_NETWORK", "")]).expect_network);
    }

    #[test]
    fn host_pid_parses_and_trims() {
        assert_eq!(cfg(&[("PROBE_HOST_PID", "1234")]).host_pid, Some(1234));
        assert_eq!(cfg(&[("PROBE_HOST_PID", "  57 ")]).host_pid, Some(57));
        assert_eq!(cfg(&[("PROBE_HOST_PID", "notapid")]).host_pid, None);
        assert_eq!(cfg(&[("PROBE_HOST_PID", "")]).host_pid, None);
    }

    #[test]
    fn paths_are_captured() {
        let c = cfg(&[("HOME", "/home/x"), ("PROBE_GAME_DIR", "/games/g")]);
        assert_eq!(c.home.as_deref(), Some(PathBuf::from("/home/x").as_path()));
        assert_eq!(
            c.game_dir.as_deref(),
            Some(PathBuf::from("/games/g").as_path())
        );
    }
}
