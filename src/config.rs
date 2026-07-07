//! The sandbox contract, read from the environment.
//!
//! This is the ONLY coupling between this probe and the launcher that runs it:
//! a handful of `PROBE_*` environment variables. Keep it small and stable.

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
        let path = |k: &str| std::env::var_os(k).map(PathBuf::from);
        Self {
            home: path("HOME"),
            game_dir: path("PROBE_GAME_DIR"),
            wine_prefix: path("PROBE_WINE_PREFIX"),
            expect_network: std::env::var("PROBE_EXPECT_NETWORK")
                .map(|v| v == "1")
                .unwrap_or(false),
            host_sentinel: path("PROBE_HOST_SENTINEL"),
            host_pid: std::env::var("PROBE_HOST_PID")
                .ok()
                .and_then(|v| v.trim().parse::<i32>().ok()),
        }
    }
}
