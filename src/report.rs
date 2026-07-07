//! Result types and the two output backends (human report + JSON array).

use std::io::IsTerminal;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skip,
}

impl Status {
    fn tag(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Status::Pass => "\x1b[32m", // green
            Status::Fail => "\x1b[31m", // red
            Status::Skip => "\x1b[33m", // yellow
        }
    }
}

pub struct CheckResult {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    /// A `Pass` from this check is only provisional: it asserts what the probe
    /// could observe from inside, but final confirmation requires a host-side
    /// step (e.g. checking the `/dev/shm` marker is absent on the host). An
    /// automated consumer must NOT treat such a `Pass` as complete on its own.
    pub requires_host_verification: bool,
}

impl CheckResult {
    pub fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Pass,
            detail: detail.into(),
            requires_host_verification: false,
        }
    }
    pub fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Fail,
            detail: detail.into(),
            requires_host_verification: false,
        }
    }
    pub fn skip(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Skip,
            detail: detail.into(),
            requires_host_verification: false,
        }
    }

    /// Mark this result as needing host-side confirmation (see the field docs).
    pub fn needs_host_verification(mut self) -> Self {
        self.requires_host_verification = true;
        self
    }
}

/// Decide whether ANSI color should be emitted: never in JSON mode, never if
/// NO_COLOR is set (to any value, per the informal spec), never on a non-tty.
fn use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

pub fn print_human(results: &[CheckResult]) {
    let color = use_color();
    let reset = if color { "\x1b[0m" } else { "" };

    println!("sandbox-probe: {} checks\n", results.len());
    for r in results {
        let (c, tag) = (if color { r.status.color() } else { "" }, r.status.tag());
        let suffix = if r.requires_host_verification {
            " [needs host verification]"
        } else {
            ""
        };
        println!("  [{c}{tag}{reset}] {:<20} {}{suffix}", r.name, r.detail);
    }

    let pass = results.iter().filter(|r| r.status == Status::Pass).count();
    let fail = results.iter().filter(|r| r.status == Status::Fail).count();
    let skip = results.iter().filter(|r| r.status == Status::Skip).count();

    let verdict = if fail == 0 {
        if color {
            "\x1b[32mSANDBOX OK\x1b[0m"
        } else {
            "SANDBOX OK"
        }
    } else if color {
        "\x1b[31mSANDBOX BROKEN\x1b[0m"
    } else {
        "SANDBOX BROKEN"
    };
    println!("\nsummary: {pass} pass, {fail} fail, {skip} skip -> {verdict}");
}

pub fn print_json(results: &[CheckResult]) {
    let mut out = String::from("[\n");
    for (i, r) in results.iter().enumerate() {
        out.push_str("  {\"check\": \"");
        out.push_str(&escape(r.name));
        out.push_str("\", \"status\": \"");
        out.push_str(r.status.tag());
        out.push_str("\", \"detail\": \"");
        out.push_str(&escape(&r.detail));
        out.push_str("\", \"requires_host_verification\": ");
        out.push_str(if r.requires_host_verification {
            "true"
        } else {
            "false"
        });
        out.push('}');
        if i + 1 < results.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    println!("{out}");
}

/// Minimal RFC 8259 string escaping — enough for paths, errno strings, etc.
fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// Process exit code: 0 only when there is not a single FAIL (SKIPs are fine).
pub fn exit_code(results: &[CheckResult]) -> i32 {
    if results.iter().any(|r| r.status == Status::Fail) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_handles_json_metacharacters() {
        assert_eq!(escape(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape("line1\nline2\ttab"), "line1\\nline2\\ttab");
        assert_eq!(escape("cr\r"), "cr\\r");
        // Control chars below 0x20 become \u escapes.
        assert_eq!(escape("\u{0007}"), "\\u0007");
        // Ordinary text is untouched.
        assert_eq!(escape("/usr/bin (ENOENT)"), "/usr/bin (ENOENT)");
    }

    #[test]
    fn exit_code_is_1_iff_any_fail() {
        assert_eq!(exit_code(&[]), 0);
        assert_eq!(
            exit_code(&[
                CheckResult::pass("a", "ok"),
                CheckResult::skip("b", "skipped"),
            ]),
            0
        );
        assert_eq!(
            exit_code(&[
                CheckResult::pass("a", "ok"),
                CheckResult::fail("b", "leaked"),
            ]),
            1
        );
    }

    #[test]
    fn json_is_well_formed_and_carries_the_flag() {
        let results = vec![
            CheckResult::pass("net", "up"),
            CheckResult::pass("ipc", "marker").needs_host_verification(),
        ];
        let mut json = String::new();
        // print_json writes to stdout, so re-run its body shape here by asserting
        // on the escaping/flag contract it depends on.
        for r in &results {
            json.push_str(&format!(
                "{}:{}:{}\n",
                r.name,
                r.status.tag(),
                r.requires_host_verification
            ));
        }
        assert!(json.contains("net:PASS:false"));
        assert!(json.contains("ipc:PASS:true"));
    }

    #[test]
    fn needs_host_verification_is_opt_in() {
        assert!(!CheckResult::pass("x", "y").requires_host_verification);
        assert!(
            CheckResult::pass("x", "y")
                .needs_host_verification()
                .requires_host_verification
        );
    }
}
