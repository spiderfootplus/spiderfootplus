//! `spiderfootplus watch`: re-scan a target on a schedule and report only what
//! changed since the previous scan (new hosts, ports, software, findings,
//! and anything that disappeared), optionally posting it to a webhook.
//!
//! Two ways to run it:
//! - a loop (`--every 6h`) that keeps going until Ctrl+C, or
//! - one cycle (`--once`) for the OS scheduler (cron, Task Scheduler), with
//!   the exit code saying whether anything changed.

use anyhow::{bail, Context};
use spiderfootplus_core::Store;
use std::time::Duration;
use uuid::Uuid;

use crate::diff::{self, Diff};

/// Exit code for `--once` when something changed (0 = no change).
pub const EXIT_CHANGED: i32 = 3;

/// Parse an interval like `90s`, `30m`, `6h`, `1d`, `1h30m`.
pub fn parse_interval(s: &str) -> anyhow::Result<Duration> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        bail!("empty interval");
    }
    let mut total = 0u64;
    let mut num = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u64 = num
            .parse()
            .with_context(|| format!("{s:?}: expected a number before {c:?}"))?;
        num.clear();
        total += n * match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => bail!("{s:?}: unknown unit {c:?} (use s, m, h or d)"),
        };
    }
    if !num.is_empty() {
        bail!("{s:?}: add a unit, e.g. {num}m or {num}h");
    }
    if total < 60 {
        bail!("{s:?}: the shortest interval is 1m");
    }
    Ok(Duration::from_secs(total))
}

pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 86_400, (s % 86_400) / 3600, (s % 3600) / 60) {
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h{m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d{h}h"),
    }
}

/// Compare a finished scan with its predecessor. None = first scan of this
/// target (a baseline).
pub async fn compare(store: &Store, scan: Uuid) -> anyhow::Result<Option<(Diff, Uuid, bool)>> {
    match spiderfootplus_core::diff::previous(store, scan).await? {
        None => Ok(None),
        Some((prev, same_modules)) => {
            let d = diff::gather(store, prev, scan).await?;
            Ok(Some((d, prev, same_modules)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spiderfootplus_core::alert;

    #[test]
    fn intervals() {
        assert_eq!(parse_interval("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_interval("6h").unwrap(), Duration::from_secs(21_600));
        assert_eq!(parse_interval("1d").unwrap(), Duration::from_secs(86_400));
        assert_eq!(parse_interval("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_interval(" 2H ").unwrap(), Duration::from_secs(7200));
        assert!(parse_interval("30")
            .unwrap_err()
            .to_string()
            .contains("30m"));
        assert!(parse_interval("10s")
            .unwrap_err()
            .to_string()
            .contains("1m"));
        assert!(parse_interval("5w").is_err());
        assert!(parse_interval("").is_err());
        assert_eq!(human(Duration::from_secs(5400)), "1h30m");
        assert_eq!(human(Duration::from_secs(86_400)), "1d");
        assert_eq!(human(Duration::from_secs(600)), "10m");
    }

    fn sample() -> Diff {
        Diff {
            old_target: "example.com".into(),
            new_target: "example.com".into(),
            old_id: Uuid::nil(),
            new_id: Uuid::nil(),
            deltas: vec![spiderfootplus_core::diff::Delta {
                label: "Open ports".into(),
                event_type: "TCP_PORT_OPEN".into(),
                added: vec!["1.2.3.4:22".into(), "1.2.3.4:3306".into()],
                removed: vec!["1.2.3.4:8080".into()],
            }],
            findings_new: vec!["HIGH  Database port exposed: 1.2.3.4:3306".into()],
            findings_gone: vec![],
        }
    }

    #[test]
    fn headline_and_webhook() {
        let d = sample();
        assert_eq!(alert::headline(&d), "open ports +2 -1, 1 new finding");
        let b = alert::Alert {
            target: "example.com",
            diff: &d,
            scan_id: Uuid::nil(),
            previous_scan_id: Uuid::nil(),
            link: None,
        }
        .json();
        let text = b["text"].as_str().unwrap();
        assert!(text.starts_with("Spiderfootplus · example.com: open ports +2 -1"));
        assert!(text.contains("• new: HIGH  Database port exposed"));
        assert_eq!(b["changes"][0]["added"][1], "1.2.3.4:3306");
        assert_eq!(b["content"], b["text"]);
    }
}
