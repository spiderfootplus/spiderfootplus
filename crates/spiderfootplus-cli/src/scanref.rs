//! Turn whatever a person types to name a scan into its id.
//!
//! Accepted forms, tried in this order:
//! * the full id (`b565f370-76b9-4aab-8b74-a0466367c218`)
//! * `last` / `latest` for the newest scan, `last~1` (or `-2`) for the one
//!   before it, and so on
//! * a unique prefix of the id, at least four characters (`b565`)
//! * a target that has been scanned (`osintverse.com`): its newest scan
//!
//! Nobody should have to copy a 36-character id to read a report.

use anyhow::{anyhow, bail, Result};
use spiderfootplus_core::store::ScanRecord;
use spiderfootplus_core::Store;
use uuid::Uuid;

/// The eight characters `scans` prints and every command accepts.
pub fn short(id: Uuid) -> String {
    id.to_string()[..8].to_string()
}

pub async fn resolve(store: &Store, reference: &str) -> Result<Uuid> {
    let r = reference.trim();
    if let Ok(id) = Uuid::parse_str(r) {
        return Ok(id);
    }
    let scans = store.list_scans().await?; // newest first
    pick(&scans, r)
}

/// Resolve the two sides of a comparison. With only one reference given:
/// a target compares its two newest scans; anything else is compared with
/// the newest scan overall.
pub async fn resolve_pair(store: &Store, a: &str, b: Option<&str>) -> Result<(Uuid, Uuid)> {
    let scans = store.list_scans().await?;
    if let Some(b) = b {
        let old = match Uuid::parse_str(a.trim()) {
            Ok(id) => id,
            Err(_) => pick(&scans, a)?,
        };
        let new = match Uuid::parse_str(b.trim()) {
            Ok(id) => id,
            Err(_) => pick(&scans, b)?,
        };
        return Ok((old, new));
    }
    let of_target: Vec<&ScanRecord> = scans
        .iter()
        .filter(|s| s.target.eq_ignore_ascii_case(a.trim()))
        .collect();
    if of_target.len() >= 2 {
        return Ok((of_target[1].id, of_target[0].id));
    }
    if of_target.len() == 1 {
        bail!(
            "{} has only been scanned once; scan it again to have something to compare",
            a.trim()
        );
    }
    let old = match Uuid::parse_str(a.trim()) {
        Ok(id) => id,
        Err(_) => pick(&scans, a)?,
    };
    let newest = scans
        .first()
        .map(|s| s.id)
        .ok_or_else(|| anyhow!("there are no stored scans yet"))?;
    if newest == old {
        bail!("that is already the newest scan; give a second scan to compare with");
    }
    Ok((old, newest))
}

fn pick(scans: &[ScanRecord], reference: &str) -> Result<Uuid> {
    let r = reference.trim();
    if scans.is_empty() {
        bail!("there are no stored scans yet; run `spiderfootplus scan <target>` first");
    }
    let lower = r.to_ascii_lowercase();

    // last, latest, last~N, -N
    let nth = match lower.as_str() {
        "last" | "latest" | "@" => Some(0),
        s if s.starts_with("last~") => s[5..].parse::<usize>().ok(),
        s if s.starts_with('-') => s[1..].parse::<usize>().ok().and_then(|n| n.checked_sub(1)),
        _ => None,
    };
    if let Some(i) = nth {
        return scans.get(i).map(|s| s.id).ok_or_else(|| {
            anyhow!(
                "only {} {} stored, so there is no `{r}`",
                scans.len(),
                if scans.len() == 1 {
                    "scan is"
                } else {
                    "scans are"
                }
            )
        });
    }

    // A unique id prefix.
    let hexish = lower.len() >= 4 && lower.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    if hexish {
        let hits: Vec<&ScanRecord> = scans
            .iter()
            .filter(|s| s.id.to_string().starts_with(&lower))
            .collect();
        match hits.len() {
            0 => {}
            1 => return Ok(hits[0].id),
            n => {
                let list: Vec<String> = hits
                    .iter()
                    .take(6)
                    .map(|s| format!("{} ({})", short(s.id), s.target))
                    .collect();
                bail!(
                    "`{r}` matches {n} scans: {}. Add more characters.",
                    list.join(", ")
                );
            }
        }
    }

    // A scanned target: its newest scan.
    if let Some(s) = scans.iter().find(|s| s.target.eq_ignore_ascii_case(r)) {
        return Ok(s.id);
    }

    bail!(
        "no scan matches `{r}`. Use `last`, a short id from `spiderfootplus scans`, or the name of a target you scanned."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use spiderfootplus_core::ScanStatus;

    fn rec(id: &str, target: &str) -> ScanRecord {
        ScanRecord {
            id: Uuid::parse_str(id).unwrap(),
            name: String::new(),
            target: target.into(),
            target_kind: "domain".into(),
            status: ScanStatus::Finished,
            modules: vec![],
            created: Utc::now(),
            started: None,
            ended: None,
            event_count: 0,
        }
    }

    fn scans() -> Vec<ScanRecord> {
        // newest first, as list_scans returns them
        vec![
            rec("b565f370-76b9-4aab-8b74-a0466367c218", "shantisaathi.app"),
            rec("82674a71-f2c2-4354-86be-bb4cc09a8a3d", "osintverse.com"),
            rec("8a11c0de-0000-4000-8000-000000000000", "osintverse.com"),
        ]
    }

    #[test]
    fn last_and_offsets() {
        let s = scans();
        assert_eq!(short(pick(&s, "last").unwrap()), "b565f370");
        assert_eq!(short(pick(&s, "last~1").unwrap()), "82674a71");
        assert_eq!(short(pick(&s, "-3").unwrap()), "8a11c0de");
        assert!(pick(&s, "last~9").is_err());
    }

    #[test]
    fn prefixes_and_targets() {
        let s = scans();
        assert_eq!(short(pick(&s, "b565").unwrap()), "b565f370");
        assert_eq!(short(pick(&s, "OSINTVERSE.COM").unwrap()), "82674a71");
        // "8" alone is too short to be a prefix, and two scans start with "8"
        assert!(pick(&s, "8").is_err());
        let e = pick(&s, "8a11c0de-0").map(short).unwrap();
        assert_eq!(e, "8a11c0de");
        assert!(pick(&s, "nothing.example").is_err());
    }

    #[test]
    fn ambiguous_prefix_explains_itself() {
        let mut s = scans();
        s.push(rec("82674a71-0000-4000-8000-000000000001", "x.example"));
        let err = pick(&s, "8267").unwrap_err().to_string();
        assert!(err.contains("matches 2 scans"), "{err}");
    }
}
