//! What changed between two scans: new and gone hosts, addresses, ports,
//! software, URLs and email addresses, plus new and resolved findings. Used by
//! `spiderfootplus diff`, `spiderfootplus watch` and the web UI.

use crate::Store;
use anyhow::Context;
use serde::Serialize;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Added and removed members of one set between the two scans.
#[derive(Debug, Clone, Serialize)]
pub struct Delta {
    pub label: String,
    /// The event type compared, e.g. `INTERNET_NAME`.
    pub event_type: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl Delta {
    pub fn quiet(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Diff {
    pub old_target: String,
    pub new_target: String,
    pub old_id: Uuid,
    pub new_id: Uuid,
    pub deltas: Vec<Delta>,
    pub findings_new: Vec<String>,
    pub findings_gone: Vec<String>,
}

async fn value_set(store: &Store, scan: Uuid, ty: &str) -> anyhow::Result<BTreeSet<String>> {
    Ok(store
        .events(scan, Some(ty), 20000, 0)
        .await?
        .into_iter()
        .map(|e| e.data)
        .collect())
}

fn delta(label: &str, ty: &str, old: &BTreeSet<String>, new: &BTreeSet<String>) -> Delta {
    Delta {
        label: label.to_string(),
        event_type: ty.to_string(),
        added: new.difference(old).cloned().collect(),
        removed: old.difference(new).cloned().collect(),
    }
}

pub async fn gather(store: &Store, old_id: Uuid, new_id: Uuid) -> anyhow::Result<Diff> {
    let old = store
        .get_scan(old_id)
        .await?
        .with_context(|| format!("no scan {old_id}"))?;
    let new = store
        .get_scan(new_id)
        .await?
        .with_context(|| format!("no scan {new_id}"))?;

    let mut deltas = Vec::new();
    for (label, ty) in [
        ("Hostnames", "INTERNET_NAME"),
        ("IPv4 addresses", "IP_ADDRESS"),
        ("IPv6 addresses", "IPV6_ADDRESS"),
        ("Open ports", "TCP_PORT_OPEN"),
        ("Software", "SOFTWARE_USED"),
        ("Unsupported versions", "SOFTWARE_END_OF_LIFE"),
        ("URLs", "LINKED_URL_INTERNAL"),
        ("Email addresses", "EMAILADDR"),
    ] {
        let o = value_set(store, old_id, ty).await?;
        let n = value_set(store, new_id, ty).await?;
        let d = delta(label, ty, &o, &n);
        if !d.quiet() {
            deltas.push(d);
        }
    }

    // Findings keyed by "RISK  title" so a resolved/new issue is obvious.
    let fkey = |c: &crate::Correlation| format!("{}  {}", c.risk, c.title);
    let of: BTreeSet<String> = store.correlations(old_id).await?.iter().map(fkey).collect();
    let nf: BTreeSet<String> = store.correlations(new_id).await?.iter().map(fkey).collect();

    Ok(Diff {
        old_target: old.target,
        new_target: new.target,
        old_id,
        new_id,
        deltas,
        findings_new: nf.difference(&of).cloned().collect(),
        findings_gone: of.difference(&nf).cloned().collect(),
    })
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.deltas.is_empty() && self.findings_new.is_empty() && self.findings_gone.is_empty()
    }

    pub fn markdown(&self) -> String {
        let mut o = String::new();
        o.push_str("# Scan diff\n\n");
        o.push_str(&format!(
            "- Old: `{}` ({})\n- New: `{}` ({})\n\n",
            self.old_target, self.old_id, self.new_target, self.new_id
        ));
        if self.is_empty() {
            o.push_str("_No changes._\n");
            return o;
        }
        for d in &self.deltas {
            o.push_str(&format!(
                "## {} (+{} / -{})\n\n",
                d.label,
                d.added.len(),
                d.removed.len()
            ));
            for a in &d.added {
                o.push_str(&format!("- + {a}\n"));
            }
            for r in &d.removed {
                o.push_str(&format!("- − {r}\n"));
            }
            o.push('\n');
        }
        if !self.findings_new.is_empty() {
            o.push_str("## New findings\n\n");
            for f in &self.findings_new {
                o.push_str(&format!("- + {f}\n"));
            }
            o.push('\n');
        }
        if !self.findings_gone.is_empty() {
            o.push_str("## Resolved findings\n\n");
            for f in &self.findings_gone {
                o.push_str(&format!("- − {f}\n"));
            }
            o.push('\n');
        }
        o
    }
}

/// The scan to compare `current` against: the newest earlier finished scan
/// of the same target, preferring one that ran the same modules so the diff
/// shows real change rather than a change of settings. The flag says whether
/// the modules matched.
pub async fn previous(store: &Store, current: Uuid) -> anyhow::Result<Option<(Uuid, bool)>> {
    let scans = store.list_scans().await?; // newest first
    let Some(cur) = scans.iter().find(|s| s.id == current) else {
        return Ok(None);
    };
    let sorted = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    let mods = sorted(&cur.modules);
    let earlier: Vec<_> = scans
        .iter()
        .filter(|s| {
            s.id != current
                && s.target.eq_ignore_ascii_case(&cur.target)
                && s.created <= cur.created
                && matches!(s.status, crate::ScanStatus::Finished)
        })
        .collect();
    if let Some(s) = earlier.iter().find(|s| sorted(&s.modules) == mods) {
        return Ok(Some((s.id, true)));
    }
    Ok(earlier.first().map(|s| (s.id, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn delta_reports_added_and_removed_sorted() {
        let old = set(&["a.com", "b.com", "c.com"]);
        let new = set(&["b.com", "c.com", "d.com", "e.com"]);
        let d = delta("Hosts", "INTERNET_NAME", &old, &new);
        assert_eq!(d.added, vec!["d.com", "e.com"]);
        assert_eq!(d.removed, vec!["a.com"]);
        assert!(!d.quiet());
    }

    #[test]
    fn identical_sets_are_quiet() {
        let s = set(&["x", "y"]);
        assert!(delta("T", "T", &s, &s).quiet());
    }
}
