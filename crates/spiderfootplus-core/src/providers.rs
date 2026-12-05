//! The data-provider register, embedded from `data/providers.yaml`. This is the
//! audited list of every API-key source — whether it is alive, dead or
//! degraded, and whether it still has a free tier — surfaced by
//! `spiderfootplus providers`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String,
    /// alive | degraded | dead
    pub status: String,
    /// free | freemium | paid | none
    pub access: String,
    /// "yes" | "limited" | "no"
    #[serde(default)]
    pub free_trial: String,
    /// verified | knowledge
    #[serde(default)]
    pub checked: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
struct Doc {
    #[serde(default)]
    updated: String,
    providers: Vec<Provider>,
}

const RAW: &str = include_str!("../../../data/providers.yaml");

/// Every registered provider, sorted by category then name.
pub fn load() -> Vec<Provider> {
    let mut v = serde_yaml::from_str::<Doc>(RAW)
        .map(|d| d.providers)
        .unwrap_or_default();
    v.sort_by(|a, b| a.category.cmp(&b.category).then(a.name.cmp(&b.name)));
    v
}

/// The date the register was last reviewed.
pub fn updated() -> String {
    serde_yaml::from_str::<Doc>(RAW)
        .map(|d| d.updated)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_parses_and_is_consistent() {
        let ps = load();
        assert!(ps.len() >= 70, "got {}", ps.len());
        for p in &ps {
            assert!(
                ["alive", "degraded", "dead"].contains(&p.status.as_str()),
                "bad status {} on {}",
                p.status,
                p.id
            );
            assert!(
                ["free", "freemium", "paid", "none"].contains(&p.access.as_str()),
                "bad access {} on {}",
                p.access,
                p.id
            );
            assert!(
                ["yes", "limited", "no"].contains(&p.free_trial.as_str()),
                "bad free_trial {} on {}",
                p.free_trial,
                p.id
            );
        }
        // IDs unique.
        let mut ids: Vec<&str> = ps.iter().map(|p| p.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "duplicate provider id");
    }
}
