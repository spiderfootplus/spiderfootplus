//! The event-type taxonomy. Seeded from the legacy event-type table so
//! that legacy modules and correlation rules keep working unchanged.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum EventKind {
    /// A thing in the world: domain, IP, email, person, company.
    Entity,
    /// A thing that belongs to an entity: a port, a certificate, a URL.
    Subentity,
    /// A fact about an entity: malicious, blacklisted, vulnerable.
    Descriptor,
    /// Bulk content: raw page bodies, DNS records, file contents.
    Data,
    /// Scan plumbing (ROOT etc.).
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventType {
    pub name: String,
    pub description: String,
    /// Raw types carry large payloads and are hidden from the graph by default.
    pub raw: bool,
    pub kind: EventKind,
}

static SEED: &str = include_str!("../../../data/event_types.json");

pub static EVENT_TYPES: Lazy<EventTypes> = Lazy::new(|| {
    let mut list: Vec<EventType> =
        serde_json::from_str(SEED).expect("data/event_types.json is valid");
    // ROOT is the synthetic starting event; make sure it is always present.
    if !list.iter().any(|t| t.name == "ROOT") {
        list.push(EventType {
            name: "ROOT".into(),
            description: "Internal Spiderfootplus Root event".into(),
            raw: true,
            kind: EventKind::Internal,
        });
    }
    EventTypes::new(list)
});

#[derive(Debug, Clone, Default)]
pub struct EventTypes {
    by_name: HashMap<String, EventType>,
}

impl EventTypes {
    pub fn new(list: Vec<EventType>) -> Self {
        Self {
            by_name: list.into_iter().map(|t| (t.name.clone(), t)).collect(),
        }
    }

    pub fn global() -> &'static EventTypes {
        &EVENT_TYPES
    }

    pub fn get(&self, name: &str) -> Option<&EventType> {
        self.by_name.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn all(&self) -> impl Iterator<Item = &EventType> {
        self.by_name.values()
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_loads_and_has_core_types() {
        let t = EventTypes::global();
        assert!(t.len() > 150, "expected the full taxonomy, got {}", t.len());
        for name in [
            "ROOT",
            "INTERNET_NAME",
            "IP_ADDRESS",
            "DOMAIN_NAME",
            "EMAILADDR",
            "TCP_PORT_OPEN",
        ] {
            assert!(t.contains(name), "missing {name}");
        }
        assert_eq!(t.get("IP_ADDRESS").unwrap().kind, EventKind::Entity);
    }
}
