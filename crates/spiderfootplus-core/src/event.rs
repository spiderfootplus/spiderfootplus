//! A single typed finding, with lineage back to the ROOT event.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub type EventId = Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub scan_id: Uuid,
    pub event_type: String,
    pub data: String,
    /// Name of the module that produced it; "spiderfootplus" for ROOT.
    pub module: String,
    /// The event this one was derived from. None only for ROOT.
    pub source_id: Option<EventId>,
    /// 0-100: how sure the producing module is that the data is correct.
    pub confidence: u8,
    /// 0-100: how visible the data is to the world (100 = public).
    pub visibility: u8,
    /// 0-100: risk the finding represents to the target.
    pub risk: u8,
    pub generated: DateTime<Utc>,
    /// sha256(event_type + data). Used for de-duplication within a scan.
    pub hash: String,
    /// Set when the event's data is the scan target itself or a direct
    /// attribute of it (vs. something only linked to it). Matches
    /// the legacy source semantics loosely.
    pub on_target: bool,
    /// Marked by a person as not true of the target. The event stays in the
    /// scan; findings are worked out without it and what was derived from it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub false_positive: bool,
}

impl Event {
    pub fn new(
        scan_id: Uuid,
        event_type: impl Into<String>,
        data: impl Into<String>,
        module: impl Into<String>,
        source: Option<&Event>,
    ) -> Self {
        let event_type = event_type.into();
        let data = data.into();
        // Entities are unique across the scan ("this IP"), but descriptors
        // and data describe their parent: the same HTTP code on two hosts
        // is two findings. Scope those hashes to the source event.
        let scoped = crate::types::EventTypes::global()
            .get(&event_type)
            .map(|t| {
                matches!(
                    t.kind,
                    crate::types::EventKind::Descriptor | crate::types::EventKind::Data
                )
            })
            .unwrap_or(false);
        let hash = match (scoped, source) {
            (true, Some(s)) => Self::hash_of(&event_type, &format!("{}\x1f{}", s.id, data)),
            _ => Self::hash_of(&event_type, &data),
        };
        Self {
            id: Uuid::new_v4(),
            scan_id,
            event_type,
            data,
            module: module.into(),
            source_id: source.map(|s| s.id),
            confidence: 100,
            visibility: 100,
            risk: 0,
            generated: Utc::now(),
            hash,
            on_target: source.map(|s| s.on_target).unwrap_or(true),
            false_positive: false,
        }
    }

    pub fn root(scan_id: Uuid, target: &str) -> Self {
        let mut e = Self::new(scan_id, "ROOT", target, "spiderfootplus", None);
        e.on_target = true;
        e
    }

    pub fn with_confidence(mut self, c: u8) -> Self {
        self.confidence = c.min(100);
        self
    }

    pub fn with_risk(mut self, r: u8) -> Self {
        self.risk = r.min(100);
        self
    }

    pub fn with_visibility(mut self, v: u8) -> Self {
        self.visibility = v.min(100);
        self
    }

    pub fn hash_of(event_type: &str, data: &str) -> String {
        let mut h = Sha256::new();
        h.update(event_type.as_bytes());
        h.update(b"\x1f");
        h.update(data.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn is_root(&self) -> bool {
        self.event_type == "ROOT"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_type_sensitive() {
        let a = Event::hash_of("IP_ADDRESS", "1.1.1.1");
        let b = Event::hash_of("IP_ADDRESS", "1.1.1.1");
        let c = Event::hash_of("AFFILIATE_IPADDR", "1.1.1.1");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn descriptors_are_scoped_to_their_source() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let a = Event::new(scan, "INTERNET_NAME", "a.example.com", "t", Some(&root));
        let b = Event::new(scan, "INTERNET_NAME", "b.example.com", "t", Some(&root));
        let ca = Event::new(scan, "HTTP_CODE", "200", "t", Some(&a));
        let cb = Event::new(scan, "HTTP_CODE", "200", "t", Some(&b));
        assert_ne!(ca.hash, cb.hash, "same code on two hosts must both be kept");
        let ia = Event::new(scan, "IP_ADDRESS", "1.1.1.1", "t", Some(&a));
        let ib = Event::new(scan, "IP_ADDRESS", "1.1.1.1", "t", Some(&b));
        assert_eq!(ia.hash, ib.hash, "entities stay unique across the scan");
    }

    #[test]
    fn root_has_no_source() {
        let r = Event::root(Uuid::new_v4(), "example.com");
        assert!(r.is_root());
        assert!(r.source_id.is_none());
    }
}
