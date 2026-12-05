//! Module registry: which modules exist and how to pick a set for a scan.

use crate::module::{DynModule, ModuleMeta, UseCase};
use std::collections::{BTreeMap, HashSet, VecDeque};

#[derive(Default, Clone)]
pub struct ModuleRegistry {
    modules: BTreeMap<String, DynModule>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, m: DynModule) {
        self.modules.insert(m.meta().name.clone(), m);
    }

    pub fn get(&self, name: &str) -> Option<&DynModule> {
        self.modules.get(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.modules.keys()
    }

    pub fn metas(&self) -> Vec<&ModuleMeta> {
        self.modules.values().map(|m| m.meta()).collect()
    }

    pub fn len(&self) -> usize {
        self.modules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Whether `name` is a legacy module (`sfp_shodan`) whose native port
    /// (`shodan`) is registered too. Both read the same source with the same
    /// key, so the engine never picks the legacy one by itself: a scan would
    /// spend the key's quota twice for the same answers. It still runs when
    /// asked for by name.
    pub fn superseded(&self, name: &str) -> bool {
        name.strip_prefix("sfp_")
            .is_some_and(|native| self.modules.contains_key(native))
    }

    /// Every module the engine may pick by itself: all of them except
    /// legacy modules with a native port.
    pub fn default_names(&self) -> Vec<String> {
        self.modules
            .keys()
            .filter(|n| !self.superseded(n))
            .cloned()
            .collect()
    }

    /// All modules tagged with a use case, except legacy modules with a
    /// native port.
    pub fn for_use_case(&self, uc: UseCase) -> Vec<String> {
        self.modules
            .values()
            .filter(|m| m.meta().use_cases.contains(&uc))
            .map(|m| m.meta().name.clone())
            .filter(|n| !self.superseded(n))
            .collect()
    }

    /// Given a wanted set of modules, add every module needed to produce the
    /// event types they consume, transitively, starting from the target's
    /// event type. This is the classic "resolve dependencies" behaviour.
    /// A legacy module with a native port is never added, only kept when
    /// it was asked for.
    pub fn resolve(&self, wanted: &[String], root_type: &str) -> Vec<String> {
        let mut chosen: HashSet<String> = wanted.iter().cloned().collect();
        let mut needed: VecDeque<String> = VecDeque::new();
        for w in wanted {
            if let Some(m) = self.modules.get(w) {
                needed.extend(m.meta().watched.iter().cloned());
            }
        }
        let mut seen_types: HashSet<String> = HashSet::new();
        seen_types.insert(root_type.to_string());
        seen_types.insert("ROOT".to_string());
        while let Some(t) = needed.pop_front() {
            if !seen_types.insert(t.clone()) {
                continue;
            }
            for m in self.modules.values() {
                if m.meta().produced.iter().any(|p| p == &t)
                    && !self.superseded(&m.meta().name)
                    && chosen.insert(m.meta().name.clone())
                {
                    needed.extend(m.meta().watched.iter().cloned());
                }
            }
        }
        let mut v: Vec<String> = chosen.into_iter().collect();
        v.sort();
        v
    }

    pub fn select(&self, names: &[String]) -> Vec<DynModule> {
        names
            .iter()
            .filter_map(|n| self.modules.get(n).cloned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::{Module, ModuleCtx};
    use crate::Event;
    use async_trait::async_trait;
    use std::sync::Arc;

    struct Fake(ModuleMeta);
    #[async_trait]
    impl Module for Fake {
        fn meta(&self) -> &ModuleMeta {
            &self.0
        }
        async fn handle(&self, _event: &Event, _ctx: &ModuleCtx) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn fake(name: &str, watched: &[&str], produced: &[&str]) -> DynModule {
        Arc::new(Fake(ModuleMeta {
            name: name.into(),
            summary: "test".into(),
            categories: vec![],
            use_cases: vec![UseCase::Footprint],
            flags: vec![],
            watched: watched.iter().map(|s| s.to_string()).collect(),
            produced: produced.iter().map(|s| s.to_string()).collect(),
            options: vec![],
            source: None,
        }))
    }

    fn registry() -> ModuleRegistry {
        let mut reg = ModuleRegistry::new();
        reg.register(fake("resolve", &["INTERNET_NAME"], &["IP_ADDRESS"]));
        reg.register(fake("shodan", &["IP_ADDRESS"], &["TCP_PORT_OPEN"]));
        reg.register(fake("sfp_shodan", &["IP_ADDRESS"], &["TCP_PORT_OPEN"]));
        reg.register(fake("sfp_onyphe", &["IP_ADDRESS"], &["TCP_PORT_OPEN"]));
        reg.register(fake("banner", &["TCP_PORT_OPEN"], &["SOFTWARE_USED"]));
        reg
    }

    #[test]
    fn a_legacy_module_with_a_native_port_is_not_picked_by_the_engine() {
        let reg = registry();
        assert!(reg.superseded("sfp_shodan"));
        // No native port, a native module, an unknown name.
        assert!(!reg.superseded("sfp_onyphe"));
        assert!(!reg.superseded("shodan"));
        assert!(!reg.superseded("sfp_missing"));

        let all = reg.default_names();
        assert_eq!(all, ["banner", "resolve", "sfp_onyphe", "shodan"]);
        let mut footprint = reg.for_use_case(UseCase::Footprint);
        footprint.sort();
        assert_eq!(footprint, all);
        assert!(reg.for_use_case(UseCase::Passive).is_empty());
    }

    #[test]
    fn resolving_dependencies_adds_the_native_port_only() {
        let reg = registry();
        // `banner` needs TCP_PORT_OPEN: both producers without a native
        // twin are added, and what they need in turn.
        assert_eq!(
            reg.resolve(&["banner".to_string()], "INTERNET_NAME"),
            ["banner", "resolve", "sfp_onyphe", "shodan"]
        );
    }

    #[test]
    fn a_legacy_module_asked_for_by_name_still_runs() {
        let reg = registry();
        let wanted = vec!["sfp_shodan".to_string()];
        assert_eq!(
            reg.resolve(&wanted, "INTERNET_NAME"),
            ["resolve", "sfp_shodan"]
        );
        assert_eq!(reg.select(&wanted).len(), 1);
        assert!(reg.get("sfp_shodan").is_some());
    }
}
