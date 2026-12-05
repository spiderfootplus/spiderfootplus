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

    /// All modules tagged with a use case.
    pub fn for_use_case(&self, uc: UseCase) -> Vec<String> {
        self.modules
            .values()
            .filter(|m| m.meta().use_cases.contains(&uc))
            .map(|m| m.meta().name.clone())
            .collect()
    }

    /// Given a wanted set of modules, add every module needed to produce the
    /// event types they consume, transitively, starting from the target's
    /// event type. This is the classic "resolve dependencies" behaviour.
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
                if m.meta().produced.iter().any(|p| p == &t) && chosen.insert(m.meta().name.clone())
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
