//! Correlation rules: the legacy YAML rule format, run after a scan.
//!
//! A rule is: one or more `collect` blocks (the first matcher of each
//! block pulls events, later matchers filter them), an optional
//! `aggregation` (bucket by a field), optional `analysis` passes that keep
//! or drop buckets (threshold, outlier, first_collection_only,
//! match_all_to_first_collection), and a `headline` template.
//!
//! Fields: `type`, `data`, `module`, `source.*` (the parent event),
//! `child.*` (any direct child), `entity.*` (nearest ENTITY/SUBENTITY
//! ancestor). A value prefixed with `not ` negates the match.

use crate::event::Event;
use crate::types::{EventKind, EventTypes};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub version: u32,
    pub meta: RuleMeta,
    pub collections: Vec<Collection>,
    #[serde(default)]
    pub aggregation: Option<Aggregation>,
    #[serde(default)]
    pub analysis: Vec<Analysis>,
    pub headline: Headline,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub risk: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Collection {
    pub collect: Vec<Matcher>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Matcher {
    pub method: String,
    pub field: String,
    pub value: OneOrMany,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn items(&self) -> Vec<&str> {
        match self {
            OneOrMany::One(s) => vec![s.as_str()],
            OneOrMany::Many(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Aggregation {
    pub field: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Analysis {
    pub method: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub minimum: Option<usize>,
    #[serde(default)]
    pub maximum: Option<usize>,
    #[serde(default)]
    pub maximum_percent: Option<f64>,
    #[serde(default)]
    pub noisy_percent: Option<f64>,
    #[serde(default)]
    pub match_method: Option<String>,
    /// threshold only: count the number of DISTINCT values of `field` in a bucket
    /// instead of how often any single value recurs. Lets a rule require several
    /// *different* indicators rather than many of the same one.
    #[serde(default)]
    pub count_unique_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Headline {
    Text(String),
    Full {
        text: String,
        #[serde(default)]
        publish_collections: Vec<usize>,
    },
}

impl Headline {
    fn text(&self) -> &str {
        match self {
            Headline::Text(t) => t,
            Headline::Full { text, .. } => text,
        }
    }
    fn publish(&self) -> Option<&[usize]> {
        match self {
            Headline::Full {
                publish_collections,
                ..
            } if !publish_collections.is_empty() => Some(publish_collections),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Correlation {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub rule_id: String,
    pub rule_name: String,
    pub risk: String,
    pub title: String,
    pub event_ids: Vec<Uuid>,
}

/// The security-posture grade for a scan's findings: a letter (A–F) and a
/// 0–100 score. Each rule costs points by its risk, more for repeat hits but
/// capped at three times its weight, so one noisy rule cannot sink a grade.
pub fn grade(found: &[Correlation]) -> (char, f64) {
    let mut per_rule: std::collections::BTreeMap<&str, (f64, usize)> = Default::default();
    for c in found {
        let w = match c.risk.to_ascii_uppercase().as_str() {
            "CRITICAL" => 25.0,
            "HIGH" => 15.0,
            "MEDIUM" => 6.0,
            "LOW" => 2.0,
            _ => 0.5,
        };
        let e = per_rule.entry(c.rule_id.as_str()).or_insert((0.0, 0));
        // Keep the heaviest weight if a rule ever mixes risks.
        e.0 = e.0.max(w);
        e.1 += 1;
    }
    let penalty: f64 = per_rule
        .values()
        .map(|&(w, n)| (w * (1.0 + 0.5 * (n as f64 - 1.0))).min(3.0 * w))
        .sum();
    let score = (100.0 - penalty).max(0.0);
    let grade = if score >= 90.0 {
        'A'
    } else if score >= 75.0 {
        'B'
    } else if score >= 60.0 {
        'C'
    } else if score >= 40.0 {
        'D'
    } else {
        'F'
    };
    (grade, score)
}

/// Load every `*.yaml` rule in a directory. Files that fail to parse are
/// reported in the second element and skipped.
pub fn load_rules(dir: &Path) -> (Vec<Rule>, Vec<(String, String)>) {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (
            rules,
            vec![(dir.display().to_string(), "cannot read directory".into())],
        );
    };
    let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        if p.file_name().and_then(|n| n.to_str()) == Some("template.yaml") {
            continue;
        }
        match std::fs::read_to_string(&p)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_rule(&s))
        {
            Ok(r) => rules.push(r),
            Err(e) => errors.push((p.display().to_string(), e)),
        }
    }
    (rules, errors)
}

pub fn parse_rule(yaml: &str) -> Result<Rule, String> {
    crate::yaml::from_str(yaml)
}

/// Bundled rules (37 carried over from the legacy rule set), compiled in so a
/// single binary needs no data directory.
pub fn bundled_rules() -> Vec<Rule> {
    BUNDLED
        .iter()
        .filter_map(|(name, src)| match parse_rule(src) {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::warn!("bundled rule {name} failed to parse: {e}");
                None
            }
        })
        .collect()
}

include!(concat!(env!("OUT_DIR"), "/bundled_rules.rs"));

/// The bundled rules, parsed and compiled once per process.
static BUNDLED_COMPILED: once_cell::sync::Lazy<Vec<CompiledRule>> =
    once_cell::sync::Lazy::new(|| bundled_rules().iter().map(CompiledRule::new).collect());

/// In-memory index of one scan's events.
pub struct EventGraph {
    by_id: HashMap<Uuid, Event>,
    /// Event ids in a stable order (the order they were given).
    order: Vec<Uuid>,
    children: HashMap<Uuid, Vec<Uuid>>,
    /// Event ids by event type, ROOT excluded.
    by_type: HashMap<String, Vec<Uuid>>,
    /// Each event's nearest ENTITY/SUBENTITY (or ROOT) ancestor.
    entity: HashMap<Uuid, Uuid>,
}

impl EventGraph {
    pub fn new(events: Vec<Event>) -> Self {
        let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        let mut by_type: HashMap<String, Vec<Uuid>> = HashMap::new();
        let mut order = Vec::with_capacity(events.len());
        for e in &events {
            if let Some(s) = e.source_id {
                children.entry(s).or_default().push(e.id);
            }
            if !e.is_root() {
                by_type.entry(e.event_type.clone()).or_default().push(e.id);
            }
            order.push(e.id);
        }
        let by_id: HashMap<Uuid, Event> = events.into_iter().map(|e| (e.id, e)).collect();
        let entity = Self::entities(&by_id, &order);
        Self {
            by_id,
            order,
            children,
            by_type,
            entity,
        }
    }

    /// Nearest ancestor (not self) that is ROOT or whose type is an ENTITY
    /// or SUBENTITY, for every event. Memoised, so each chain is walked once.
    fn entities(by_id: &HashMap<Uuid, Event>, order: &[Uuid]) -> HashMap<Uuid, Uuid> {
        let types = EventTypes::global();
        let is_anchor = |e: &Event| {
            e.is_root()
                || types
                    .get(&e.event_type)
                    .is_some_and(|t| matches!(t.kind, EventKind::Entity | EventKind::Subentity))
        };
        // None = walked, no anchor within reach.
        let mut memo: HashMap<Uuid, Option<Uuid>> = HashMap::with_capacity(order.len());
        for &start in order {
            if memo.contains_key(&start) {
                continue;
            }
            // Walk up until an anchor or a memoised event, then fill the path.
            let mut path = Vec::new();
            let mut cur = start;
            let found = loop {
                let Some(src) = by_id.get(&cur).and_then(|e| e.source_id) else {
                    break None;
                };
                path.push(cur);
                let Some(parent) = by_id.get(&src) else {
                    break None;
                };
                if is_anchor(parent) {
                    break Some(parent.id);
                }
                if let Some(m) = memo.get(&src) {
                    break *m;
                }
                if path.len() > 64 {
                    break None;
                }
                cur = src;
            };
            // Every event on the path shares the anchor above the next one up,
            // except that an anchor on the path is itself the answer below it.
            let mut answer = found;
            for &id in path.iter().rev() {
                memo.insert(id, answer);
                if let Some(e) = by_id.get(&id) {
                    if is_anchor(e) {
                        answer = Some(e.id);
                    }
                }
            }
            memo.entry(start).or_insert(None);
        }
        memo.into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    fn get(&self, id: Uuid) -> Option<&Event> {
        self.by_id.get(&id)
    }

    fn source(&self, e: &Event) -> Option<&Event> {
        e.source_id.and_then(|s| self.get(s))
    }

    fn entity(&self, e: &Event) -> Option<&Event> {
        self.entity.get(&e.id).and_then(|id| self.get(*id))
    }

    /// Every non-ROOT event, in a stable order.
    fn all(&self) -> Vec<&Event> {
        self.order
            .iter()
            .filter_map(|id| self.get(*id))
            .filter(|e| !e.is_root())
            .collect()
    }

    /// Non-ROOT events whose type satisfies `m`, in a stable order.
    fn of_types(&self, m: &Compiled) -> Vec<&Event> {
        let mut ids: Vec<Uuid> = self
            .by_type
            .iter()
            .filter(|(t, _)| m.matches_value(t))
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        if ids.len() == self.by_id.len() {
            return self.all();
        }
        // Keep the graph's order so results don't depend on hash order.
        let wanted: HashSet<Uuid> = ids.drain(..).collect();
        self.order
            .iter()
            .filter(|id| wanted.contains(id))
            .filter_map(|id| self.get(*id))
            .collect()
    }

    /// Resolve `field` (type, data, module, source.X, entity.X, child.X)
    /// for an event. `child.X` returns every child's value.
    fn field_values<'a>(&'a self, e: &'a Event, field: &str) -> Vec<&'a str> {
        let (scope, attr) = match field.split_once('.') {
            Some((s, a)) => (s, a),
            None => ("", field),
        };
        let pick = |ev: &'a Event| -> Option<&'a str> {
            match attr {
                "type" => Some(ev.event_type.as_str()),
                "data" => Some(ev.data.as_str()),
                "module" => Some(ev.module.as_str()),
                _ => None,
            }
        };
        match scope {
            "" => pick(e).into_iter().collect(),
            "source" => self.source(e).and_then(pick).into_iter().collect(),
            "entity" => self.entity(e).and_then(pick).into_iter().collect(),
            "child" => self
                .children
                .get(&e.id)
                .map(|v| {
                    v.iter()
                        .filter_map(|id| self.get(*id))
                        .filter_map(pick)
                        .collect()
                })
                .unwrap_or_default(),
            _ => vec![],
        }
    }

    fn owned_values(&self, e: &Event, field: &str) -> Vec<String> {
        self.field_values(e, field)
            .into_iter()
            .map(str::to_string)
            .collect()
    }
}

struct Compiled {
    negate: bool,
    exact: Vec<String>,
    regex: Vec<Regex>,
}

fn compile(m: &Matcher) -> Compiled {
    let mut exact = Vec::new();
    let mut regex = Vec::new();
    let mut negate = false;
    for raw in m.value.items() {
        let (neg, v) = match raw.strip_prefix("not ") {
            Some(rest) => (true, rest.trim()),
            None => (false, raw.trim()),
        };
        negate |= neg;
        if m.method == "regex" {
            // The legacy engine used re.match(): anchored at the start only, so
            // MALICIOUS_* behaves as a prefix match.
            if let Ok(r) = Regex::new(&format!("^(?:{v})")) {
                regex.push(r);
            }
        } else {
            exact.push(v.to_string());
        }
    }
    Compiled {
        negate,
        exact,
        regex,
    }
}

impl Compiled {
    fn matches_value(&self, v: &str) -> bool {
        let hit = self.exact.iter().any(|e| e == v) || self.regex.iter().any(|r| r.is_match(v));
        hit != self.negate
    }
    /// For `child.*` fields any one child matching is enough (or, negated,
    /// no child may match). For other fields there is one value.
    fn matches(&self, values: &[&str]) -> bool {
        if values.is_empty() {
            // "not X" on a missing field is true; "X" is false.
            return self.negate;
        }
        if self.negate {
            values.iter().all(|v| self.matches_value(v))
        } else {
            values.iter().any(|v| self.matches_value(v))
        }
    }
}

/// A rule with its matchers compiled (regexes built once, not per run).
pub struct CompiledRule {
    rule: Rule,
    /// Per collection: (field, matcher) in order.
    collections: Vec<Vec<(String, Compiled)>>,
}

impl CompiledRule {
    pub fn new(rule: &Rule) -> Self {
        Self {
            collections: rule
                .collections
                .iter()
                .map(|c| {
                    c.collect
                        .iter()
                        .map(|m| (m.field.clone(), compile(m)))
                        .collect()
                })
                .collect(),
            rule: rule.clone(),
        }
    }

    pub fn rule(&self) -> &Rule {
        &self.rule
    }
}

/// Run one rule over a scan's events.
pub fn run_rule(rule: &Rule, scan_id: Uuid, g: &EventGraph) -> Vec<Correlation> {
    run_compiled(&CompiledRule::new(rule), scan_id, g)
}

/// Run one compiled rule over a scan's events.
pub fn run_compiled(cr: &CompiledRule, scan_id: Uuid, g: &EventGraph) -> Vec<Correlation> {
    let rule = &cr.rule;
    // 1. Collect. A leading `type` matcher picks candidates from the type
    // index instead of testing every event.
    let mut collections: Vec<Vec<&Event>> = Vec::new();
    for matchers in &cr.collections {
        let mut rest = matchers.as_slice();
        let mut set: Vec<&Event> = match matchers.first() {
            Some((field, m)) if field == "type" => {
                rest = &matchers[1..];
                g.of_types(m)
            }
            _ => g.all(),
        };
        for (field, m) in rest {
            set.retain(|e| m.matches(&g.field_values(e, field)));
        }
        collections.push(set);
    }

    // 2. Analysis passes that work across collections.
    for a in &rule.analysis {
        let field = a.field.as_deref().unwrap_or("data");
        match a.method.as_str() {
            "first_collection_only" => {
                let others: HashSet<&str> = collections
                    .iter()
                    .skip(1)
                    .flatten()
                    .flat_map(|e| g.field_values(e, field))
                    .collect();
                if let Some(first) = collections.first_mut() {
                    first.retain(|e| !g.field_values(e, field).iter().any(|v| others.contains(v)));
                }
                collections.truncate(1);
            }
            "match_all_to_first_collection" => {
                let firsts: Vec<&str> = collections
                    .first()
                    .map(|c| c.iter().flat_map(|e| g.field_values(e, field)).collect())
                    .unwrap_or_default();
                let how = a.match_method.as_deref().unwrap_or("exact");
                let exact: HashSet<&str> = firsts.iter().copied().collect();
                for c in collections.iter_mut().skip(1) {
                    c.retain(|e| {
                        g.field_values(e, field).iter().any(|v| {
                            if how == "exact" {
                                exact.contains(v)
                            } else {
                                firsts.iter().any(|f| match_by(how, f, v))
                            }
                        })
                    });
                }
            }
            _ => {}
        }
    }

    // Which collections feed the results.
    let publish: Vec<usize> = rule
        .headline
        .publish()
        .map(|p| p.to_vec())
        .unwrap_or_else(|| (0..collections.len()).collect());
    let mut pool: Vec<&Event> = Vec::new();
    let mut seen = HashSet::new();
    for i in publish {
        if let Some(c) = collections.get(i) {
            for e in c {
                if seen.insert(e.id) {
                    pool.push(e);
                }
            }
        }
    }
    if pool.is_empty() {
        return vec![];
    }

    // 3. Aggregate.
    let mut buckets: BTreeMap<String, Vec<&Event>> = BTreeMap::new();
    match &rule.aggregation {
        Some(agg) => {
            for e in &pool {
                for v in g.owned_values(e, &agg.field) {
                    buckets.entry(v).or_default().push(e);
                }
            }
        }
        None => {
            buckets.insert(String::new(), pool);
        }
    }

    // 4. Per-bucket analysis.
    for a in &rule.analysis {
        let field = a.field.as_deref().unwrap_or("data");
        match a.method.as_str() {
            "threshold" => {
                // Count how often each value of `field` occurs in the bucket; the
                // bucket survives if a value's count is within bounds. With
                // `count_unique_only`, instead test the number of DISTINCT values
                // (so a rule can require several different indicators).
                buckets.retain(|_, evs| {
                    let mut counts: HashMap<&str, usize> = HashMap::new();
                    for e in evs.iter() {
                        for v in g.field_values(e, field) {
                            *counts.entry(v).or_insert(0) += 1;
                        }
                    }
                    let within = |n: usize| {
                        a.minimum.map(|m| n >= m).unwrap_or(true)
                            && a.maximum.map(|m| n <= m).unwrap_or(true)
                    };
                    if a.count_unique_only {
                        within(counts.len())
                    } else {
                        counts.values().any(|&n| within(n))
                    }
                });
            }
            "outlier" => {
                let total: usize = buckets.values().map(|v| v.len()).sum();
                let max_pct = a.maximum_percent.unwrap_or(10.0);
                let noisy_pct = a.noisy_percent.unwrap_or(10.0);
                if total == 0 || buckets.len() < 2 {
                    buckets.clear();
                } else {
                    buckets.retain(|_, evs| (evs.len() as f64) * 100.0 / (total as f64) <= max_pct);
                    // If the "outliers" together make up a large share of the
                    // data, nothing is really an outlier.
                    let outlier_events: usize = buckets.values().map(|v| v.len()).sum();
                    if (outlier_events as f64) * 100.0 / (total as f64) > noisy_pct {
                        buckets.clear();
                    }
                }
            }
            _ => {}
        }
    }

    // 5. Headline per bucket.
    let rule_name = rule
        .meta
        .name
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let risk = rule.meta.risk.to_uppercase();
    buckets
        .into_values()
        .map(|evs| {
            let first = evs[0];
            let title = render(rule.headline.text(), first, g);
            Correlation {
                id: Uuid::new_v4(),
                scan_id,
                rule_id: rule.id.clone(),
                rule_name: rule_name.clone(),
                risk: risk.clone(),
                title,
                event_ids: evs.iter().map(|e| e.id).collect(),
            }
        })
        .collect()
}

fn match_by(how: &str, first: &str, v: &str) -> bool {
    match how {
        "contains" => v.contains(first) || first.contains(v),
        "subnet" => {
            let net: Option<ipnet::IpNet> = first.parse().ok();
            let ip: Option<std::net::IpAddr> = v.parse().ok();
            match (net, ip) {
                (Some(n), Some(i)) => n.contains(&i),
                _ => first == v,
            }
        }
        _ => first == v,
    }
}

fn render(template: &str, e: &Event, g: &EventGraph) -> String {
    let mut out = template.to_string();
    for field in [
        "data",
        "type",
        "module",
        "source.data",
        "source.type",
        "entity.data",
        "entity.type",
        "child.data",
        "child.type",
    ] {
        let key = format!("{{{field}}}");
        if out.contains(&key) {
            let v = g
                .field_values(e, field)
                .into_iter()
                .next()
                .unwrap_or_default();
            out = out.replace(&key, v);
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Run compiled rules over one graph, spread across the machine's cores.
/// Results come back in rule order.
fn run_many(rules: &[&CompiledRule], scan_id: Uuid, g: &EventGraph) -> Vec<Correlation> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(rules.len())
        .min(8);
    // Small graphs: threads cost more than they save.
    if threads <= 1 || g.len() < 2_000 {
        return rules
            .iter()
            .flat_map(|r| run_compiled(r, scan_id, g))
            .collect();
    }
    let per = rules.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = rules
            .chunks(per)
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .flat_map(|r| run_compiled(r, scan_id, g))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// Run every rule. Returns all correlations found.
pub fn run_all(rules: &[Rule], scan_id: Uuid, events: Vec<Event>) -> Vec<Correlation> {
    let g = EventGraph::new(events);
    let compiled: Vec<CompiledRule> = rules.iter().map(CompiledRule::new).collect();
    let refs: Vec<&CompiledRule> = compiled.iter().collect();
    run_many(&refs, scan_id, &g)
}

/// Run the bundled rules (compiled once per process) over a scan's events.
pub fn run_bundled(scan_id: Uuid, events: Vec<Event>) -> Vec<Correlation> {
    let g = EventGraph::new(events);
    let refs: Vec<&CompiledRule> = BUNDLED_COMPILED.iter().collect();
    run_many(&refs, scan_id, &g)
}

/// The events findings are worked out from: everything except what a person
/// marked as a false positive and what was derived from it. A host that is
/// not the target's takes its ports, pages and vulnerabilities with it.
pub fn without_false_positives(events: Vec<Event>) -> Vec<Event> {
    let mut out: HashSet<Uuid> = events
        .iter()
        .filter(|e| e.false_positive)
        .map(|e| e.id)
        .collect();
    if out.is_empty() {
        return events;
    }
    // Events are not stored parents-first, so repeat until nothing is added.
    loop {
        let before = out.len();
        for e in &events {
            if e.source_id.is_some_and(|s| out.contains(&s)) {
                out.insert(e.id);
            }
        }
        if out.len() == before {
            break;
        }
    }
    events
        .into_iter()
        .filter(|e| !out.contains(&e.id))
        .collect()
}

/// Load a stored scan's events and run the bundled rules over them, off the
/// async runtime.
pub async fn correlate_scan(
    store: &crate::store::Store,
    scan_id: Uuid,
) -> anyhow::Result<Vec<Correlation>> {
    let events = without_false_positives(store.all_events(scan_id).await?);
    Ok(tokio::task::spawn_blocking(move || run_bundled(scan_id, events)).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(scan: Uuid, t: &str, d: impl Into<String>, m: &str, src: Option<&Event>) -> Event {
        Event::new(scan, t, d, m, src)
    }

    #[test]
    fn zone_transfer_and_look_alike_rules_fire_on_what_the_modules_emit() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let ns = ev(scan, "PROVIDER_DNS", "ns1.example.com", "dns", Some(&root));
        let axfr = ev(
            scan,
            "VULNERABILITY_GENERAL",
            "[dns_posture] name server ns1.example.com allows zone transfer (AXFR) of example.com",
            "dns_posture",
            Some(&ns),
        );
        let other = ev(
            scan,
            "VULNERABILITY_GENERAL",
            "[dns_posture] no DNSSEC",
            "dns_posture",
            Some(&ns),
        );
        let twin = ev(
            scan,
            "SIMILARDOMAIN",
            "examp1e.com",
            "typosquat",
            Some(&root),
        );
        let refers = ev(
            scan,
            "AFFILIATE_INTERNET_NAME",
            "examp1e.com",
            "similar_crossref",
            Some(&twin),
        );
        // The same type from another parent is not a look-alike.
        let partner = ev(
            scan,
            "AFFILIATE_INTERNET_NAME",
            "partner.example",
            "similar_crossref",
            Some(&root),
        );
        let found = run_bundled(scan, vec![root, ns, axfr, other, twin, refers, partner]);
        let of = |rule: &str| -> Vec<&str> {
            found
                .iter()
                .filter(|c| c.rule_id == rule)
                .map(|c| c.title.as_str())
                .collect()
        };
        assert_eq!(
            of("dns_zone_transfer_possible"),
            vec!["DNS zone transfer possible for ns1.example.com"]
        );
        assert_eq!(
            of("strong_similardomain_crossref"),
            vec!["Look-alike domain refers to the target: examp1e.com"]
        );
    }

    #[test]
    fn a_false_positive_takes_what_was_derived_from_it() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let mut host = ev(scan, "INTERNET_NAME", "old.example.com", "m", Some(&root));
        let port = ev(
            scan,
            "TCP_PORT_OPEN",
            "old.example.com:3306",
            "m",
            Some(&host),
        );
        let banner = ev(scan, "TCP_PORT_OPEN_BANNER", "mysql", "m", Some(&port));
        let other = ev(scan, "INTERNET_NAME", "www.example.com", "m", Some(&root));
        let all = |host: &Event| {
            // Children before parents, as a store may return them.
            vec![
                banner.clone(),
                port.clone(),
                host.clone(),
                other.clone(),
                root.clone(),
            ]
        };
        assert_eq!(without_false_positives(all(&host)).len(), 5);
        host.false_positive = true;
        let kept: Vec<String> = without_false_positives(all(&host))
            .into_iter()
            .map(|e| e.data)
            .collect();
        assert_eq!(kept, vec!["www.example.com", "example.com"]);
    }

    #[test]
    fn entity_is_the_nearest_entity_or_subentity_ancestor() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(scan, "INTERNET_NAME", "a.example.com", "m", Some(&root));
        let port = ev(scan, "TCP_PORT_OPEN", "a.example.com:443", "m", Some(&host));
        let code = ev(scan, "HTTP_CODE", "200", "m", Some(&port));
        let raw = ev(scan, "RAW_RIR_DATA", "x", "m", Some(&code));
        let g = EventGraph::new(vec![
            raw.clone(),
            code.clone(),
            port.clone(),
            host.clone(),
            root.clone(),
        ]);
        let ent = |e: &Event| g.entity(e).map(|x| x.id);
        assert_eq!(ent(&host), Some(root.id));
        assert_eq!(ent(&port), Some(host.id));
        assert_eq!(ent(&code), Some(port.id));
        // Through a non-entity parent to the subentity above it.
        assert_eq!(ent(&raw), Some(port.id));
        assert_eq!(ent(&root), None);
    }

    /// Correlations reduced to what a rule decides: which rule, what title,
    /// which events.
    fn decided(found: &[Correlation]) -> Vec<(String, String, Vec<Uuid>)> {
        let mut v: Vec<_> = found
            .iter()
            .map(|c| {
                let mut ids = c.event_ids.clone();
                ids.sort();
                (c.rule_id.clone(), c.title.clone(), ids)
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn parallel_run_matches_one_rule_at_a_time() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let mut evs = vec![root.clone()];
        // Enough events for the parallel path, with some that fire rules.
        for i in 0..800 {
            let host = ev(
                scan,
                "INTERNET_NAME",
                format!("h{i}.example.com"),
                "m",
                Some(&root),
            );
            let ip = ev(
                scan,
                "IP_ADDRESS",
                format!("10.0.{}.{}", i / 250, i % 250),
                "m",
                Some(&host),
            );
            let port = ev(
                scan,
                "TCP_PORT_OPEN",
                format!("10.0.{}.{}:{}", i / 250, i % 250, 20 + i % 40),
                "m",
                Some(&ip),
            );
            let vuln = ev(
                scan,
                "VULNERABILITY_CVE_HIGH",
                format!("CVE-2024-{}", i % 7),
                "m",
                Some(&port),
            );
            evs.extend([host, ip, port, vuln]);
        }
        assert!(evs.len() > 2_000);
        let rules = bundled_rules();
        let parallel = run_all(&rules, scan, evs.clone());
        let g = EventGraph::new(evs);
        let serial: Vec<Correlation> = rules.iter().flat_map(|r| run_rule(r, scan, &g)).collect();
        assert!(!serial.is_empty());
        assert_eq!(decided(&parallel), decided(&serial));
        // Same rule order too.
        let order = |f: &[Correlation]| f.iter().map(|c| c.rule_id.clone()).collect::<Vec<_>>();
        assert_eq!(order(&parallel), order(&serial));
    }

    #[test]
    fn bundled_rules_all_parse() {
        let rules = bundled_rules();
        assert!(rules.len() >= 35, "got {}", rules.len());
        assert!(rules.iter().any(|r| r.id == "multiple_malicious"));
    }

    #[test]
    fn threshold_rule_fires_only_above_minimum() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let ip = ev(scan, "IP_ADDRESS", "1.2.3.4", "dns", Some(&root));
        let ip2 = ev(scan, "IP_ADDRESS", "5.6.7.8", "dns", Some(&root));
        let m1 = ev(
            scan,
            "MALICIOUS_IPADDR",
            "feed-a [1.2.3.4]",
            "sfp_a",
            Some(&ip),
        );
        let m2 = ev(
            scan,
            "MALICIOUS_IPADDR",
            "feed-b [1.2.3.4]",
            "sfp_b",
            Some(&ip),
        );
        let m3 = ev(
            scan,
            "BLACKLISTED_IPADDR",
            "feed-c [5.6.7.8]",
            "sfp_c",
            Some(&ip2),
        );
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "multiple_malicious")
            .unwrap();
        let g = EventGraph::new(vec![root, ip, ip2, m1, m2, m3]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(res.len(), 1, "{res:?}");
        assert_eq!(
            res[0].title,
            "Entity considered malicious by multiple sources: 1.2.3.4"
        );
        assert_eq!(res[0].risk, "HIGH");
        assert_eq!(res[0].event_ids.len(), 2);
    }

    #[test]
    fn stale_host_ignores_software_cve_buckets() {
        // Regression: cve_lookup attributes CVEs to the SOFTWARE entity, so before
        // the fix a library like "jQuery 1.12.4" with 3+ CVEs was reported as a stale
        // *host*. It must not be.
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "web.example.com",
            "dns_resolve",
            Some(&root),
        );
        let sw = ev(
            scan,
            "SOFTWARE_USED",
            "jQuery 1.12.4",
            "tech_detect",
            Some(&host),
        );
        let c1 = ev(
            scan,
            "VULNERABILITY_CVE_MEDIUM",
            "jquery 1.12.4: CVE-2020-11022",
            "cve_lookup",
            Some(&sw),
        );
        let c2 = ev(
            scan,
            "VULNERABILITY_CVE_MEDIUM",
            "jquery 1.12.4: CVE-2020-11023",
            "cve_lookup",
            Some(&sw),
        );
        let c3 = ev(
            scan,
            "VULNERABILITY_CVE_MEDIUM",
            "jquery 1.12.4: CVE-2019-11358",
            "cve_lookup",
            Some(&sw),
        );
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "stale_host")
            .unwrap();
        let g = EventGraph::new(vec![root, host, sw, c1, c2, c3]);
        let res = run_rule(&rule, scan, &g);
        assert!(
            res.is_empty(),
            "software CVEs must not be a stale host: {res:?}"
        );
    }

    #[test]
    fn stale_host_still_fires_on_host_vulns() {
        // A host that itself carries several vulnerabilities is still flagged.
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "old.example.com",
            "dns_resolve",
            Some(&root),
        );
        let v1 = ev(
            scan,
            "VULNERABILITY_CVE_LOW",
            "no DNSSEC",
            "dns_posture",
            Some(&host),
        );
        let v2 = ev(
            scan,
            "VULNERABILITY_CVE_LOW",
            "no CAA",
            "dns_posture",
            Some(&host),
        );
        let v3 = ev(
            scan,
            "VULNERABILITY_CVE_LOW",
            "cookie no SameSite",
            "cookie_security",
            Some(&host),
        );
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "stale_host")
            .unwrap();
        let g = EventGraph::new(vec![root, host, v1, v2, v3]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(
            res.len(),
            1,
            "host vulns should still flag the host: {res:?}"
        );
        assert!(
            res[0].title.contains("old.example.com"),
            "headline names the host: {}",
            res[0].title
        );
    }

    #[test]
    fn internal_host_flags_private_ip_from_resolver() {
        // Revived rule (was dead on legacy module name sfp_dnsresolve): a publicly
        // resolvable host pointing at an RFC1918 address.
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "vpn.example.com",
            "dns_resolve",
            Some(&root),
        );
        let ip = ev(scan, "IP_ADDRESS", "10.1.2.3", "dns_resolve", Some(&host));
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "internal_host")
            .unwrap();
        let g = EventGraph::new(vec![root, host, ip]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(res.len(), 1, "private IP should flag: {res:?}");
        assert!(res[0].title.contains("10.1.2.3"));

        // A public IP must not fire.
        let scan2 = Uuid::new_v4();
        let root2 = Event::root(scan2, "example.com");
        let h2 = ev(
            scan2,
            "INTERNET_NAME",
            "www.example.com",
            "dns_resolve",
            Some(&root2),
        );
        let pub_ip = ev(scan2, "IP_ADDRESS", "8.8.8.8", "dns_resolve", Some(&h2));
        let g2 = EventGraph::new(vec![root2, h2, pub_ip]);
        assert!(
            run_rule(&rule, scan2, &g2).is_empty(),
            "public IP must not flag"
        );
    }

    #[test]
    fn count_unique_only_needs_distinct_sources() {
        // strong_affiliate_certs uses count_unique_only on source.data: an affiliate
        // referenced from TWO DIFFERENT target hosts is "strong"; the same host twice
        // is not. (Proves count_unique_only is actually implemented.)
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "strong_affiliate_certs")
            .unwrap();

        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let h1 = ev(
            scan,
            "INTERNET_NAME",
            "a.example.com",
            "dns_resolve",
            Some(&root),
        );
        let h2 = ev(
            scan,
            "INTERNET_NAME",
            "b.example.com",
            "dns_resolve",
            Some(&root),
        );
        let aff1 = ev(
            scan,
            "AFFILIATE_INTERNET_NAME",
            "partner.com",
            "crtsh",
            Some(&h1),
        );
        let aff2 = ev(
            scan,
            "AFFILIATE_INTERNET_NAME",
            "partner.com",
            "crtsh",
            Some(&h2),
        );
        let g = EventGraph::new(vec![root, h1, h2, aff1, aff2]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(res.len(), 1, "two distinct source hosts → strong: {res:?}");
        assert!(res[0].title.contains("partner.com"));

        let scan2 = Uuid::new_v4();
        let root2 = Event::root(scan2, "example.com");
        let hh = ev(
            scan2,
            "INTERNET_NAME",
            "a.example.com",
            "dns_resolve",
            Some(&root2),
        );
        let x1 = ev(
            scan2,
            "AFFILIATE_INTERNET_NAME",
            "partner.com",
            "crtsh",
            Some(&hh),
        );
        let x2 = ev(
            scan2,
            "AFFILIATE_INTERNET_NAME",
            "partner.com",
            "certspotter",
            Some(&hh),
        );
        let g2 = EventGraph::new(vec![root2, hh, x1, x2]);
        assert!(
            run_rule(&rule, scan2, &g2).is_empty(),
            "same source host twice is not a strong affiliate"
        );
    }

    #[test]
    fn first_collection_only_and_child_fields() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let brute = ev(
            scan,
            "INTERNET_NAME",
            "secret.example.com",
            "dns_brute",
            Some(&root),
        );
        let both_a = ev(
            scan,
            "INTERNET_NAME",
            "www.example.com",
            "dns_brute",
            Some(&root),
        );
        let both_b = ev(
            scan,
            "INTERNET_NAME",
            "www.example.com",
            "crtsh",
            Some(&root),
        );
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "host_only_from_bruteforce")
            .unwrap();
        let g = EventGraph::new(vec![root.clone(), brute, both_a, both_b]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(res.len(), 1);
        assert!(res[0].title.contains("secret.example.com"));

        // child.type: an open bucket hanging off a bucket hanging off an external URL.
        let url = ev(
            scan,
            "LINKED_URL_EXTERNAL",
            "https://x.s3.amazonaws.com/",
            "spider",
            Some(&root),
        );
        let bucket = ev(
            scan,
            "CLOUD_STORAGE_BUCKET",
            "x.s3.amazonaws.com",
            "s3",
            Some(&url),
        );
        let open = ev(
            scan,
            "CLOUD_STORAGE_BUCKET_OPEN",
            "x.s3.amazonaws.com",
            "s3",
            Some(&bucket),
        );
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "cloud_bucket_open")
            .unwrap();
        let g = EventGraph::new(vec![root, url, bucket, open]);
        let res = run_rule(&rule, scan, &g);
        assert_eq!(res.len(), 1);
        assert_eq!(
            res[0].title,
            "Cloud storage bucket found open: x.s3.amazonaws.com"
        );
    }

    #[test]
    fn outlier_rule() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let mut evs = vec![root.clone()];
        for i in 0..20 {
            let ip = ev(
                scan,
                "IP_ADDRESS",
                format!("10.0.0.{i}"),
                "dns",
                Some(&root),
            );
            let c = ev(scan, "COUNTRY_NAME", "United States", "geo", Some(&ip));
            evs.push(ip);
            evs.push(c);
        }
        let ip = ev(scan, "IP_ADDRESS", "10.9.9.9", "dns", Some(&root));
        let c = ev(scan, "COUNTRY_NAME", "Moldova", "geo", Some(&ip));
        evs.push(ip);
        evs.push(c);
        let rule = bundled_rules()
            .into_iter()
            .find(|r| r.id == "outlier_country")
            .unwrap();
        let res = run_rule(&rule, scan, &EventGraph::new(evs));
        assert_eq!(res.len(), 1);
        assert!(res[0].title.ends_with("Moldova"));
    }

    fn fire(id: &str, events: Vec<Event>, scan: Uuid) -> Vec<Correlation> {
        let rule = bundled_rules().into_iter().find(|r| r.id == id).unwrap();
        run_rule(&rule, scan, &EventGraph::new(events))
    }

    #[test]
    fn email_spoofing_risk_fires_on_weak_policy() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let dom = ev(
            scan,
            "DOMAIN_NAME",
            "example.com",
            "dns_records",
            Some(&root),
        );
        let spf = ev(
            scan,
            "SECURITY_HEADER_MISSING",
            "No SPF record",
            "dns_records",
            Some(&dom),
        );
        let dmarc = ev(
            scan,
            "SECURITY_HEADER_MISSING",
            "DMARC policy is p=none (monitor only)",
            "dns_records",
            Some(&dom),
        );
        let res = fire("email_spoofing_risk", vec![root, dom, spf, dmarc], scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert_eq!(res[0].risk, "HIGH");
        assert!(res[0].title.contains("example.com"));
    }

    #[test]
    fn weak_security_headers_needs_three_and_ignores_mail() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "www.example.com",
            "crtsh",
            Some(&root),
        );
        let mut evs = vec![root.clone(), host.clone()];
        for h in [
            "Strict-Transport-Security missing",
            "Content-Security-Policy missing",
            "X-Frame-Options missing (and no CSP frame-ancestors)",
        ] {
            evs.push(ev(
                scan,
                "SECURITY_HEADER_MISSING",
                h,
                "security_headers",
                Some(&host),
            ));
        }
        // A mail-policy miss on its own host must not count toward the web total.
        let dom = ev(
            scan,
            "DOMAIN_NAME",
            "example.com",
            "dns_records",
            Some(&root),
        );
        evs.push(ev(
            scan,
            "SECURITY_HEADER_MISSING",
            "No SPF record",
            "dns_records",
            Some(&dom),
        ));
        evs.push(dom);
        let res = fire("weak_security_headers", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert_eq!(res[0].risk, "MEDIUM");
        assert!(res[0].title.contains("www.example.com"));
        assert_eq!(res[0].event_ids.len(), 3);
    }

    #[test]
    fn cookie_no_httponly_only_flags_cookies_missing_the_flag() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let bad = ev(
            scan,
            "INTERNET_NAME",
            "bad.example.com",
            "crtsh",
            Some(&root),
        );
        let good = ev(
            scan,
            "INTERNET_NAME",
            "good.example.com",
            "crtsh",
            Some(&root),
        );
        let evs = vec![
            root.clone(),
            bad.clone(),
            good.clone(),
            // No HttpOnly -> should be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/",
                "http_probe",
                Some(&bad),
            ),
            // Has HttpOnly -> must not be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/; HttpOnly; Secure",
                "http_probe",
                Some(&good),
            ),
        ];
        let res = fire("cookie_no_httponly", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].title.contains("bad.example.com"));
        assert!(!res[0].title.contains("good.example.com"));
    }

    #[test]
    fn web_server_version_disclosed_needs_a_version_number() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let a = ev(scan, "INTERNET_NAME", "a.example.com", "crtsh", Some(&root));
        let b = ev(scan, "INTERNET_NAME", "b.example.com", "crtsh", Some(&root));
        let evs = vec![
            root.clone(),
            a.clone(),
            b.clone(),
            ev(
                scan,
                "WEBSERVER_BANNER",
                "nginx/1.30.1",
                "http_probe",
                Some(&a),
            ),
            // No version -> must not be flagged.
            ev(
                scan,
                "WEBSERVER_BANNER",
                "cloudflare",
                "http_probe",
                Some(&b),
            ),
        ];
        let res = fire("web_server_version_disclosed", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].title.contains("a.example.com"));
    }

    #[test]
    fn cookie_no_secure_only_flags_cookies_missing_the_flag() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let bad = ev(
            scan,
            "INTERNET_NAME",
            "bad.example.com",
            "crtsh",
            Some(&root),
        );
        let good = ev(
            scan,
            "INTERNET_NAME",
            "good.example.com",
            "crtsh",
            Some(&root),
        );
        let evs = vec![
            root.clone(),
            bad.clone(),
            good.clone(),
            // No Secure -> should be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/; HttpOnly",
                "http_probe",
                Some(&bad),
            ),
            // Has Secure -> must not be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/; HttpOnly; Secure",
                "http_probe",
                Some(&good),
            ),
        ];
        let res = fire("cookie_no_secure", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].title.contains("bad.example.com"));
        assert!(!res[0].title.contains("good.example.com"));
    }

    #[test]
    fn cookie_no_samesite_only_flags_cookies_missing_the_flag() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let bad = ev(
            scan,
            "INTERNET_NAME",
            "bad.example.com",
            "crtsh",
            Some(&root),
        );
        let good = ev(
            scan,
            "INTERNET_NAME",
            "good.example.com",
            "crtsh",
            Some(&root),
        );
        let evs = vec![
            root.clone(),
            bad.clone(),
            good.clone(),
            // No SameSite -> should be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/; Secure",
                "http_probe",
                Some(&bad),
            ),
            // Has SameSite -> must not be flagged.
            ev(
                scan,
                "TARGET_WEB_COOKIE",
                "SID; path=/; Secure; SameSite=Lax",
                "http_probe",
                Some(&good),
            ),
        ];
        let res = fire("cookie_no_samesite", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].title.contains("bad.example.com"));
        assert!(!res[0].title.contains("good.example.com"));
    }

    #[test]
    fn weak_security_headers_quiet_below_threshold() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "www.example.com",
            "crtsh",
            Some(&root),
        );
        let two = vec![
            root.clone(),
            host.clone(),
            ev(
                scan,
                "SECURITY_HEADER_MISSING",
                "Referrer-Policy missing",
                "sh",
                Some(&host),
            ),
            ev(
                scan,
                "SECURITY_HEADER_MISSING",
                "Permissions-Policy missing",
                "sh",
                Some(&host),
            ),
        ];
        assert!(fire("weak_security_headers", two, scan).is_empty());
    }

    #[test]
    fn cert_expiring_soon_fires() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let host = ev(
            scan,
            "INTERNET_NAME",
            "api.example.com",
            "crtsh",
            Some(&root),
        );
        let exp = ev(
            scan,
            "SSL_CERTIFICATE_EXPIRING",
            "api.example.com expires in 12 days (2026-01-01T00:00:00+00:00)",
            "tls_cert",
            Some(&host),
        );
        let res = fire("cert_expiring_soon", vec![root, host, exp], scan);
        assert_eq!(res.len(), 1);
        assert!(res[0].title.contains("12 days"));
    }

    #[test]
    fn admin_path_exposed_matches_sensitive_paths_only() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let admin = ev(
            scan,
            "LINKED_URL_INTERNAL",
            "https://example.com/admin",
            "well_known",
            Some(&root),
        );
        let git = ev(
            scan,
            "LINKED_URL_INTERNAL",
            "https://example.com/.git/config",
            "well_known",
            Some(&root),
        );
        let normal = ev(
            scan,
            "LINKED_URL_INTERNAL",
            "https://example.com/about",
            "well_known",
            Some(&root),
        );
        let res = fire("admin_path_exposed", vec![root, admin, git, normal], scan);
        assert_eq!(res.len(), 2, "{res:?}");
        assert!(res.iter().all(|c| c.risk == "LOW"));
        assert!(res.iter().any(|c| c.title.contains("/admin")));
        assert!(res.iter().any(|c| c.title.contains("/.git")));
    }

    #[test]
    fn many_open_ports_fires_above_threshold() {
        let scan = Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let ip = ev(
            scan,
            "IP_ADDRESS",
            "203.0.113.5",
            "dns_resolve",
            Some(&root),
        );
        let mut evs = vec![root.clone(), ip.clone()];
        for p in [21, 22, 25, 80, 110, 143, 443, 3306, 8080] {
            evs.push(ev(
                scan,
                "TCP_PORT_OPEN",
                format!("203.0.113.5:{p}"),
                "port_scan",
                Some(&ip),
            ));
        }
        let res = fire("many_open_ports", evs, scan);
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].title.contains("203.0.113.5"));
    }
}
