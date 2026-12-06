//! Scan exports: JSON, CSV, GEXF (graph) and SARIF (findings, for code scanning).
//!
//! [`render`] takes the scan record, its events and its correlations and
//! renders one string. [`stream`] renders the same documents straight from
//! the store, reading the events in pages and handing the text over a piece
//! at a time, so a large scan is exported without being loaded whole. The CLI
//! and API use the stream.

use crate::correlation::Correlation;
use crate::event::Event;
use crate::store::{EventFilter, ScanRecord, Store};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Events read from the store per piece of a streamed export.
const PAGE: i64 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Gexf,
    Sarif,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_lowercase().as_str() {
            "json" => Some(Format::Json),
            "csv" => Some(Format::Csv),
            "gexf" => Some(Format::Gexf),
            "sarif" => Some(Format::Sarif),
            _ => None,
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Csv => "csv",
            Format::Gexf => "gexf",
            Format::Sarif => "sarif",
        }
    }
}

#[derive(Serialize)]
struct Bundle<'a> {
    scan: &'a ScanRecord,
    events: &'a [Event],
    correlations: &'a [Correlation],
}

pub fn render(
    fmt: Format,
    scan: &ScanRecord,
    events: &[Event],
    correlations: &[Correlation],
) -> String {
    match fmt {
        Format::Json => serde_json::to_string_pretty(&Bundle {
            scan,
            events,
            correlations,
        })
        .unwrap_or_default(),
        Format::Csv => csv(events),
        Format::Gexf => gexf(scan, events),
        Format::Sarif => sarif(scan, events, correlations),
    }
}

type Pieces = mpsc::Sender<anyhow::Result<String>>;

/// Render a stored scan in `fmt`, a piece at a time. The pieces, joined, are
/// the export. An error (no such scan, a storage failure) ends the stream.
pub fn stream(store: &Store, scan_id: Uuid, fmt: Format) -> mpsc::Receiver<anyhow::Result<String>> {
    let (tx, rx) = mpsc::channel(4);
    let store = store.clone();
    tokio::spawn(async move {
        if let Err(e) = pieces(&store, scan_id, fmt, PAGE, &tx).await {
            let _ = tx.send(Err(e)).await;
        }
    });
    rx
}

/// Hand one piece to the reader; an error when the reader has gone.
async fn put(tx: &Pieces, piece: String) -> anyhow::Result<()> {
    tx.send(Ok(piece))
        .await
        .map_err(|_| anyhow::anyhow!("the export was abandoned"))
}

/// Pretty JSON for `v`, every line after the first indented by `by` spaces:
/// how it reads as a member of a pretty-printed document.
fn pretty_at<T: Serialize>(v: &T, by: usize) -> String {
    serde_json::to_string_pretty(v)
        .unwrap_or_default()
        .replace('\n', &format!("\n{}", " ".repeat(by)))
}

/// A scan's events, read from the store a page at a time, oldest first.
struct Pages<'a> {
    store: &'a Store,
    scan_id: Uuid,
    size: i64,
    after: Option<Uuid>,
    done: bool,
}

impl<'a> Pages<'a> {
    fn new(store: &'a Store, scan_id: Uuid, size: i64) -> Self {
        Self {
            store,
            scan_id,
            size,
            after: None,
            done: false,
        }
    }

    async fn next(&mut self) -> anyhow::Result<Option<Vec<Event>>> {
        if self.done {
            return Ok(None);
        }
        let all = EventFilter {
            with_root: true,
            ..Default::default()
        };
        let events = self
            .store
            .events_after(self.scan_id, &all, self.after, self.size)
            .await?;
        let Some(last) = events.last() else {
            self.done = true;
            return Ok(None);
        };
        self.after = Some(last.id);
        self.done = (events.len() as i64) < self.size;
        Ok(Some(events))
    }
}

async fn pieces(
    store: &Store,
    scan_id: Uuid,
    fmt: Format,
    page: i64,
    tx: &Pieces,
) -> anyhow::Result<()> {
    let scan = store
        .get_scan(scan_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no such scan"))?;
    let mut pages = Pages::new(store, scan_id, page);
    match fmt {
        // The same text as `render`: {"scan": .., "events": [..], "correlations": [..]}.
        Format::Json => {
            put(
                tx,
                format!("{{\n  \"scan\": {},\n  \"events\": [", pretty_at(&scan, 2)),
            )
            .await?;
            let mut any = false;
            while let Some(events) = pages.next().await? {
                let mut out = String::new();
                for e in &events {
                    out.push_str(if any { ",\n    " } else { "\n    " });
                    out.push_str(&pretty_at(e, 4));
                    any = true;
                }
                put(tx, out).await?;
            }
            let correlations = store.correlations(scan_id).await?;
            put(
                tx,
                format!(
                    "{}],\n  \"correlations\": {}\n}}",
                    if any { "\n  " } else { "" },
                    pretty_at(&correlations, 2)
                ),
            )
            .await
        }
        Format::Csv => {
            // The parent's module is a column, so each event's module is
            // needed by id; the event data is not.
            let module_of: HashMap<Uuid, String> = store
                .event_index(scan_id)
                .await?
                .into_iter()
                .map(|(id, _, module, _)| (id, module))
                .collect();
            put(tx, CSV_HEADER.to_string()).await?;
            while let Some(events) = pages.next().await? {
                let mut out = String::new();
                for e in &events {
                    let src = e.source_id.and_then(|s| module_of.get(&s));
                    csv_row(&mut out, e, src.map(String::as_str).unwrap_or(""));
                }
                put(tx, out).await?;
            }
            Ok(())
        }
        Format::Gexf => {
            put(tx, gexf_head(&scan)).await?;
            let mut links: Vec<(Uuid, Option<Uuid>)> = Vec::new();
            while let Some(events) = pages.next().await? {
                let mut out = String::new();
                for e in &events {
                    gexf_node(&mut out, e);
                    links.push((e.id, e.source_id));
                }
                put(tx, out).await?;
            }
            let ids: HashSet<Uuid> = links.iter().map(|(id, _)| *id).collect();
            let mut out = String::from(GEXF_BETWEEN);
            let mut n = 0u64;
            for (id, source) in &links {
                if let Some(src) = source.filter(|s| ids.contains(s)) {
                    gexf_edge(&mut out, n, src, *id);
                    n += 1;
                    if out.len() >= 256 * 1024 {
                        put(tx, std::mem::take(&mut out)).await?;
                    }
                }
            }
            out.push_str(GEXF_TAIL);
            put(tx, out).await
        }
        // Findings and the events they cite: small, whatever the scan's size.
        Format::Sarif => {
            let correlations = store.correlations(scan_id).await?;
            let cited: Vec<Uuid> = correlations
                .iter()
                .flat_map(|c| c.event_ids.iter().copied())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let events = store.events_by_ids(scan_id, &cited).await?;
            put(tx, sarif(&scan, &events, &correlations)).await
        }
    }
}

/// SARIF level and GitHub `security-severity` (0-10) for a risk word.
fn sarif_severity(risk: &str) -> (&'static str, &'static str) {
    match risk.to_ascii_uppercase().as_str() {
        "CRITICAL" => ("error", "9.5"),
        "HIGH" => ("error", "8.0"),
        "MEDIUM" => ("warning", "5.5"),
        "LOW" => ("note", "3.0"),
        _ => ("note", "0.1"),
    }
}

/// The scan's findings as SARIF 2.1.0, for GitHub code scanning and other
/// SARIF consumers. Attack-surface findings are not tied to a source file, so
/// each result points at a stable per-target path
/// (`spiderfootplus/<target>`) and names the affected asset as a logical
/// location; a fingerprint of rule and title lets code scanning follow one
/// finding across runs.
fn sarif(scan: &ScanRecord, events: &[Event], correlations: &[Correlation]) -> String {
    use sha2::{Digest, Sha256};
    let by_id: std::collections::HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    let rules_src = crate::correlation::bundled_rules();
    let mut rule_ids: Vec<&str> = correlations.iter().map(|c| c.rule_id.as_str()).collect();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    let rules: Vec<serde_json::Value> = rule_ids
        .iter()
        .map(|id| {
            let r = rules_src.iter().find(|r| r.id == *id);
            let name = r
                .map(|r| r.meta.name.clone())
                .unwrap_or_else(|| id.to_string());
            let desc = r
                .map(|r| r.meta.description.trim().to_string())
                .unwrap_or_default();
            let risk = r.map(|r| r.meta.risk.clone()).unwrap_or_default();
            let (level, sev) = sarif_severity(&risk);
            serde_json::json!({
                "id": id,
                "name": name,
                "shortDescription": { "text": name },
                "fullDescription": { "text": if desc.is_empty() { name.clone() } else { desc } },
                "helpUri": format!("https://spiderfootplus.com/rules/{}", id.replace('_', "-")),
                "defaultConfiguration": { "level": level },
                "properties": { "security-severity": sev, "tags": ["security", "attack-surface"] },
            })
        })
        .collect();
    let artifact = format!(
        "spiderfootplus/{}",
        scan.target
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            })
            .collect::<String>()
    );
    let results: Vec<serde_json::Value> = correlations
        .iter()
        .map(|c| {
            let (level, _) = sarif_severity(&c.risk);
            let evidence: Vec<&str> = c
                .event_ids
                .iter()
                .filter_map(|i| by_id.get(i).map(|e| e.data.as_str()))
                .take(10)
                .collect();
            let fp = hex::encode(Sha256::digest(format!(
                "{}\n{}\n{}",
                scan.target, c.rule_id, c.title
            )));
            let mut text = c.title.clone();
            if !evidence.is_empty() {
                text.push_str("\n\nEvidence:\n");
                for e in &evidence {
                    let line: String = e.chars().take(300).collect();
                    text.push_str(&format!("- {line}\n"));
                }
            }
            serde_json::json!({
                "ruleId": c.rule_id,
                "ruleIndex": rule_ids.iter().position(|r| *r == c.rule_id),
                "level": level,
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": artifact },
                        "region": { "startLine": 1 }
                    },
                    "logicalLocations": evidence.first().map(|e| vec![serde_json::json!({
                        "name": e.chars().take(200).collect::<String>(),
                        "kind": "resource"
                    })]).unwrap_or_default(),
                }],
                "partialFingerprints": { "spiderfootplusFinding/v1": fp },
                "properties": { "risk": c.risk, "target": scan.target },
            })
        })
        .collect();
    let doc = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Spiderfootplus",
                "version": crate::VERSION,
                "semanticVersion": crate::VERSION,
                "informationUri": "https://spiderfootplus.com",
                "rules": rules,
            }},
            "automationDetails": { "id": format!("spiderfootplus/{}/", scan.target) },
            "invocations": [{
                "executionSuccessful": matches!(scan.status, crate::ScanStatus::Finished),
                "startTimeUtc": scan.started.map(|d| d.to_rfc3339()),
                "endTimeUtc": scan.ended.map(|d| d.to_rfc3339()),
            }],
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// True if a spreadsheet would run a cell holding `s` as a formula. Event
/// data comes from the systems that were scanned (a page title, a banner, a
/// TXT record), so a hostile one could otherwise plant `=cmd|...` in the
/// analyst's spreadsheet. A signed number or a phone number is left alone.
fn formula_like(s: &str) -> bool {
    match s.chars().next() {
        Some('=' | '@' | '\t' | '\r') => true,
        Some('+' | '-') => !s
            .chars()
            .all(|c| c.is_ascii_digit() || "+-.() ".contains(c)),
        _ => false,
    }
}

fn csv_escape(s: &str) -> String {
    // A leading apostrophe makes a spreadsheet read the cell as text.
    let guarded;
    let s = if formula_like(s) {
        guarded = format!("'{s}");
        guarded.as_str()
    } else {
        s
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

const CSV_HEADER: &str =
    "generated,type,data,module,source_module,confidence,visibility,risk,on_target\n";

/// One CSV line for an event; `src` is the module of its parent event.
fn csv_row(out: &mut String, e: &Event, src: &str) {
    out.push_str(&format!(
        "{},{},{},{},{},{},{},{},{}\n",
        e.generated.to_rfc3339(),
        csv_escape(&e.event_type),
        csv_escape(&e.data),
        csv_escape(&e.module),
        csv_escape(src),
        e.confidence,
        e.visibility,
        e.risk,
        e.on_target
    ));
}

fn csv(events: &[Event]) -> String {
    let mut out = String::from(CSV_HEADER);
    let by_id: HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    for e in events {
        let src = e
            .source_id
            .and_then(|s| by_id.get(&s))
            .map(|s| s.module.as_str())
            .unwrap_or("");
        csv_row(&mut out, e, src);
    }
    out
}

/// `s` as the value of a double-quoted XML attribute. Characters XML does
/// not allow at all (most control characters, which a service banner can
/// hold) become U+FFFD, or the file would not open.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // Written literally, a parser would turn these into spaces.
            '\t' | '\n' | '\r' => out.push_str(&format!("&#{};", c as u32)),
            '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'.. => out.push(c),
            _ => out.push('\u{fffd}'),
        }
    }
    out
}

const GEXF_BETWEEN: &str = "</nodes>\n<edges>\n";
const GEXF_TAIL: &str = "</edges>\n</graph>\n</gexf>\n";

fn gexf_head(scan: &ScanRecord) -> String {
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    s.push_str("<gexf xmlns=\"http://gexf.net/1.3\" version=\"1.3\">\n");
    s.push_str(&format!(
        "<meta><creator>Spiderfootplus</creator><description>{}</description></meta>\n",
        xml_escape(&scan.target)
    ));
    s.push_str("<graph defaultedgetype=\"directed\" mode=\"static\">\n");
    s.push_str("<attributes class=\"node\"><attribute id=\"0\" title=\"type\" type=\"string\"/><attribute id=\"1\" title=\"module\" type=\"string\"/><attribute id=\"2\" title=\"risk\" type=\"integer\"/></attributes>\n");
    s.push_str("<nodes>\n");
    s
}

fn gexf_node(s: &mut String, e: &Event) {
    let label = format!("{}: {}", e.event_type, e.data);
    let label: String = label.chars().take(120).collect();
    s.push_str(&format!(
        "<node id=\"{}\" label=\"{}\"><attvalues><attvalue for=\"0\" value=\"{}\"/><attvalue for=\"1\" value=\"{}\"/><attvalue for=\"2\" value=\"{}\"/></attvalues></node>\n",
        e.id,
        xml_escape(&label),
        xml_escape(&e.event_type),
        xml_escape(&e.module),
        e.risk
    ));
}

fn gexf_edge(s: &mut String, n: u64, source: Uuid, target: Uuid) {
    s.push_str(&format!(
        "<edge id=\"{n}\" source=\"{source}\" target=\"{target}\"/>\n"
    ));
}

/// GEXF 1.3 directed graph: one node per event, edges from source to child.
fn gexf(scan: &ScanRecord, events: &[Event]) -> String {
    let mut s = gexf_head(scan);
    for e in events {
        gexf_node(&mut s, e);
    }
    s.push_str(GEXF_BETWEEN);
    let ids: HashSet<_> = events.iter().map(|e| e.id).collect();
    let mut n = 0u64;
    for e in events {
        if let Some(src) = e.source_id.filter(|s| ids.contains(s)) {
            gexf_edge(&mut s, n, src, e.id);
            n += 1;
        }
    }
    s.push_str(GEXF_TAIL);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use uuid::Uuid;

    fn sample() -> (ScanRecord, Vec<Event>) {
        let id = Uuid::new_v4();
        let rec = ScanRecord {
            id,
            name: "t".into(),
            target: "example.com".into(),
            target_kind: "domain".into(),
            status: crate::ScanStatus::Finished,
            modules: vec!["dns_resolve".into()],
            created: chrono::Utc::now(),
            started: None,
            ended: None,
            event_count: 2,
        };
        let root = Event::root(id, "example.com");
        let ip = Event::new(id, "IP_ADDRESS", "1.2.3,4", "dns_resolve", Some(&root));
        (rec, vec![root, ip])
    }

    #[tokio::test]
    async fn a_streamed_export_is_the_rendered_one() {
        let store = Store::open_for_tests().await.unwrap();
        let (mut rec, _) = sample();
        rec.event_count = 0;
        store.create_scan(&rec).await.unwrap();
        let all = EventFilter {
            with_root: true,
            ..Default::default()
        };
        let streamed = async |fmt: Format| {
            // Two events a page, so the export spans several pages.
            let (tx, mut rx) = mpsc::channel(64);
            pieces(&store, rec.id, fmt, 2, &tx).await.unwrap();
            drop(tx);
            let mut out = String::new();
            while let Some(piece) = rx.recv().await {
                out.push_str(&piece.unwrap());
            }
            out
        };
        let formats = [Format::Json, Format::Csv, Format::Gexf, Format::Sarif];
        // A scan with no events yet.
        let scan = store.get_scan(rec.id).await.unwrap().unwrap();
        for fmt in formats {
            assert_eq!(streamed(fmt).await, render(fmt, &scan, &[], &[]), "{fmt:?}");
        }
        let root = Event::root(rec.id, "example.com");
        let mut evs = vec![root.clone()];
        for i in 0..5 {
            let ip = format!("192.0.2.{i},<&>");
            evs.push(Event::new(
                rec.id,
                "IP_ADDRESS",
                ip,
                "dns_resolve",
                Some(&root),
            ));
        }
        store.insert_events(&evs).await.unwrap();
        let found = vec![Correlation {
            id: Uuid::new_v4(),
            scan_id: rec.id,
            rule_id: "open_cloud_bucket".into(),
            rule_name: "Open cloud bucket".into(),
            risk: "HIGH".into(),
            title: "bucket".into(),
            event_ids: vec![evs[1].id, evs[3].id],
        }];
        store.replace_correlations(rec.id, &found).await.unwrap();
        let scan = store.get_scan(rec.id).await.unwrap().unwrap();
        let stored = store.find_events(rec.id, &all, 100, 0).await.unwrap();
        assert_eq!(stored.len(), 6);
        for fmt in formats {
            assert_eq!(
                streamed(fmt).await,
                render(fmt, &scan, &stored, &found),
                "{fmt:?}"
            );
        }
        // And through the store, as the CLI and API read it.
        let whole = store.export(rec.id, Format::Json).await.unwrap();
        assert_eq!(whole, render(Format::Json, &scan, &stored, &found));
        assert!(store.export(Uuid::new_v4(), Format::Json).await.is_err());
    }

    #[test]
    fn csv_escapes_commas() {
        let (_, evs) = sample();
        let out = csv(&evs);
        assert!(out
            .lines()
            .next()
            .unwrap()
            .starts_with("generated,type,data"));
        assert!(out.contains("\"1.2.3,4\""), "comma in data must be quoted");
    }

    #[test]
    fn sarif_maps_findings_to_results() {
        let (rec, evs) = sample();
        let c = Correlation {
            id: Uuid::new_v4(),
            scan_id: rec.id,
            rule_id: "email_spoofing_risk".into(),
            rule_name: "Email spoofing possible".into(),
            risk: "HIGH".into(),
            title: "Email spoofing possible: example.com".into(),
            event_ids: vec![evs[1].id],
        };
        let out = render(Format::Sarif, &rec, &evs, &[c.clone(), c]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "8.0"
        );
        let r = &run["results"][0];
        assert_eq!(r["level"], "error");
        assert_eq!(r["ruleIndex"], 0);
        assert_eq!(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "spiderfootplus/example.com"
        );
        assert!(r["message"]["text"].as_str().unwrap().contains("1.2.3,4"));
        // The same finding twice has the same fingerprint.
        assert_eq!(
            run["results"][0]["partialFingerprints"],
            run["results"][1]["partialFingerprints"]
        );
        assert_eq!(Format::parse("SARIF"), Some(Format::Sarif));
    }

    #[test]
    fn gexf_is_wellformed_ish() {
        let (rec, evs) = sample();
        let out = gexf(&rec, &evs);
        assert!(out.contains("<gexf"));
        assert_eq!(out.matches("<node ").count(), 2);
        assert_eq!(out.matches("<edge ").count(), 1);
    }

    #[test]
    fn json_round_trips() {
        let (rec, evs) = sample();
        let out = render(Format::Json, &rec, &evs, &[]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["events"].as_array().unwrap().len(), 2);
    }
}
