//! Scan exports: JSON, CSV, GEXF (graph) and SARIF (findings, for code scanning).
//!
//! These take the scan record, its events and its correlations and render a
//! single string. The store has a helper that gathers all three and calls in
//! here, so the CLI and API share one implementation.

use crate::correlation::Correlation;
use crate::event::Event;
use crate::store::ScanRecord;
use serde::Serialize;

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

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv(events: &[Event]) -> String {
    let mut out = String::from(
        "generated,type,data,module,source_module,confidence,visibility,risk,on_target\n",
    );
    let by_id: std::collections::HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    for e in events {
        let src = e
            .source_id
            .and_then(|s| by_id.get(&s))
            .map(|s| s.module.as_str())
            .unwrap_or("");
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
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// GEXF 1.3 directed graph: one node per event, edges from source to child.
fn gexf(scan: &ScanRecord, events: &[Event]) -> String {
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
    for e in events {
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
    s.push_str("</nodes>\n<edges>\n");
    let ids: std::collections::HashSet<_> = events.iter().map(|e| e.id).collect();
    let mut n = 0u64;
    for e in events {
        if let Some(src) = e.source_id {
            if ids.contains(&src) {
                s.push_str(&format!(
                    "<edge id=\"{n}\" source=\"{src}\" target=\"{}\"/>\n",
                    e.id
                ));
                n += 1;
            }
        }
    }
    s.push_str("</edges>\n</graph>\n</gexf>\n");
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
