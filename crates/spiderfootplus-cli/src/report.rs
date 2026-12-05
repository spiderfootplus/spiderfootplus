//! `spiderfootplus report` — a shareable summary of a stored scan. Pulls the numbers
//! back out of the store and renders a coloured terminal brief, a Markdown
//! document (`-o md`), JSON (`-o json`), or a self-contained interactive HTML
//! report (`-o html`) whose sections and every event-type group collapse into
//! dropdowns so a scan can be drilled into in full, offline, in a browser.

use anyhow::Context;
use colored::Colorize;
use spiderfootplus_core::{Correlation, ModuleHealth, Store};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::ui;

/// Everything the report draws from, gathered once.
pub struct Report {
    pub target: String,
    pub kind: String,
    pub status: String,
    pub created: String,
    pub duration: Option<String>,
    pub total_events: i64,
    pub counts: BTreeMap<String, i64>,
    pub findings: Vec<Correlation>,
    pub health: Vec<ModuleHealth>,
    pub hostnames: Vec<String>,
    pub open_ports: Vec<String>,
    pub emails: Vec<String>,
    /// Detected software ("nginx 1.18.0") with its support verdict when the
    /// release branch is out of support.
    pub software: Vec<(String, Option<String>)>,
    /// (address, registered network owner summary) per address.
    pub networks: Vec<(String, String)>,
    /// Every module the scan was asked to run, including ones that found nothing.
    pub modules: Vec<String>,
    /// How far the grade can be trusted, from the scan's own health record.
    pub confidence: Option<crate::confidence::Confidence>,
    /// `--skip` / `--only` the scan ran with.
    pub scope: spiderfootplus_core::Scope,
    /// Hosts and addresses left alone because they were out of scope (up to
    /// 50 names) and how many there were in total.
    pub not_scanned: (Vec<String>, usize),
}

/// Read back the scan's "out of scope, not scanned (N): a, b and K more" log line.
fn parse_not_scanned(msg: &str) -> Option<(Vec<String>, usize)> {
    let rest = msg.strip_prefix("out of scope, not scanned (")?;
    let (n, list) = rest.split_once("): ")?;
    let n: usize = n.parse().ok()?;
    let list = match list.rsplit_once(" and ") {
        Some((head, tail)) if tail.ends_with(" more") => head,
        _ => list,
    };
    Some((list.split(", ").map(str::to_string).collect(), n))
}

fn count(counts: &BTreeMap<String, i64>, t: &str) -> i64 {
    *counts.get(t).unwrap_or(&0)
}

pub async fn gather(store: &Store, scan_id: Uuid) -> anyhow::Result<Report> {
    let rec = store
        .get_scan(scan_id)
        .await?
        .with_context(|| format!("no scan {scan_id}"))?;
    let counts: BTreeMap<String, i64> = store.summary(scan_id).await?.into_iter().collect();
    let findings = store.correlations(scan_id).await?;
    let health = store.module_health(scan_id).await?;

    let dedup = |evs: Vec<spiderfootplus_core::Event>| -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        for e in evs {
            seen.insert(e.data);
        }
        seen.into_iter().collect()
    };
    let hostnames = dedup(
        store
            .events(scan_id, Some("INTERNET_NAME"), 5000, 0)
            .await?,
    );
    let open_ports = dedup(
        store
            .events(scan_id, Some("TCP_PORT_OPEN"), 5000, 0)
            .await?,
    );
    let emails = dedup(store.events(scan_id, Some("EMAILADDR"), 500, 0).await?);
    // Network owner per address: NETBLOCK_WHOIS events hang off the address.
    let addr_by_id: std::collections::HashMap<Uuid, String> = {
        let mut m = std::collections::HashMap::new();
        for t in ["IP_ADDRESS", "IPV6_ADDRESS"] {
            for e in store.events(scan_id, Some(t), 5000, 0).await? {
                m.insert(e.id, e.data);
            }
        }
        m
    };
    let mut networks: Vec<(String, String)> = store
        .events(scan_id, Some("NETBLOCK_WHOIS"), 5000, 0)
        .await?
        .into_iter()
        .filter_map(|e| {
            let ip = addr_by_id.get(&e.source_id?)?.clone();
            Some((ip, e.data))
        })
        .collect();
    // Numeric address order (so 69.x comes before 104.x), IPv4 first.
    networks.sort_by_key(|(ip, s)| (ip.parse::<std::net::IpAddr>().ok(), ip.clone(), s.clone()));
    networks.dedup();
    let eol: BTreeMap<String, String> = store
        .events(scan_id, Some("SOFTWARE_END_OF_LIFE"), 2000, 0)
        .await?
        .into_iter()
        .filter_map(|e| {
            e.data
                .split_once(": ")
                .map(|(l, v)| (l.to_string(), v.to_string()))
        })
        .collect();
    let mut software: Vec<(String, Option<String>)> = dedup(
        store
            .events(scan_id, Some("SOFTWARE_USED"), 5000, 0)
            .await?,
    )
    .into_iter()
    .map(|l| {
        let v = eol.get(&l).cloned();
        (l, v)
    })
    .collect();
    // Unsupported first, then alphabetical.
    software.sort_by_key(|(l, v)| (v.is_none(), l.to_lowercase()));

    let duration = match (rec.started, rec.ended) {
        (Some(s), Some(e)) => {
            let secs = (e - s).num_seconds().max(0);
            Some(format!("{}m {}s", secs / 60, secs % 60))
        }
        _ => None,
    };

    let saved = store
        .scan_config(scan_id, "scope")
        .await
        .unwrap_or_default();
    let split = |k: &str| -> Vec<String> {
        saved
            .get(k)
            .map(|v| {
                v.split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let scope = spiderfootplus_core::Scope {
        skip: split("skip"),
        only: split("only"),
    };
    let not_scanned = store
        .logs(scan_id, 500)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.module == "spiderfootplus")
        .find_map(|l| parse_not_scanned(&l.message))
        .unwrap_or_default();

    Ok(Report {
        target: rec.target,
        kind: rec.target_kind,
        status: format!("{:?}", rec.status).to_uppercase(),
        created: rec.created.to_rfc3339(),
        duration,
        total_events: rec.event_count,
        counts,
        findings,
        health,
        hostnames,
        open_ports,
        emails,
        software,
        networks,
        modules: rec.modules.clone(),
        confidence: crate::confidence::for_scan(store, scan_id).await.ok(),
        scope,
        not_scanned,
    })
}

/// "Cloudflare, Inc. · United States · 104.16.0.0/13" from a NETBLOCK_WHOIS summary.
fn owner_line(summary: &str) -> String {
    let o = spiderfootplus_modules::ip_owner::Owner::from_summary(summary);
    o.org
        .into_iter()
        .chain(o.country)
        .chain(o.ranges.into_iter().next())
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(crate) fn risk_rank(r: &str) -> u8 {
    match r.to_ascii_uppercase().as_str() {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

impl Report {
    pub(crate) fn surface(&self) -> Vec<(&'static str, i64)> {
        let c = &self.counts;
        vec![
            ("Hostnames", count(c, "INTERNET_NAME")),
            (
                "IP addresses",
                count(c, "IP_ADDRESS") + count(c, "IPV6_ADDRESS"),
            ),
            ("Open ports", count(c, "TCP_PORT_OPEN")),
            ("TLS certificates", count(c, "SSL_CERTIFICATE_ISSUED")),
            ("URLs", count(c, "LINKED_URL_INTERNAL")),
            ("Email addresses", count(c, "EMAILADDR")),
            (
                "Missing security headers",
                count(c, "SECURITY_HEADER_MISSING"),
            ),
            ("Technologies", count(c, "SOFTWARE_USED")),
            ("Unsupported versions", count(c, "SOFTWARE_END_OF_LIFE")),
        ]
    }

    /// "3: a, b, c" or "60: a, b, … and 10 more".
    pub(crate) fn not_scanned_line(&self) -> String {
        let (names, total) = (&self.not_scanned.0, self.not_scanned.1);
        let more = total.saturating_sub(names.len());
        let mut s = format!("{total}: {}", names.join(", "));
        if more > 0 {
            s.push_str(&format!(" and {more} more"));
        }
        s
    }

    fn risk_tally(&self) -> BTreeMap<u8, usize> {
        let mut m: BTreeMap<u8, usize> = BTreeMap::new();
        for f in &self.findings {
            *m.entry(risk_rank(&f.risk)).or_insert(0) += 1;
        }
        m
    }

    /// Machine-readable JSON for piping into other tools.
    pub fn json(&self) -> String {
        let surface: serde_json::Map<String, serde_json::Value> = self
            .surface()
            .into_iter()
            .map(|(k, v)| (k.to_string(), serde_json::json!(v)))
            .collect();
        let findings: Vec<_> = self
            .findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "risk": f.risk,
                    "title": f.title,
                    "rule_id": f.rule_id,
                    "events": f.event_ids.len(),
                })
            })
            .collect();
        let health: Vec<_> = self
            .health
            .iter()
            .map(|h| {
                serde_json::json!({
                    "module": h.module,
                    "events": h.events,
                    "errors": h.errors,
                    "skipped": h.skipped,
                    "handled": h.handled,
                    "busy_ms": h.busy_ms,
                })
            })
            .collect();
        let (grade, score) = ui::grade_for(&self.findings);
        let v = serde_json::json!({
            "target": self.target,
            "kind": self.kind,
            "status": self.status,
            "created": self.created,
            "duration": self.duration,
            "total_events": self.total_events,
            "posture": {
                "grade": grade.to_string(),
                "score": score.round() as i64,
                "confidence": self.confidence.as_ref().map(|c| serde_json::json!({
                    "level": c.level.word(),
                    "reasons": c.reasons,
                })),
            },
            "attack_surface": surface,
            "findings": findings,
            "hostnames": self.hostnames,
            "open_ports": self.open_ports,
            "emails": self.emails,
            "software": self.software.iter().map(|(l, v)| serde_json::json!({
                "name": l,
                "unsupported": v,
            })).collect::<Vec<_>>(),
            "networks": self.networks.iter().map(|(ip, s)| {
                let o = spiderfootplus_modules::ip_owner::Owner::from_summary(s);
                serde_json::json!({
                    "address": ip,
                    "owner": o.org,
                    "network": o.network,
                    "country": o.country,
                    "ranges": o.ranges,
                })
            }).collect::<Vec<_>>(),
            "module_health": health,
            "scope": {
                "skip": self.scope.skip,
                "only": self.scope.only,
                "not_scanned": self.not_scanned.0,
                "not_scanned_total": self.not_scanned.1,
            },
        });
        serde_json::to_string_pretty(&v).unwrap_or_default()
    }

    /// Markdown document.
    pub fn markdown(&self) -> String {
        let mut o = String::new();
        o.push_str(&format!("# Recon report — {}\n\n", self.target));
        o.push_str(&format!(
            "- Target: `{}` ({})\n- Status: {}\n- Started: {}\n",
            self.target, self.kind, self.status, self.created
        ));
        if let Some(d) = &self.duration {
            o.push_str(&format!("- Duration: {d}\n"));
        }
        o.push_str(&format!("- Events collected: {}\n", self.total_events));
        if !self.scope.skip.is_empty() {
            o.push_str(&format!("- Skipped: {}\n", self.scope.skip.join(", ")));
        }
        if !self.scope.only.is_empty() {
            o.push_str(&format!("- Limited to: {}\n", self.scope.only.join(", ")));
        }
        if self.not_scanned.1 > 0 {
            o.push_str(&format!(
                "- Not scanned (out of scope): {}\n",
                self.not_scanned_line()
            ));
        }
        o.push('\n');

        o.push_str("## Attack surface\n\n| Asset | Count |\n| --- | ---: |\n");
        for (label, n) in self.surface() {
            o.push_str(&format!("| {label} | {n} |\n"));
        }
        o.push('\n');

        let (grade, score) = ui::grade_for(&self.findings);
        o.push_str(&format!(
            "## Posture\n\n**Grade {} ({:.0}/100)**\n\n",
            grade, score
        ));
        if let Some(c) = &self.confidence {
            o.push_str(&format!("Confidence: **{}**\n\n", c.summary()));
        }

        o.push_str("## Findings\n\n");
        if self.findings.is_empty() {
            o.push_str("_No correlation findings._\n\n");
        } else {
            let names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
            for (rank, n) in self.risk_tally() {
                o.push_str(&format!("- **{}**: {}\n", names[rank as usize], n));
            }
            o.push('\n');
            let mut sorted = self.findings.clone();
            sorted.sort_by_key(|f| risk_rank(&f.risk));
            for f in &sorted {
                o.push_str(&format!(
                    "- `{}` **{}** — {} ({} event(s))\n",
                    f.risk,
                    f.title,
                    f.rule_id,
                    f.event_ids.len()
                ));
            }
            o.push('\n');
        }

        if !self.open_ports.is_empty() {
            o.push_str(&format!("## Open ports ({})\n\n", self.open_ports.len()));
            for p in self.open_ports.iter().take(100) {
                o.push_str(&format!("- {p}\n"));
            }
            o.push('\n');
        }
        if !self.hostnames.is_empty() {
            o.push_str(&format!("## Hostnames ({})\n\n", self.hostnames.len()));
            for h in self.hostnames.iter().take(200) {
                o.push_str(&format!("- {h}\n"));
            }
            o.push('\n');
        }
        if !self.software.is_empty() {
            o.push_str(&format!("## Software ({})\n\n", self.software.len()));
            for (l, v) in &self.software {
                match v {
                    Some(v) => o.push_str(&format!("- {l} — **unsupported:** {v}\n")),
                    None => o.push_str(&format!("- {l}\n")),
                }
            }
            o.push('\n');
        }
        if !self.networks.is_empty() {
            o.push_str(&format!("## Networks ({})\n\n", self.networks.len()));
            for (ip, s) in &self.networks {
                o.push_str(&format!("- {ip} — {}\n", owner_line(s)));
            }
            o.push('\n');
        }
        if !self.emails.is_empty() {
            o.push_str(&format!("## Email addresses ({})\n\n", self.emails.len()));
            for e in &self.emails {
                o.push_str(&format!("- {e}\n"));
            }
            o.push('\n');
        }

        o.push_str("## Module health\n\n| Module | Events | Errors | Status |\n| --- | ---: | ---: | --- |\n");
        for h in &self.health {
            let st = if h.skipped {
                "skipped"
            } else if h.errors > 0 {
                "errors"
            } else {
                "ok"
            };
            o.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                h.module, h.events, h.errors, st
            ));
        }
        o
    }

    /// Coloured terminal brief (to stdout).
    pub fn print_text(&self) {
        let rule = ui::rule();
        println!("{}", format!("recon report — {}", self.target).bold());
        println!("{rule}");
        println!(
            "{}{} ({})",
            ui::key("target"),
            self.target.bold(),
            self.kind
        );
        println!("{}{}", ui::key("status"), self.status);
        println!("{}{}", ui::key("started"), self.created);
        if let Some(d) = &self.duration {
            println!("{}{}", ui::key("duration"), d);
        }
        println!("{}{}", ui::key("events"), self.total_events);
        if !self.scope.skip.is_empty() {
            println!("{}{}", ui::key("skip"), ui::short_list(&self.scope.skip, 8));
        }
        if !self.scope.only.is_empty() {
            println!("{}{}", ui::key("only"), ui::short_list(&self.scope.only, 8));
        }
        if self.not_scanned.1 > 0 {
            println!("{}{}", ui::key("not scanned"), self.not_scanned_line());
        }

        println!("\n{}", "ATTACK SURFACE".bold());
        for (label, n) in self.surface() {
            if n > 0 {
                println!("  {:>5}  {}", n.to_string().bold(), label);
            }
        }

        let names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
        if self.findings.is_empty() {
            println!("\n{}  {}", "FINDINGS".bold(), "none".bright_black());
        } else {
            let tally = self.risk_tally();
            let line: Vec<String> = tally
                .iter()
                .map(|(r, n)| {
                    format!("{} {}", n, names[*r as usize])
                        .color(ui::sev_color(names[*r as usize]))
                        .to_string()
                })
                .collect();
            println!("\n{}  {}", "FINDINGS".bold(), line.join("  ·  "));
            let mut sorted = self.findings.clone();
            sorted.sort_by_key(|f| risk_rank(&f.risk));
            let rw = sorted.iter().map(|c| c.risk.len()).max().unwrap_or(6);
            for f in &sorted {
                let n = f.event_ids.len();
                let evs = if n == 1 { "event" } else { "events" };
                println!(
                    "  {} {:<rw$}  {}  {}",
                    "●".color(ui::sev_color(&f.risk)),
                    f.risk.color(ui::sev_color(&f.risk)).bold(),
                    f.title,
                    format!("{n} {evs} · {}", f.rule_id).bright_black(),
                );
            }
        }

        // Posture scorecard.
        let (grade, score) = ui::grade_for(&self.findings);
        let gcol = ui::sev_color(match grade {
            'A' | 'B' => "LOW",
            'C' => "MEDIUM",
            'D' => "HIGH",
            _ => "CRITICAL",
        });
        let cells = 20usize;
        let filled = ((score / 100.0) * cells as f64).round() as usize;
        println!(
            "\n{}  {}  {}",
            "POSTURE".bold(),
            format!("grade {grade}").color(gcol).bold(),
            format!("{score:.0}/100").bright_black()
        );
        println!(
            "  {}{}",
            "█".repeat(filled).color(gcol),
            "░".repeat(cells - filled).bright_black()
        );
        if let Some(c) = &self.confidence {
            println!("  {}", format!("confidence {}", c.summary()).bright_black());
        }

        if !self.open_ports.is_empty() {
            println!("\n{} {}", "OPEN PORTS".bold(), self.open_ports.len());
            for p in self.open_ports.iter().take(40) {
                println!("  {}", p);
            }
            if self.open_ports.len() > 40 {
                println!(
                    "  {}",
                    format!("… {} more", self.open_ports.len() - 40).bright_black()
                );
            }
        }
        if !self.hostnames.is_empty() {
            println!("\n{} {}", "HOSTNAMES".bold(), self.hostnames.len());
            for h in self.hostnames.iter().take(40) {
                println!("  {}", h.cyan());
            }
            if self.hostnames.len() > 40 {
                println!(
                    "  {}",
                    format!("… {} more", self.hostnames.len() - 40).bright_black()
                );
            }
        }
        if !self.software.is_empty() {
            println!("\n{} {}", "SOFTWARE".bold(), self.software.len());
            let w = self
                .software
                .iter()
                .map(|(l, _)| l.chars().count())
                .max()
                .unwrap_or(0)
                .min(40);
            for (l, v) in self.software.iter().take(60) {
                match v {
                    Some(v) => println!("  {:<w$}  {}", l.yellow(), v.red()),
                    None => println!("  {l}"),
                }
            }
        }
        if !self.networks.is_empty() {
            println!("\n{} {}", "NETWORKS".bold(), self.networks.len());
            let w = self
                .networks
                .iter()
                .map(|(ip, _)| ip.len())
                .max()
                .unwrap_or(0);
            for (ip, s) in &self.networks {
                println!("  {:<w$}  {}", ip.cyan(), owner_line(s));
            }
        }
        if !self.emails.is_empty() {
            println!("\n{} {}", "EMAILS".bold(), self.emails.len());
            for e in &self.emails {
                println!("  {}", e);
            }
        }
        ui::modules_health(&self.health, true);
    }

    /// A one-screen summary: grade, the headline surface counts and the top
    /// findings. Meant to be read at a glance or pasted into a chat or ticket.
    pub fn print_brief(&self) {
        use colored::Colorize;
        let (grade, score) = ui::grade_for(&self.findings);
        let gcol = ui::sev_color(match grade {
            'A' | 'B' => "LOW",
            'C' => "MEDIUM",
            'D' => "HIGH",
            _ => "CRITICAL",
        });
        println!(
            "{}  {}  {}",
            format!("BRIEF — {}", self.target).bold(),
            format!("grade {grade}").color(gcol).bold(),
            format!("{score:.0}/100").bright_black(),
        );
        let cells = 20usize;
        let filled = ((score / 100.0) * cells as f64).round() as usize;
        let conf = self
            .confidence
            .as_ref()
            .map(|c| format!("confidence {}", c.summary()))
            .unwrap_or_default();
        println!(
            "  {}{}  {}",
            "█".repeat(filled).color(gcol),
            "░".repeat(cells - filled).bright_black(),
            conf.bright_black(),
        );

        // Headline surface counts, only the ones that are non-zero.
        let s = [
            (self.hostnames.len() as i64, "hosts"),
            (self.open_ports.len() as i64, "ports"),
            (self.software.len() as i64, "software"),
            (count(&self.counts, "LINKED_URL_INTERNAL"), "URLs"),
            (count(&self.counts, "URL_FORM"), "forms"),
            (count(&self.counts, "URL_PARAMETER"), "params"),
            (self.emails.len() as i64, "emails"),
        ];
        let line: Vec<String> = s
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, l)| format!("{n} {l}"))
            .collect();
        if !line.is_empty() {
            println!("  {}", line.join(" · ").bright_black());
        }
        if self.not_scanned.1 > 0 {
            println!(
                "  {}",
                format!("{} out of scope, not scanned", self.not_scanned.1).bright_black()
            );
        }

        // Findings: the tally, then the most severe few.
        let names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
        if self.findings.is_empty() {
            println!("\n  {}", "no findings".bright_black());
            return;
        }
        let tally = self.risk_tally();
        let tline: Vec<String> = tally
            .iter()
            .map(|(r, n)| {
                format!("{} {}", n, names[*r as usize])
                    .color(ui::sev_color(names[*r as usize]))
                    .to_string()
            })
            .collect();
        println!("\n  {}", tline.join("  ·  "));
        let mut sorted = self.findings.clone();
        sorted.sort_by_key(|f| risk_rank(&f.risk));
        let show = 5.min(sorted.len());
        let rw = sorted[..show]
            .iter()
            .map(|c| c.risk.len())
            .max()
            .unwrap_or(6);
        for f in &sorted[..show] {
            println!(
                "  {} {:<rw$}  {}",
                "●".color(ui::sev_color(&f.risk)),
                f.risk.color(ui::sev_color(&f.risk)).bold(),
                f.title,
            );
        }
        if sorted.len() > show {
            println!(
                "  {}",
                format!("+{} more — see the full report", sorted.len() - show).bright_black()
            );
        }
    }
}

/// Build the interactive HTML report for a stored scan.
pub async fn html(store: &Store, scan_id: Uuid) -> anyhow::Result<String> {
    let rep = gather(store, scan_id).await?;
    let events = store.events(scan_id, None, 200_000, 0).await?;
    let rules: std::collections::HashMap<String, crate::report_html::RuleInfo> =
        spiderfootplus_core::correlation::bundled_rules()
            .into_iter()
            .map(|r| {
                (
                    r.id.clone(),
                    crate::report_html::RuleInfo {
                        name: r.meta.name,
                        description: r.meta.description,
                    },
                )
            })
            .collect();
    // Number this scan among the target's scans, oldest first: the third scan
    // of osintverse.com is engagement OSI-03.
    let mut same: Vec<_> = store
        .list_scans()
        .await?
        .into_iter()
        .filter(|s| s.target.eq_ignore_ascii_case(&rep.target))
        .collect();
    same.sort_by_key(|s| s.created);
    let number = same
        .iter()
        .position(|s| s.id == scan_id)
        .map(|i| i + 1)
        .unwrap_or(1);
    let eng = crate::report_html::Engagement {
        code: crate::report_html::Engagement::code_for(&rep.target),
        number,
    };
    Ok(crate::report_html::render(
        &rep, &events, &rules, scan_id, &eng,
    ))
}

#[cfg(test)]
mod scope_tests {
    use super::parse_not_scanned;

    #[test]
    fn reads_back_the_not_scanned_log_line() {
        assert_eq!(
            parse_not_scanned("out of scope, not scanned (2): 127.0.0.5, shop.example.com"),
            Some((vec!["127.0.0.5".into(), "shop.example.com".into()], 2))
        );
        assert_eq!(
            parse_not_scanned(
                "out of scope, not scanned (60): a.example.com, b.example.com and 58 more"
            ),
            Some((vec!["a.example.com".into(), "b.example.com".into()], 60))
        );
        assert_eq!(parse_not_scanned("3 modules active"), None);
    }
}
