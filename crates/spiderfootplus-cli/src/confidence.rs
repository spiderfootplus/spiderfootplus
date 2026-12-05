//! How much a scan's grade can be trusted.
//!
//! A grade only describes what the scan managed to see. If a module failed
//! (an API rate-limited us, a lookup timed out) or the scan was stopped early,
//! a clean result may just mean missing data. This module turns the scan's
//! own health record into a confidence level with plain reasons, so the grade
//! is never shown without that context.

use spiderfootplus_core::{ModuleHealth, Store};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Low,
    Medium,
    High,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self {
            Level::High => "high",
            Level::Medium => "medium",
            Level::Low => "low",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Confidence {
    pub level: Level,
    pub reasons: Vec<String>,
}

impl Confidence {
    /// One line for terminals and reports: "medium — only 18 events …".
    pub fn summary(&self) -> String {
        if self.reasons.is_empty() {
            format!("{} — every module completed", self.level.word())
        } else {
            format!("{} — {}", self.level.word(), self.reasons.join("; "))
        }
    }
}

/// Modules that look at the same data from different providers. If one
/// fails while another in its group worked, that view was still covered.
const REDUNDANT: &[(&str, &[&str])] = &[("certificate logs", &["crtsh", "certspotter"])];

/// Modules whose data enriches a scan rather than defining its core picture.
/// If one fails, the live attack surface (hosts, ports, certificates, headers,
/// crawl) is still mapped, so the grade is only softened to medium, not low.
const ENRICHMENT: &[&str] = &[
    "archive_urls",
    "tech_detect",     // technology fingerprinting — supplementary to the map
    "cms_detect",      // external tech/CMS enrichment
    "code_host_recon", // username → code-host footprint, supplementary
    "js_endpoints",    // widens the map; its absence doesn't invalidate the core
];

/// Security checks that only speak up when something is wrong. One of these
/// running and finding nothing is a *clean result*, not missing coverage, so its
/// silence must never read as low confidence or get listed as a gap.
const CLEAN_WHEN_SILENT: &[&str] = &[
    "secret_scan",
    "cors_check",
    "takeover_check",
    "template_scan",
    "security_headers",
    "reputation",
    // Has nothing to do unless a username turns up — silence on a domain scan is
    // expected, not a coverage gap.
    "code_host_recon",
];

/// Fewer events than this and the picture is thin, whatever the grade says.
const THIN: i64 = 25;

/// Assess from the facts a scan leaves behind. `modules_run` is what the scan
/// was asked to run; `errors` maps a module to its first error message.
pub fn assess(
    status: &str,
    events: i64,
    modules_run: &[String],
    health: &[ModuleHealth],
    errors: &BTreeMap<String, String>,
) -> Confidence {
    let mut level = Level::High;
    let mut reasons = Vec::new();
    let mut lower = |to: Level| {
        if to < level {
            level = to;
        }
    };

    let st = status.to_ascii_uppercase();
    if matches!(
        st.as_str(),
        "ABORTED" | "FAILED" | "STOPPING" | "RUNNING" | "PAUSED"
    ) {
        lower(Level::Low);
        reasons.push(match st.as_str() {
            "FAILED" => "the scan failed before it finished".to_string(),
            "RUNNING" | "PAUSED" => "the scan has not finished yet".to_string(),
            _ => "the scan was stopped before it finished".to_string(),
        });
    }

    let failed: Vec<&ModuleHealth> = health.iter().filter(|h| h.errors > 0).collect();
    for h in failed {
        let why = errors
            .get(&h.module)
            .map(|m| format!(" ({})", clean(m)))
            .unwrap_or_default();
        // A failure is softened when a sibling source covered the same view.
        let cover = REDUNDANT.iter().find_map(|(what, group)| {
            if !group.contains(&h.module.as_str()) {
                return None;
            }
            health
                .iter()
                .find(|o| {
                    o.module != h.module
                        && group.contains(&o.module.as_str())
                        && o.errors == 0
                        && o.events > 0
                })
                .map(|o| (*what, o.module.as_str()))
        });
        match cover {
            Some((what, by)) => {
                lower(Level::Medium);
                reasons.push(format!(
                    "{} failed{why}, {what} still covered by {by}",
                    h.module
                ));
            }
            None if ENRICHMENT.contains(&h.module.as_str()) => {
                lower(Level::Medium);
                reasons.push(format!(
                    "{} failed{why}; it adds supplementary data, so the core scan still stands",
                    h.module
                ));
            }
            None => {
                lower(Level::Low);
                reasons.push(format!("{} failed{why}", h.module));
            }
        }
    }

    // Modules that ran but produced nothing and logged nothing. Some of these
    // are normal (no archive history for a new site), so they only lower the
    // level to medium when data is otherwise thin.
    // A module that handled events but emitted nothing still has a health row
    // (its timings), so look for output, errors or a skip, not just a row.
    let seen: std::collections::BTreeSet<&str> = health
        .iter()
        .filter(|h| h.events > 0 || h.errors > 0 || h.skipped)
        .map(|h| h.module.as_str())
        .collect();
    let silent: Vec<&str> = modules_run
        .iter()
        .map(String::as_str)
        .filter(|m| !seen.contains(m))
        // A security check that found nothing is a clean result, not a gap.
        .filter(|m| !CLEAN_WHEN_SILENT.contains(m))
        .collect();

    if events < THIN {
        lower(Level::Medium);
        reasons.push(format!(
            "only {events} events were collected, so coverage is thin"
        ));
    }
    // A few quiet modules are normal; a quarter or more of the scan coming
    // back empty usually means checks never got their input, whatever the
    // event total says (a large sitemap can inflate it on its own).
    if !silent.is_empty() && !modules_run.is_empty() && silent.len() * 4 >= modules_run.len() {
        lower(Level::Medium);
    }
    if !silent.is_empty() && level < Level::High {
        reasons.push(format!("no results from {}", silent.join(", ")));
    }

    Confidence { level, reasons }
}

/// Assess a stored scan.
pub async fn for_scan(store: &Store, scan_id: Uuid) -> anyhow::Result<Confidence> {
    let rec = store.get_scan(scan_id).await?;
    let health = store.module_health(scan_id).await?;
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    // logs come newest first; keep the earliest error per module
    for l in store.logs(scan_id, 2000).await?.into_iter().rev() {
        if l.level == "ERROR" {
            errors.entry(l.module).or_insert(l.message);
        }
    }
    let (status, events, modules) = match &rec {
        Some(r) => (format!("{:?}", r.status), r.event_count, r.modules.clone()),
        None => ("Finished".to_string(), 0, Vec::new()),
    };
    Ok(assess(&status, events, &modules, &health, &errors))
}

/// Trim a stored error down to its useful tail: "DOMAIN_NAME on x: crt.sh
/// lookup failed: HTTP 429" → "crt.sh lookup failed: HTTP 429".
fn clean(msg: &str) -> String {
    let tail = msg.split_once(": ").map(|(_, t)| t).unwrap_or(msg);
    let flat = tail.replace('\n', " ");
    if flat.chars().count() > 90 {
        let mut s: String = flat.chars().take(89).collect();
        s.push('…');
        s
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mh(m: &str, events: i64, errors: i64) -> ModuleHealth {
        ModuleHealth {
            module: m.into(),
            events,
            errors,
            skipped: false,
            ..Default::default()
        }
    }

    #[test]
    fn clean_full_scan_is_high() {
        let c = assess(
            "Finished",
            500,
            &["http_probe".into()],
            &[mh("http_probe", 500, 0)],
            &BTreeMap::new(),
        );
        assert_eq!(c.level, Level::High);
        assert!(c.reasons.is_empty());
    }

    #[test]
    fn a_failed_module_makes_it_low_and_says_why() {
        let mut errs = BTreeMap::new();
        errs.insert(
            "whois".to_string(),
            "DOMAIN_NAME on osintverse.com: RDAP returned HTTP 429".to_string(),
        );
        let c = assess(
            "Finished",
            500,
            &[],
            &[mh("whois", 0, 1), mh("http_probe", 40, 0)],
            &errs,
        );
        assert_eq!(c.level, Level::Low);
        assert_eq!(c.reasons, vec!["whois failed (RDAP returned HTTP 429)"]);
    }

    #[test]
    fn enrichment_failure_softens_to_medium_not_low() {
        // tech_detect is enrichment: one host timing out must not drop a
        // complete core scan all the way to low confidence.
        let mut errs = BTreeMap::new();
        errs.insert(
            "tech_detect".to_string(),
            "LINKED_URL_INTERNAL on x: error sending request for url".to_string(),
        );
        let c = assess(
            "Finished",
            900,
            &["http_probe".into(), "tech_detect".into()],
            &[mh("http_probe", 800, 0), mh("tech_detect", 4, 1)],
            &errs,
        );
        assert_eq!(c.level, Level::Medium);
        assert!(c.summary().contains("supplementary"));
    }

    #[test]
    fn clean_security_checks_do_not_lower_confidence() {
        // secret_scan/cors_check/takeover_check found nothing — that's a clean
        // result. They must not appear as "no results" nor drop the grade.
        let c = assess(
            "Finished",
            900,
            &[
                "http_probe".into(),
                "secret_scan".into(),
                "cors_check".into(),
                "takeover_check".into(),
            ],
            &[mh("http_probe", 900, 0)],
            &BTreeMap::new(),
        );
        assert_eq!(c.level, Level::High);
        assert!(c.reasons.is_empty());
        assert!(!c.summary().contains("no results"));
    }

    #[test]
    fn a_module_that_ran_but_emitted_nothing_is_still_silent() {
        let quiet = ModuleHealth {
            module: "crtsh".into(),
            handled: 3,
            busy_ms: 40,
            ..Default::default()
        };
        let c = assess(
            "Finished",
            18,
            &["crtsh".into(), "http_probe".into()],
            &[mh("http_probe", 18, 0), quiet],
            &BTreeMap::new(),
        );
        assert!(c.summary().contains("no results from crtsh"));
    }

    #[test]
    fn thin_data_is_medium_and_names_silent_modules() {
        let c = assess(
            "Finished",
            18,
            &["crtsh".into(), "http_probe".into()],
            &[mh("http_probe", 18, 0)],
            &BTreeMap::new(),
        );
        assert_eq!(c.level, Level::Medium);
        assert!(c.summary().contains("only 18 events"));
        assert!(c.summary().contains("no results from crtsh"));
    }

    fn run13() -> Vec<String> {
        [
            "archive_urls",
            "crtsh",
            "dns_brute",
            "dns_records",
            "dns_resolve",
            "http_probe",
            "port_scan",
            "security_headers",
            "tech_detect",
            "template_scan",
            "tls_cert",
            "well_known",
            "whois",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    /// The 17 Oct osintverse.com scan: 354 events (mostly sitemap URLs), one
    /// failed module and four that never produced anything.
    #[test]
    fn silent_modules_are_named_even_when_events_are_plentiful() {
        let mut errs = BTreeMap::new();
        errs.insert(
            "crtsh".to_string(),
            "x: crt.sh lookup failed: HTTP 502".to_string(),
        );
        let health = vec![
            mh("crtsh", 0, 1),
            mh("dns_resolve", 1, 0),
            mh("http_probe", 5, 0),
            mh("port_scan", 3, 0),
            mh("security_headers", 6, 0),
            mh("tech_detect", 2, 0),
            mh("template_scan", 1, 0),
            mh("tls_cert", 3, 0),
            mh("well_known", 331, 0),
        ];
        let c = assess("Finished", 354, &run13(), &health, &errs);
        assert_eq!(c.level, Level::Low);
        let s = c.summary();
        assert!(s.contains("crtsh failed"), "{s}");
        assert!(
            s.contains("no results from archive_urls, dns_brute, dns_records, whois"),
            "{s}"
        );

        // Same scan without the failure is still not "high": 4 of 13 silent.
        let ok: Vec<ModuleHealth> = health
            .into_iter()
            .filter(|h| h.module != "crtsh")
            .chain([mh("crtsh", 9, 0)])
            .collect();
        let c = assess("Finished", 363, &run13(), &ok, &BTreeMap::new());
        assert_eq!(c.level, Level::Medium);
    }

    #[test]
    fn a_couple_of_quiet_modules_on_a_rich_scan_stay_high() {
        let health: Vec<ModuleHealth> = run13()
            .iter()
            .filter(|m| *m != "archive_urls" && *m != "dns_brute")
            .map(|m| mh(m, 20, 0))
            .collect();
        let c = assess("Finished", 220, &run13(), &health, &BTreeMap::new());
        assert_eq!(c.level, Level::High);
        assert!(c.reasons.is_empty());
    }

    #[test]
    fn a_failed_source_covered_by_its_sibling_is_only_medium() {
        let mut errs = BTreeMap::new();
        errs.insert(
            "crtsh".to_string(),
            "x: crt.sh lookup failed: HTTP 502".to_string(),
        );
        let run: Vec<String> = vec!["crtsh".into(), "certspotter".into(), "http_probe".into()];
        let ok = [
            mh("crtsh", 0, 1),
            mh("certspotter", 12, 0),
            mh("http_probe", 40, 0),
        ];
        let c = assess("Finished", 300, &run, &ok, &errs);
        assert_eq!(c.level, Level::Medium);
        assert!(
            c.summary()
                .contains("certificate logs still covered by certspotter"),
            "{}",
            c.summary()
        );

        // Both down: the certificate-log view is gone, so low.
        let both = [
            mh("crtsh", 0, 1),
            mh("certspotter", 0, 1),
            mh("http_probe", 40, 0),
        ];
        let c = assess("Finished", 300, &run, &both, &errs);
        assert_eq!(c.level, Level::Low);
    }

    #[test]
    fn a_failed_enrichment_module_is_only_medium() {
        let mut errs = BTreeMap::new();
        errs.insert(
            "archive_urls".to_string(),
            "DOMAIN_NAME on osintverse.com: no web archive returned results".to_string(),
        );
        let run: Vec<String> = vec![
            "archive_urls".into(),
            "http_probe".into(),
            "certspotter".into(),
        ];
        let health = [
            mh("archive_urls", 0, 1),
            mh("http_probe", 40, 0),
            mh("certspotter", 9, 0),
        ];
        let c = assess("Finished", 300, &run, &health, &errs);
        assert_eq!(c.level, Level::Medium, "{}", c.summary());
        assert!(
            c.summary().contains("archive_urls failed"),
            "{}",
            c.summary()
        );
        assert!(
            c.summary().contains("core scan still stands"),
            "{}",
            c.summary()
        );
    }

    #[test]
    fn stopped_scan_is_low() {
        let c = assess("Aborted", 900, &[], &[], &BTreeMap::new());
        assert_eq!(c.level, Level::Low);
    }
}
