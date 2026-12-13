//! Certificate-transparency intelligence. Every TLS certificate a public CA issues is
//! logged, forever, in public CT logs — and attackers mine those logs as a free map of
//! an organization's internal estate. This module reads the same logs for the defender
//! and extracts the signal, not just the host list:
//!
//!  1. **Internal / sensitive hostname disclosure** — a cert for `vpn.`, `jenkins.`,
//!     `staging.`, `payroll.` etc. tells the whole internet that service exists. That is
//!     exactly the recon an attacker wants handed to them; surfacing it as a finding lets
//!     the owner decide whether it should really be internet-reachable.
//!  2. **Freshly-issued certs** — a certificate minted in the last few weeks marks new
//!     infrastructure going live. Paired with `spiderfootplus watch`, a cert that appears
//!     between two runs is an early-warning that something new (a service, a staging env,
//!     a forgotten box) just got stood up.
//!  3. **Discovery** — every hostname found is emitted so the rest of the scan fans out
//!     onto it, including hosts that exist in CT but may never have been linked anywhere.
//!
//! Subdomain *enumeration* itself is also done by the certificate-log and passive-DNS
//! modules; this one adds the intelligence layer on top. Fully passive — it reads a
//! public log, never touches the target. Keyless.

use crate::module_meta;
use async_trait::async_trait;
use chrono::NaiveDate;
use serde::Deserialize;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::{HashMap, HashSet};

#[derive(Deserialize, Debug, Default)]
pub struct Row {
    #[serde(default)]
    pub name_value: String,
    #[serde(default)]
    pub not_before: String,
    #[serde(default)]
    pub issuer_name: String,
}

/// Parse crt.sh's JSON array. Returns empty on anything unexpected.
pub fn parse_crtsh(body: &str) -> Vec<Row> {
    serde_json::from_str(body).unwrap_or_default()
}

/// High-signal hostname tokens that, exposed in public CT, deserve a second look.
/// (token, human category). Matched against the host's own labels (split on . - _),
/// so `dev-api` matches `dev` but `development` does not — precise, low false-positive.
const SENSITIVE: &[(&str, &str)] = &[
    // remote access
    ("vpn", "remote access"),
    ("rdp", "remote access"),
    ("citrix", "remote access"),
    ("anyconnect", "remote access"),
    ("bastion", "remote access"),
    ("jump", "remote access"),
    ("gateway", "remote access"),
    ("vdi", "remote access"),
    ("remote", "remote access"),
    ("ssh", "remote access"),
    // non-production
    ("dev", "non-production"),
    ("development", "non-production"),
    ("staging", "non-production"),
    ("stage", "non-production"),
    ("stg", "non-production"),
    ("uat", "non-production"),
    ("qa", "non-production"),
    ("test", "non-production"),
    ("testing", "non-production"),
    ("sandbox", "non-production"),
    ("preprod", "non-production"),
    ("demo", "non-production"),
    ("beta", "non-production"),
    // internal
    ("internal", "internal-only"),
    ("intranet", "internal-only"),
    ("corp", "internal-only"),
    ("corporate", "internal-only"),
    ("private", "internal-only"),
    ("backend", "internal-only"),
    ("backoffice", "internal-only"),
    // devops / infra tooling
    ("jenkins", "devops tooling"),
    ("gitlab", "devops tooling"),
    ("git", "devops tooling"),
    ("grafana", "devops tooling"),
    ("kibana", "devops tooling"),
    ("vault", "devops tooling"),
    ("consul", "devops tooling"),
    ("nexus", "devops tooling"),
    ("artifactory", "devops tooling"),
    ("sonar", "devops tooling"),
    ("jira", "devops tooling"),
    ("confluence", "devops tooling"),
    ("prometheus", "devops tooling"),
    ("argocd", "devops tooling"),
    ("harbor", "devops tooling"),
    ("registry", "devops tooling"),
    ("rancher", "devops tooling"),
    // data / storage
    ("db", "data store"),
    ("database", "data store"),
    ("mysql", "data store"),
    ("postgres", "data store"),
    ("mongo", "data store"),
    ("redis", "data store"),
    ("backup", "data store"),
    ("ftp", "data store"),
    ("sftp", "data store"),
    ("nas", "data store"),
    // mail
    ("webmail", "mail"),
    ("owa", "mail"),
    ("exchange", "mail"),
    ("smtp", "mail"),
    // sensitive business
    ("payroll", "sensitive business app"),
    ("hr", "sensitive business app"),
    ("finance", "sensitive business app"),
    ("billing", "sensitive business app"),
    ("erp", "sensitive business app"),
    ("crm", "sensitive business app"),
    ("sap", "sensitive business app"),
    // admin
    ("admin", "admin interface"),
    ("cpanel", "admin interface"),
    ("whm", "admin interface"),
    ("plesk", "admin interface"),
    ("webmin", "admin interface"),
];

/// Tokens from the host's subdomain labels — everything except the final two labels
/// (the registered domain), split further on `-` and `_`, lower-cased. This way the
/// check works for any hostname without being told the apex: `jenkins.dev-ci.example.com`
/// → {jenkins, dev, ci}; `example.com` → {} (an apex carries no subdomain tokens).
fn host_tokens(host: &str) -> HashSet<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return HashSet::new();
    }
    labels[..labels.len() - 2]
        .iter()
        .flat_map(|l| l.split(['-', '_']))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Category if the host carries a sensitive token in its subdomain labels, else None.
pub fn sensitive_label(host: &str) -> Option<&'static str> {
    let toks = host_tokens(host);
    SENSITIVE
        .iter()
        .find(|(tok, _)| toks.contains(*tok))
        .map(|(_, label)| *label)
}

/// True when `not_before` (crt.sh gives e.g. "2026-09-01T12:00:00") is within `days`
/// before `now`.
pub fn is_recent(not_before: &str, now: NaiveDate, days: i64) -> bool {
    let Some(date) = parse_date(not_before) else {
        return false;
    };
    let age = now.signed_duration_since(date).num_days();
    (0..=days).contains(&age)
}

fn parse_date(s: &str) -> Option<NaiveDate> {
    let d = s.get(0..10)?;
    NaiveDate::parse_from_str(d, "%Y-%m-%d").ok()
}

/// One hostname's distilled CT facts.
#[derive(Debug, Default, Clone)]
struct HostFacts {
    newest: String,
    issuer: String,
}

/// Collapse crt.sh rows to one record per in-scope hostname, keeping the most recent
/// issuance. Wildcards are unwrapped; out-of-scope SANs are dropped.
fn distill(rows: &[Row], domain: &str) -> HashMap<String, HostFacts> {
    let suffix = format!(".{domain}");
    let mut out: HashMap<String, HostFacts> = HashMap::new();
    for row in rows {
        for raw in row.name_value.split('\n') {
            let host = raw.trim().trim_start_matches("*.").to_ascii_lowercase();
            if host.is_empty() || host == domain {
                continue;
            }
            if !host.ends_with(&suffix) {
                continue;
            }
            let e = out.entry(host).or_default();
            if row.not_before > e.newest {
                e.newest = row.not_before.clone();
                e.issuer = clean_issuer(&row.issuer_name);
            }
        }
    }
    out
}

/// crt.sh issuer_name is a full DN; pull the CN (or O) for a readable label.
fn clean_issuer(dn: &str) -> String {
    for key in ["CN=", "O="] {
        if let Some(i) = dn.find(key) {
            let rest = &dn[i + key.len()..];
            let end = rest.find(',').unwrap_or(rest.len());
            let v = rest[..end].trim().trim_matches('"');
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    dn.trim().to_string()
}

const BACKOFF_SECS: [u64; 3] = [3, 8, 15];

async fn fetch(ctx: &ModuleCtx, url: &str) -> Option<Vec<Row>> {
    let retries = ctx.opt_usize("retries", 3).min(BACKOFF_SECS.len());
    for attempt in 0..=retries {
        if attempt > 0 {
            if ctx.is_cancelled() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(BACKOFF_SECS[attempt - 1])).await;
        }
        match ctx.http.get(url).await {
            Ok(r) if r.status == 200 => return Some(parse_crtsh(&r.body)),
            Ok(r) if r.status >= 500 || r.status == 429 => continue,
            _ => return None,
        }
    }
    None
}

/// One issuance as Cert Spotter returns it with `expand=dns_names` and
/// `expand=issuer`.
#[derive(Deserialize, Debug, Default)]
struct SpotterIssuance {
    #[serde(default)]
    id: String,
    #[serde(default)]
    dns_names: Vec<String>,
    #[serde(default)]
    not_before: String,
    #[serde(default)]
    issuer: Option<SpotterIssuer>,
}

#[derive(Deserialize, Debug, Default)]
struct SpotterIssuer {
    #[serde(default)]
    friendly_name: String,
    #[serde(default)]
    name: String,
}

/// A page of Cert Spotter issuances as crt.sh-shaped rows, and the id to ask
/// for the next page after. None when the body is not a list of issuances.
pub fn parse_certspotter(body: &str) -> Option<(Vec<Row>, Option<String>)> {
    let page: Vec<SpotterIssuance> = serde_json::from_str(body).ok()?;
    let last = page
        .last()
        .map(|i| i.id.clone())
        .filter(|id| !id.is_empty());
    let rows = page
        .into_iter()
        .map(|i| {
            let issuer = i.issuer.unwrap_or_default();
            Row {
                name_value: i.dns_names.join("\n"),
                not_before: i.not_before,
                // The friendly name ("Let's Encrypt") reads better than the
                // DN; `clean_issuer` leaves a value without CN= or O= alone.
                issuer_name: if issuer.friendly_name.is_empty() {
                    issuer.name
                } else {
                    issuer.friendly_name
                },
            }
        })
        .collect();
    Some((rows, last))
}

/// The same certificates from Cert Spotter, for when crt.sh does not answer.
/// Without a key Cert Spotter allows only a few requests, so this reads a
/// small number of pages and keeps what it got if it is cut short. None when
/// it gave nothing at all.
async fn fetch_certspotter(ctx: &ModuleCtx, domain: &str) -> Option<Vec<Row>> {
    let base = ctx
        .opt("fallback_base")
        .filter(|s| !s.is_empty())?
        .trim_end_matches('/');
    let pages = ctx.opt_usize("fallback_pages", 3).max(1);
    let mut rows: Vec<Row> = Vec::new();
    let mut answered = false;
    let mut after: Option<String> = None;
    for _ in 0..pages {
        if ctx.is_cancelled() {
            break;
        }
        let mut url = format!(
            "{base}/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer"
        );
        if let Some(a) = &after {
            url.push_str(&format!("&after={a}"));
        }
        let Ok(resp) = ctx.http.get(&url).await else {
            break;
        };
        if resp.status != 200 {
            break;
        }
        let Some((page, last)) = parse_certspotter(&resp.body) else {
            break;
        };
        answered = true;
        rows.extend(page);
        match last {
            Some(id) => after = Some(id),
            None => break, // an empty page: no more results
        }
    }
    answered.then_some(rows)
}

/// Per-scan sets (on the `ModuleCtx`): `"domain"` holds registered domains already
/// queried against CT (one query each); `"flagged"` holds hosts already raised as a
/// sensitive-disclosure finding (dedup across the CT path and the discovered-host path).
#[derive(Default)]
pub struct CertIntel;

static META: once_cell::sync::Lazy<ModuleMeta> = once_cell::sync::Lazy::new(|| {
    module_meta! {
        name: "cert_intel",
        summary: "Certificate-transparency intelligence: flags internal/sensitive hostnames leaked via public certs and freshly-issued certs (change monitoring)",
        categories: ["Threat Intelligence"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME", "INTERNET_NAME"],
        produced: ["INTERNET_NAME", "SSL_CERTIFICATE_ISSUED", "VULNERABILITY_CVE_LOW", "RAW_RIR_DATA"],
        options: [
            ("recent_days", "30", "Treat a certificate issued within this many days as newly-issued"),
            ("max_hosts", "1000", "Stop after this many distinct hostnames"),
            ("retries", "3", "Retry this many times when the CT source is overloaded"),
            ("exclude_expired", "true", "Skip expired certificates (smaller, more reliable query)"),
            ("api_base", "https://crt.sh", "Certificate-transparency search base URL"),
            ("fallback_base", "https://api.certspotter.com", "Second certificate-transparency source, read when the first does not answer (empty: none)"),
            ("fallback_pages", "3", "Read at most this many result pages from the second source")
        ],
        source: "https://crt.sh"
    }
});

impl CertIntel {
    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(ctx.scan_id, sev.event_type(), msg, "cert_intel", Some(src))
            .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }

    /// Raise a sensitive-hostname disclosure finding once per host. `via_ct` picks the
    /// wording: a host seen in CT logs is "disclosed in certificate transparency", one
    /// found elsewhere in the scan is a sensitive-looking host that is publicly reachable.
    async fn flag_sensitive(&self, host: &str, via_ct: bool, ctx: &ModuleCtx, src: &Event) {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(label) = sensitive_label(&host) else {
            return;
        };
        if !ctx.first_in("flagged", host.clone()) {
            return;
        }
        let how = if via_ct {
            "is disclosed in public certificate transparency logs"
        } else {
            "is a sensitive-looking host reachable on the public internet"
        };
        self.finding(
            Severity::Low,
            format!(
                "[cert_intel] {host} ({label}) {how} — anyone can enumerate it; confirm this host is meant to be internet-reachable"
            ),
            ctx,
            src,
        )
        .await;
    }

    async fn handle_domain(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Ok(());
        }
        // One CT query per registered domain.
        if !ctx.first_in("domain", domain.clone()) {
            return Ok(());
        }

        let base = ctx
            .opt("api_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://crt.sh")
            .trim_end_matches('/');
        let exclude = if ctx.opt_bool("exclude_expired") {
            "&exclude=expired"
        } else {
            ""
        };
        let url = format!("{base}/?q=%25.{domain}&output=json{exclude}");

        let rows = match fetch(ctx, &url).await {
            Some(rows) => rows,
            // crt.sh is often overloaded. The same logs can be read from
            // Cert Spotter, so one source being down does not cost the scan
            // its certificate findings.
            None => match fetch_certspotter(ctx, &domain).await {
                Some(rows) => {
                    ctx.emit(
                        "RAW_RIR_DATA",
                        format!(
                            "crt.sh did not answer for {domain}; certificate intelligence read from Cert Spotter instead"
                        ),
                        event,
                    )
                    .await;
                    rows
                }
                None => {
                    // Say so in the results: an outage must not read as "no
                    // certificates", and `spiderfootplus health` keys off
                    // this note.
                    ctx.emit(
                        "RAW_RIR_DATA",
                        format!(
                            "certificate-transparency sources unavailable for {domain}; certificate intelligence skipped for this scan"
                        ),
                        event,
                    )
                    .await;
                    tracing::warn!(scan = %ctx.scan_id, "cert_intel: CT sources unavailable for {domain}");
                    return Ok(());
                }
            },
        };

        let facts = distill(&rows, &domain);
        let today = chrono::Utc::now().date_naive();
        let recent_days = ctx.opt_usize("recent_days", 30) as i64;
        let max_hosts = ctx.opt_usize("max_hosts", 1000);

        // Deterministic order so caps and output are stable.
        let mut hosts: Vec<(&String, &HostFacts)> = facts.iter().collect();
        hosts.sort_by(|a, b| a.0.cmp(b.0));

        for (host, f) in hosts.into_iter().take(max_hosts) {
            let discovered = ctx.emit("INTERNET_NAME", host.clone(), event).await;

            if is_recent(&f.newest, today, recent_days) {
                let issuer = if f.issuer.is_empty() {
                    String::new()
                } else {
                    format!(" by {}", f.issuer)
                };
                let issued = f.newest.get(0..10).unwrap_or(f.newest.as_str());
                ctx.emit(
                    "SSL_CERTIFICATE_ISSUED",
                    format!(
                        "{host} — certificate issued {issued}{issuer} (new in the last {recent_days}d)"
                    ),
                    &discovered,
                )
                .await;
            }

            self.flag_sensitive(host, true, ctx, &discovered).await;
        }
        Ok(())
    }
}

#[async_trait]
impl Module for CertIntel {
    /// Crt.sh is slow and easily overloaded.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        match event.event_type.as_str() {
            "DOMAIN_NAME" => self.handle_domain(event, ctx).await,
            // Any in-scope host the rest of the scan discovers also gets the
            // sensitive-hostname check — so an ERP/VPN/admin box is flagged even when
            // the CT source is down or never carried a certificate for it.
            "INTERNET_NAME" => {
                self.flag_sensitive(event.data.trim(), false, ctx, event)
                    .await;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crtsh_rows() {
        let body = r#"[
            {"name_value":"a.example.com\n*.a.example.com","not_before":"2026-09-01T10:00:00","issuer_name":"C=US, O=Let's Encrypt, CN=R3"},
            {"name_value":"vpn.example.com","not_before":"2026-10-20T00:00:00","issuer_name":"CN=E5, O=Let's Encrypt"}
        ]"#;
        let rows = parse_crtsh(body);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].name_value, "vpn.example.com");
        assert_eq!(parse_crtsh("nonsense").len(), 0);
    }

    #[test]
    fn certspotter_page_becomes_rows() {
        let body = r#"[
            {"id":"7","dns_names":["vpn.example.com","*.example.com"],"not_before":"2026-10-20T00:00:00Z",
             "issuer":{"friendly_name":"Let's Encrypt","name":"C=US, O=Let's Encrypt, CN=R11"}},
            {"id":"9","dns_names":["a.example.com"],"not_before":"2026-01-01T00:00:00Z",
             "issuer":{"friendly_name":"","name":"C=US, O=DigiCert Inc, CN=DigiCert G2"}},
            {"id":"12"}
        ]"#;
        let (rows, last) = parse_certspotter(body).unwrap();
        assert_eq!(last.as_deref(), Some("12"));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name_value, "vpn.example.com\n*.example.com");
        let f = distill(&rows, "example.com");
        assert_eq!(f["vpn.example.com"].issuer, "Let's Encrypt");
        assert_eq!(f["a.example.com"].issuer, "DigiCert G2");
        let now = NaiveDate::from_ymd_opt(2026, 10, 28).unwrap();
        assert!(is_recent(&f["vpn.example.com"].newest, now, 30));

        // An empty page ends the paging; anything else is not an answer.
        assert_eq!(parse_certspotter("[]").unwrap().1, None);
        assert!(parse_certspotter(r#"{"code":"rate_limited"}"#).is_none());
    }

    #[test]
    fn distill_dedups_unwraps_and_scopes() {
        let rows = vec![
            Row {
                name_value: "a.example.com\n*.a.example.com".into(),
                not_before: "2026-01-01T00:00:00".into(),
                issuer_name: "CN=R3".into(),
            },
            Row {
                name_value: "a.example.com".into(),
                not_before: "2026-09-01T00:00:00".into(),
                issuer_name: "CN=E5".into(),
            },
            Row {
                name_value: "evil.com\nexample.com".into(), // out of scope + apex
                not_before: "2026-09-02T00:00:00".into(),
                issuer_name: "CN=X".into(),
            },
        ];
        let f = distill(&rows, "example.com");
        assert_eq!(f.len(), 1, "only a.example.com, deduped");
        let a = &f["a.example.com"];
        assert_eq!(a.newest, "2026-09-01T00:00:00", "keeps most recent");
        assert_eq!(a.issuer, "E5");
    }

    #[test]
    fn clean_issuer_pulls_cn_then_o() {
        assert_eq!(clean_issuer("C=US, O=Let's Encrypt, CN=R3"), "R3");
        assert_eq!(clean_issuer("O=DigiCert Inc"), "DigiCert Inc");
        assert_eq!(clean_issuer("weird"), "weird");
    }

    #[test]
    fn sensitive_matches_whole_labels_only() {
        assert_eq!(sensitive_label("vpn.example.com"), Some("remote access"));
        assert_eq!(
            sensitive_label("dev-api.example.com"),
            Some("non-production")
        );
        assert_eq!(
            sensitive_label("jenkins.example.com"),
            Some("devops tooling")
        );
        // Real-world catch from the aissms.org scan: an ERP host.
        assert_eq!(
            sensitive_label("erp.aissms.org"),
            Some("sensitive business app")
        );
        // Works on a deeper label set too (co.uk-style apex loses only the last two).
        assert_eq!(
            sensitive_label("vpn.corp.example.com"),
            Some("remote access")
        );
        // Several sensitive tokens → still flags (first match in the table wins).
        assert!(sensitive_label("jenkins.internal.example.com").is_some());
        // Precise: a token that is only a SUBSTRING of a label does NOT match
        // ("developer" is not "dev"/"development"; "devops" is not "dev"). Known gap:
        // compound labels like "erpapi" are not matched (whole-token only, keeps FP low).
        assert_eq!(sensitive_label("developer.example.com"), None);
        assert_eq!(sensitive_label("devops.example.com"), None);
        assert_eq!(sensitive_label("www.example.com"), None);
        assert_eq!(sensitive_label("shop.example.com"), None);
        // Apex itself carries no subdomain tokens.
        assert_eq!(sensitive_label("example.com"), None);
    }

    #[test]
    fn recency_window() {
        let now = NaiveDate::from_ymd_opt(2026, 10, 28).unwrap();
        assert!(is_recent("2026-10-20T12:00:00", now, 30));
        assert!(is_recent("2026-10-28T00:00:00", now, 30)); // today
        assert!(!is_recent("2026-01-01T00:00:00", now, 30)); // too old
        assert!(!is_recent("2027-01-01T00:00:00", now, 30)); // future (clock skew) ignored
        assert!(!is_recent("garbage", now, 30));
    }
}
