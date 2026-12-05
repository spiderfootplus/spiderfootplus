//! Modern mail-authentication surface, beyond the SPF/DMARC posture `email_security`
//! already grades. This checks the things that decide whether mail *to* the domain is
//! protected and whether its SPF even works:
//!   * SPF evaluation-limit — RFC 7208 caps an SPF record at 10 DNS-lookup mechanisms
//!     (include/a/mx/ptr/exists/redirect, counted recursively through includes); over
//!     the limit the record is a permerror and receivers ignore it entirely.
//!   * MTA-STS — presence and whether it is actually enforcing (vs testing/none), which
//!     stops downgrade attacks on inbound mail.
//!   * TLS-RPT, BIMI and DKIM selectors — discovered and recorded as intel.
//!
//! Passive: only DNS and (for the MTA-STS policy) one HTTPS GET to the mail-security
//! host, never the target's own servers. The SPF-limit counting and policy parsing are
//! pure functions (unit-tested); the DNS answers are confirmed on a live resolver.

use crate::module_meta;
use async_trait::async_trait;
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// Common DKIM selectors to probe (there is no registry; these are the provider
/// conventions). Each is queried at `<selector>._domainkey.<domain>`.
const DKIM_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "s1",
    "s2",
    "k1",
    "k2",
    "dkim",
    "mail",
    "smtp",
    "mandrill",
    "mx",
    "mxvault",
    "sig1",
    "scph0620",
    "fm1",
    "fm2",
];

/// Count of lookup-incurring mechanisms declared directly in one SPF record, plus
/// the include/redirect targets to recurse into. Each include/redirect itself costs
/// one lookup (counted here) and its target's record costs more (counted on recursion).
pub fn parse_spf_lookups(spf: &str) -> (usize, Vec<String>) {
    let mut local = 0usize;
    let mut targets = Vec::new();
    for tok in spf.split_whitespace() {
        let t = tok.trim().trim_start_matches(['+', '-', '~', '?']);
        let lower = t.to_ascii_lowercase();
        if let Some(d) = lower.strip_prefix("include:") {
            local += 1;
            targets.push(d.to_string());
        } else if let Some(d) = lower.strip_prefix("redirect=") {
            local += 1;
            targets.push(d.to_string());
        } else if lower == "a"
            || lower == "mx"
            || lower == "ptr"
            || lower.starts_with("a:")
            || lower.starts_with("a/")
            || lower.starts_with("mx:")
            || lower.starts_with("mx/")
            || lower.starts_with("ptr:")
            || lower.starts_with("exists:")
        {
            local += 1;
        }
    }
    (local, targets)
}

/// The `mode` of an MTA-STS policy body ("enforce" / "testing" / "none").
pub fn mta_sts_mode(policy: &str) -> Option<String> {
    policy.lines().find_map(|l| {
        let l = l.trim();
        l.strip_prefix("mode:")
            .map(|v| v.trim().to_ascii_lowercase())
    })
}

/// Pull the first SPF record (`v=spf1 …`) out of a set of TXT values.
fn spf_of(txts: &[String]) -> Option<String> {
    txts.iter()
        .map(|t| t.trim_matches('"').to_string())
        .find(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
}

pub struct MailSecurity {
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
    servers: Vec<IpAddr>,
}

impl Default for MailSecurity {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
            servers: vec![
                "1.1.1.1".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
            ],
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "mail_security",
        summary: "Modern mail-auth checks: SPF 10-lookup limit, MTA-STS enforcement, and TLS-RPT/BIMI/DKIM discovery",
        categories: ["DNS"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW", "DNS_TEXT"],
        options: [
            ("dkim_selectors", "", "Extra DKIM selectors to probe, comma-separated (added to the built-in list)"),
            ("check_dkim", "true", "Probe common DKIM selectors"),
            ("mtasts_base", "https://mta-sts", "Scheme+host prefix for the MTA-STS policy fetch ({host}.<domain>/.well-known/mta-sts.txt)")
        ],
        source: "DNS, MTA-STS policy"
    }
});

impl MailSecurity {
    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let group = NameServerConfigGroup::from_ips_clear(&self.servers, 53, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.timeout = std::time::Duration::from_secs(4);
                opts.attempts = 2;
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }

    /// TXT values for a name. Ok(empty) = answered none; Err = no answer.
    async fn txt(&self, name: &str) -> Result<Vec<String>, ()> {
        match self.resolver().await.lookup(name, RecordType::TXT).await {
            Ok(l) => Ok(l.iter().map(|r| r.to_string()).collect()),
            Err(e) => match e.kind() {
                ResolveErrorKind::NoRecordsFound { .. } => Ok(Vec::new()),
                _ => Err(()),
            },
        }
    }

    /// Total SPF DNS-lookup count, following includes/redirects with a visited
    /// guard and a hard budget so a malicious record can't cause runaway queries.
    async fn spf_total(&self, domain: &str) -> Option<usize> {
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack = vec![domain.to_lowercase()];
        let mut total = 0usize;
        let mut budget = 40; // generous ceiling; the limit we care about is 10
        while let Some(d) = stack.pop() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            if !visited.insert(d.clone()) {
                continue;
            }
            let txts = self.txt(&d).await.ok()?;
            let Some(spf) = spf_of(&txts) else {
                continue;
            };
            let (local, targets) = parse_spf_lookups(&spf);
            total += local;
            for t in targets {
                stack.push(t.to_lowercase());
            }
        }
        Some(total)
    }

    /// True only when the apex resolves normally. Every registered zone has NS
    /// records at its apex, so an empty-or-error NS answer means the resolver is
    /// unreachable or the zone does not exist — in which case a "missing MTA-STS"
    /// or SPF verdict would be a false alarm, and we stay silent instead.
    async fn resolves(&self, domain: &str) -> bool {
        matches!(
            self.resolver().await.lookup(domain, RecordType::NS).await,
            Ok(l) if l.iter().next().is_some()
        )
    }

    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(
            ctx.scan_id,
            sev.event_type(),
            msg,
            "mail_security",
            Some(src),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for MailSecurity {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Ok(());
        }
        // If the apex itself does not resolve, DNS is unreachable or the zone is
        // dead — any "missing" verdict below would be a false alarm, so bail.
        if !self.resolves(&domain).await {
            return Ok(());
        }

        // SPF evaluation-limit (the real finding).
        if let Some(total) = self.spf_total(&domain).await {
            if total > 10 {
                self.finding(
                    Severity::Medium,
                    format!(
                        "[mail_security] SPF for {domain} needs {total} DNS lookups (>10) — it is a permerror and receivers ignore it"
                    ),
                    ctx,
                    event,
                )
                .await;
            }
        }

        // MTA-STS: DNS record presence + whether the policy enforces.
        match self.txt(&format!("_mta-sts.{domain}")).await {
            Ok(txts)
                if txts
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains("v=stsv1")) =>
            {
                let base = ctx.opt("mtasts_base").unwrap_or("https://mta-sts");
                let url = format!("{base}.{domain}/.well-known/mta-sts.txt");
                let mode = match ctx.http.get(&url).await {
                    Ok(r) if r.status == 200 => mta_sts_mode(&r.body),
                    _ => None,
                };
                match mode.as_deref() {
                    Some("enforce") => {} // good
                    Some(m) => {
                        self.finding(
                            Severity::Low,
                            format!("[mail_security] MTA-STS for {domain} is mode \"{m}\", not enforcing — downgrade attacks on inbound mail are not blocked"),
                            ctx,
                            event,
                        )
                        .await;
                    }
                    None => {
                        self.finding(
                            Severity::Low,
                            format!("[mail_security] MTA-STS record for {domain} present but its policy could not be fetched/parsed"),
                            ctx,
                            event,
                        )
                        .await;
                    }
                }
            }
            Ok(_) => {
                self.finding(
                    Severity::Low,
                    format!("[mail_security] {domain} has no MTA-STS policy — inbound mail is not protected against TLS downgrade"),
                    ctx,
                    event,
                )
                .await;
            }
            Err(()) => {}
        }

        // TLS-RPT + BIMI — recorded as intel (presence), not findings.
        for (name, label) in [("_smtp._tls", "TLS-RPT"), ("default._bimi", "BIMI")] {
            if let Ok(txts) = self.txt(&format!("{name}.{domain}")).await {
                for t in txts {
                    let v = t.trim_matches('"').to_string();
                    if !v.is_empty() {
                        ctx.emit("DNS_TEXT", format!("{label}: {v}"), event).await;
                    }
                }
            }
        }

        // DKIM selector discovery — record the ones that exist.
        if ctx.opt_bool("check_dkim") {
            let mut selectors: Vec<String> = DKIM_SELECTORS.iter().map(|s| s.to_string()).collect();
            if let Some(extra) = ctx.opt("dkim_selectors") {
                selectors.extend(
                    extra
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            for sel in selectors {
                if let Ok(txts) = self.txt(&format!("{sel}._domainkey.{domain}")).await {
                    if txts.iter().any(|t| {
                        let l = t.to_ascii_lowercase();
                        l.contains("v=dkim1") || l.contains("p=")
                    }) {
                        ctx.emit(
                            "DNS_TEXT",
                            format!("DKIM selector: {sel}._domainkey.{domain}"),
                            event,
                        )
                        .await;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_spf_lookup_mechanisms() {
        // include(1) + include(1) + mx(1) + a(1) = 4 local; "all"/ip4 ignored
        let (local, targets) = parse_spf_lookups(
            "v=spf1 mx a include:_spf.google.com include:sendgrid.net ip4:1.2.3.0/24 ~all",
        );
        assert_eq!(local, 4);
        assert_eq!(targets, vec!["_spf.google.com", "sendgrid.net"]);
        // redirect counts and is a target
        let (l2, t2) = parse_spf_lookups("v=spf1 redirect=_spf.example.com");
        assert_eq!(l2, 1);
        assert_eq!(t2, vec!["_spf.example.com"]);
        // no lookups
        assert_eq!(parse_spf_lookups("v=spf1 ip4:10.0.0.0/8 -all"), (0, vec![]));
    }

    #[test]
    fn reads_mta_sts_mode() {
        let p = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n";
        assert_eq!(mta_sts_mode(p).as_deref(), Some("enforce"));
        assert_eq!(
            mta_sts_mode("version: STSv1\nmode: testing").as_deref(),
            Some("testing")
        );
        assert_eq!(mta_sts_mode("no mode here"), None);
    }

    #[test]
    fn finds_spf_among_txt() {
        let txts = vec![
            "\"google-site-verification=abc\"".to_string(),
            "\"v=spf1 include:x.test -all\"".to_string(),
        ];
        assert_eq!(spf_of(&txts).as_deref(), Some("v=spf1 include:x.test -all"));
        assert_eq!(spf_of(&["\"nothing\"".to_string()]), None);
    }
}
