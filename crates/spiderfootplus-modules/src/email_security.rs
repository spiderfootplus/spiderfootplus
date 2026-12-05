//! E-mail anti-spoofing policy analysis. Reads the SPF and DMARC records that
//! `dns_records` already pulled for the domain and judges whether they actually
//! stop someone forging mail from it. A permissive SPF (`+all`/`?all`) or a
//! DMARC set to monitor-only (`p=none`) means the domain is spoofable — one of
//! the most common real-world findings for any organisation.
//!
//! Pure analysis of records already in hand: it sends nothing and makes no
//! network calls of its own, so it is safe in every profile and fully
//! deterministic.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// The qualifier on the SPF `all` mechanism, which decides how unlisted senders
/// are treated. `+` = pass (allow anyone), `?` = neutral, `~` = softfail,
/// `-` = fail (reject). A bare `all` means `+all`.
fn spf_all_qualifier(record: &str) -> Option<char> {
    for tok in record.split_whitespace() {
        let t = tok.trim();
        let (qual, mech) = match t.chars().next() {
            Some(c @ ('+' | '-' | '~' | '?')) => (c, &t[1..]),
            _ => ('+', t),
        };
        if mech.eq_ignore_ascii_case("all") {
            return Some(qual);
        }
    }
    None
}

/// Judge an SPF record. Returns a finding when the policy fails to constrain
/// who may send as the domain. `~all`/`-all` are fine and return `None`.
pub fn spf_weakness(record: &str) -> Option<(Severity, String)> {
    let rec = record.trim();
    if !rec.to_ascii_lowercase().contains("v=spf1") {
        return None; // not an SPF record; nothing to judge
    }
    match spf_all_qualifier(rec) {
        Some('+') => Some((
            Severity::Medium,
            "SPF ends in \"+all\" — any server on the Internet may send mail as this domain".into(),
        )),
        Some('?') => Some((
            Severity::Low,
            "SPF uses \"?all\" (neutral) — it gives receivers no basis to reject forged mail".into(),
        )),
        None => Some((
            Severity::Low,
            "SPF has no \"all\" mechanism — unlisted senders default to neutral, so spoofing is not refused".into(),
        )),
        _ => None, // ~all (softfail) or -all (fail) → acceptable
    }
}

/// Extract the DMARC `p=` policy tag (the domain policy), lowercased.
fn dmarc_policy(record: &str) -> Option<String> {
    for part in record.split(';') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("p=").or_else(|| p.strip_prefix("P=")) {
            return Some(v.trim().to_ascii_lowercase());
        }
    }
    None
}

/// Judge a DMARC record. `p=quarantine`/`p=reject` enforce and return `None`;
/// `p=none` (monitor only) or a missing policy leaves the domain spoofable.
pub fn dmarc_weakness(record: &str) -> Option<(Severity, String)> {
    let rec = record.trim();
    if !rec.to_ascii_lowercase().contains("v=dmarc1") {
        return None;
    }
    match dmarc_policy(rec).as_deref() {
        Some("none") => Some((
            Severity::Low,
            "DMARC policy is \"p=none\" — failures are only monitored, not quarantined or rejected"
                .into(),
        )),
        Some("quarantine") | Some("reject") => None,
        Some(other) => Some((
            Severity::Low,
            format!("DMARC policy \"p={other}\" is not a valid enforcement value"),
        )),
        None => Some((
            Severity::Low,
            "DMARC record has no \"p=\" policy tag — receivers have no instruction to act on"
                .into(),
        )),
    }
}

#[derive(Default)]
pub struct EmailSecurity;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "email_security",
        summary: "Flag weak e-mail anti-spoofing policies (permissive SPF, unenforced DMARC) from the domain's DNS records",
        categories: ["DNS"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["DNS_SPF", "DNS_DMARC"],
        produced: ["VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: []
    }
});

impl EmailSecurity {
    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(msg.clone()) {
            return;
        }
        let ev = Event::new(
            ctx.scan_id,
            sev.event_type(),
            format!("[email_security] {msg}"),
            "email_security",
            Some(src),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for EmailSecurity {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let verdict = match event.event_type.as_str() {
            "DNS_SPF" => spf_weakness(&event.data),
            "DNS_DMARC" => dmarc_weakness(&event.data),
            _ => None,
        };
        if let Some((sev, msg)) = verdict {
            self.finding(sev, msg, ctx, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_plus_all_is_medium() {
        let (sev, _) = spf_weakness("v=spf1 include:_spf.google.com +all").unwrap();
        assert_eq!(sev, Severity::Medium);
        // bare "all" means "+all"
        let (sev, _) = spf_weakness("v=spf1 mx all").unwrap();
        assert_eq!(sev, Severity::Medium);
    }

    #[test]
    fn spf_neutral_and_missing_are_low() {
        assert_eq!(spf_weakness("v=spf1 a ?all").unwrap().0, Severity::Low);
        assert_eq!(
            spf_weakness("v=spf1 include:x.test").unwrap().0,
            Severity::Low
        );
    }

    #[test]
    fn spf_strict_is_clean() {
        assert!(spf_weakness("v=spf1 include:_spf.google.com ~all").is_none());
        assert!(spf_weakness("v=spf1 mx -all").is_none());
        // not an SPF record at all
        assert!(spf_weakness("some other TXT value").is_none());
    }

    #[test]
    fn dmarc_none_is_flagged() {
        assert_eq!(
            dmarc_weakness("v=DMARC1; p=none; rua=mailto:x@y.test")
                .unwrap()
                .0,
            Severity::Low
        );
        // missing policy tag
        assert_eq!(
            dmarc_weakness("v=DMARC1; rua=mailto:x@y.test").unwrap().0,
            Severity::Low
        );
    }

    #[test]
    fn dmarc_enforced_is_clean() {
        assert!(dmarc_weakness("v=DMARC1; p=quarantine").is_none());
        assert!(dmarc_weakness("v=DMARC1; p=reject; pct=100").is_none());
        assert!(dmarc_weakness("not a dmarc record").is_none());
    }
}
