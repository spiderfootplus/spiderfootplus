//! `spiderfootplus dossier` — a one-screen intelligence profile of a domain, built from a
//! stored scan. Where `report` is security-posture-first, the dossier answers "tell
//! me everything about this domain": identity, infrastructure + geo, DNS & mail,
//! technology, web footprint (tracking IDs, emails, look-alikes), reputation,
//! subdomains and the security headline. Pure data presentation (text or Markdown).

use anyhow::Context;
use colored::Colorize;
use spiderfootplus_core::Store;
use std::collections::BTreeSet;
use uuid::Uuid;

use crate::report::{self, risk_rank};
use crate::ui;

pub struct Dossier {
    rep: report::Report,
    registrar: Vec<String>,
    whois: Vec<String>,
    ns: Vec<String>,
    mx: Vec<String>,
    spf: Vec<String>,
    dmarc: Vec<String>,
    geo: Vec<(String, String)>, // (ip, "City, Region, Country")
    providers: Vec<String>,     // "hosting: …", "dns: …", "mail: …"
    tech: Vec<String>,
    analytics: Vec<String>,
    similar: Vec<String>,
    emails_generic: Vec<String>,
    emails_affiliate: Vec<String>,
    reputation: Vec<String>,
}

fn dedup(evs: Vec<spiderfootplus_core::Event>) -> Vec<String> {
    let mut s = BTreeSet::new();
    for e in evs {
        s.insert(e.data);
    }
    s.into_iter().collect()
}

/// A hostname occasionally arrives wrapped in markdown link syntax
/// (`[host](url)`) from a source that formatted it; show just the host.
fn clean_host(s: &str) -> String {
    if let Some(start) = s.find('[') {
        let rest = &s[start + 1..];
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    s.to_string()
}

pub async fn gather(store: &Store, scan_id: Uuid) -> anyhow::Result<Dossier> {
    store
        .get_scan(scan_id)
        .await?
        .with_context(|| format!("no scan {scan_id}"))?;
    let rep = report::gather(store, scan_id).await?;

    let load = |t: &'static str, n: i64| async move {
        dedup(
            store
                .events(scan_id, Some(t), n, 0)
                .await
                .unwrap_or_default(),
        )
    };

    let geo = load("GEOINFO", 5000)
        .await
        .into_iter()
        .map(|s| match s.split_once(": ") {
            Some((ip, loc)) => (ip.to_string(), loc.to_string()),
            None => (String::new(), s),
        })
        .collect();

    let mut providers = Vec::new();
    for (label, t) in [
        ("hosting", "PROVIDER_HOSTING"),
        ("dns", "PROVIDER_DNS"),
        ("mail", "PROVIDER_MAIL"),
    ] {
        for v in load(t, 100).await {
            providers.push(format!("{label}: {v}"));
        }
    }

    let mut tech = rep
        .software
        .iter()
        .map(|(l, _)| l.clone())
        .collect::<Vec<_>>();
    for t in ["WEBSERVER_TECHNOLOGY", "URL_WEB_FRAMEWORK"] {
        for v in load(t, 500).await {
            if !tech.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
                tech.push(v);
            }
        }
    }
    // Page <title> text leaks into tech_detect's output as "title: …"; it's not a
    // technology, so keep it out of the dossier's technology line.
    tech.retain(|t| !t.trim().to_ascii_lowercase().starts_with("title:"));
    tech.sort();
    tech.dedup();

    let mut reputation = Vec::new();
    for t in [
        "MALICIOUS_INTERNET_NAME",
        "MALICIOUS_IPADDR",
        "BLACKLISTED_INTERNET_NAME",
        "BLACKLISTED_IPADDR",
    ] {
        reputation.extend(load(t, 500).await);
    }

    Ok(Dossier {
        registrar: load("DOMAIN_REGISTRAR", 10).await,
        whois: load("DOMAIN_WHOIS", 5).await,
        ns: load("DNS_NS", 50).await,
        mx: load("DNS_MX", 50).await,
        spf: load("DNS_SPF", 20).await,
        dmarc: load("DNS_DMARC", 20).await,
        geo,
        providers,
        tech,
        analytics: load("WEB_ANALYTICS_ID", 200).await,
        similar: load("SIMILARDOMAIN", 500).await,
        emails_generic: load("EMAILADDR_GENERIC", 500).await,
        emails_affiliate: load("AFFILIATE_EMAILADDR", 2000).await,
        reputation,
        rep,
    })
}

/// Pull a "created"/"expires" style date out of a raw whois blob, if present.
fn whois_date(whois: &[String], keys: &[&str]) -> Option<String> {
    for blob in whois {
        for line in blob.lines() {
            let low = line.to_ascii_lowercase();
            if keys.iter().any(|k| low.contains(k)) {
                if let Some((_, v)) = line.split_once(':') {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

impl Dossier {
    fn owner_of(&self, ip: &str) -> Option<String> {
        self.rep
            .networks
            .iter()
            .find(|(a, _)| a == ip)
            .map(|(_, s)| {
                let o = spiderfootplus_modules::ip_owner::Owner::from_summary(s);
                o.org
                    .into_iter()
                    .chain(o.network)
                    .collect::<Vec<_>>()
                    .join(" · ")
            })
    }

    /// Coloured terminal dossier.
    pub fn print_text(&self) {
        let r = &self.rep;
        let (grade, score) = ui::grade_for(&r.findings);
        let gcol = ui::sev_color(match grade {
            'A' | 'B' => "LOW",
            'C' => "MEDIUM",
            'D' => "HIGH",
            _ => "CRITICAL",
        });
        println!(
            "{}   {}  {}",
            format!("DOMAIN DOSSIER — {}", r.target).bold(),
            format!("grade {grade}").color(gcol).bold(),
            format!("{score:.0}/100").bright_black(),
        );
        println!("{}", ui::rule());

        // IDENTITY
        let created = whois_date(&self.whois, &["creation date", "created", "registered on"]);
        let expires = whois_date(&self.whois, &["expiry", "expiration", "expires", "renewal"]);
        if !self.registrar.is_empty() || created.is_some() || !self.ns.is_empty() {
            println!("\n{}", "IDENTITY".bold());
            if let Some(r0) = self.registrar.first() {
                println!("  {}{}", ui::key("registrar"), r0);
            }
            if let Some(c) = created {
                println!("  {}{}", ui::key("created"), c);
            }
            if let Some(e) = expires {
                println!("  {}{}", ui::key("expires"), e);
            }
            if !self.ns.is_empty() {
                println!("  {}{}", ui::key("nameservers"), self.ns.join(", "));
            }
        }

        // INFRASTRUCTURE (IP · geo · owner)
        if !self.geo.is_empty() || !r.networks.is_empty() {
            println!("\n{}", "INFRASTRUCTURE".bold());
            let ips: Vec<String> = if !self.geo.is_empty() {
                self.geo.iter().map(|(ip, _)| ip.clone()).collect()
            } else {
                r.networks.iter().map(|(ip, _)| ip.clone()).collect()
            };
            let w = ips.iter().map(|s| s.len()).max().unwrap_or(0);
            for ip in &ips {
                let loc = self
                    .geo
                    .iter()
                    .find(|(a, _)| a == ip)
                    .map(|(_, l)| l.clone())
                    .unwrap_or_default();
                let owner = self.owner_of(ip).unwrap_or_default();
                let tail = [loc, owner]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                println!("  {:<w$}  {}", ip.cyan(), tail.bright_black());
            }
            for p in &self.providers {
                println!("  {}", p.bright_black());
            }
        }

        // DNS & MAIL
        if !self.mx.is_empty() || !self.spf.is_empty() || !self.dmarc.is_empty() {
            println!("\n{}", "DNS & MAIL".bold());
            if !self.mx.is_empty() {
                println!("  {}{}", ui::key("mx"), self.mx.join(", "));
            }
            if let Some(s) = self.spf.first() {
                println!("  {}{}", ui::key("spf"), s);
            }
            if let Some(d) = self.dmarc.first() {
                println!("  {}{}", ui::key("dmarc"), d);
            }
        }

        // TECHNOLOGY
        if !self.tech.is_empty() {
            println!("\n{}", "TECHNOLOGY".bold());
            println!("  {}", self.tech.join(", "));
        }

        // WEB FOOTPRINT
        let have_footprint = !self.analytics.is_empty()
            || !r.emails.is_empty()
            || !self.emails_generic.is_empty()
            || !self.emails_affiliate.is_empty()
            || !self.similar.is_empty();
        if have_footprint {
            println!("\n{}", "WEB FOOTPRINT".bold());
            for a in &self.analytics {
                println!("  {}{}", ui::key("tracking"), a);
            }
            let mut mails: Vec<String> = Vec::new();
            mails.extend(r.emails.iter().cloned());
            mails.extend(self.emails_generic.iter().cloned());
            let mails: Vec<String> = {
                let s: BTreeSet<String> = mails.into_iter().collect();
                s.into_iter().collect()
            };
            if !mails.is_empty() {
                println!("  {}{}", ui::key("emails"), mails.join(", "));
            }
            if !self.emails_affiliate.is_empty() {
                println!(
                    "  {}{}",
                    ui::key("other emails"),
                    format!("{} off-domain", self.emails_affiliate.len()).bright_black()
                );
            }
            if !self.similar.is_empty() {
                println!("  {}{}", ui::key("look-alikes"), self.similar.join(", "));
            }
        }

        // REPUTATION
        println!("\n{}", "REPUTATION".bold());
        if self.reputation.is_empty() {
            println!("  {}", "clean — no blocklist or threat-feed hits".green());
        } else {
            for r0 in &self.reputation {
                println!("  {} {}", "●".red(), r0.red());
            }
        }

        // SUBDOMAINS
        if !r.hostnames.is_empty() {
            println!("\n{} {}", "SUBDOMAINS".bold(), r.hostnames.len());
            for h in r.hostnames.iter().take(40) {
                println!("  {}", clean_host(h).cyan());
            }
            if r.hostnames.len() > 40 {
                println!(
                    "  {}",
                    format!("… {} more", r.hostnames.len() - 40).bright_black()
                );
            }
        }

        // SECURITY headline
        let names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
        if r.findings.is_empty() {
            println!("\n{}  {}", "SECURITY".bold(), "no findings".green());
        } else {
            let mut tally: std::collections::BTreeMap<u8, usize> = Default::default();
            for f in &r.findings {
                *tally.entry(risk_rank(&f.risk)).or_insert(0) += 1;
            }
            let tline: Vec<String> = tally
                .iter()
                .map(|(rk, n)| {
                    format!("{} {}", n, names[*rk as usize])
                        .color(ui::sev_color(names[*rk as usize]))
                        .to_string()
                })
                .collect();
            println!("\n{}  {}", "SECURITY".bold(), tline.join("  ·  "));
            let mut sorted = r.findings.clone();
            sorted.sort_by_key(|f| risk_rank(&f.risk));
            for f in sorted.iter().take(6) {
                println!(
                    "  {} {}  {}",
                    "●".color(ui::sev_color(&f.risk)),
                    f.risk.color(ui::sev_color(&f.risk)).bold(),
                    f.title,
                );
            }
            if sorted.len() > 6 {
                println!(
                    "  {}",
                    format!(
                        "+{} more — spiderfootplus report {}",
                        sorted.len() - 6,
                        "last"
                    )
                    .bright_black()
                );
            }
        }
    }

    /// Markdown dossier.
    pub fn markdown(&self) -> String {
        let r = &self.rep;
        let (grade, score) = ui::grade_for(&r.findings);
        let mut o = String::new();
        o.push_str(&format!("# Domain dossier — {}\n\n", r.target));
        o.push_str(&format!("**Grade {} ({:.0}/100)**\n\n", grade, score));

        o.push_str("## Identity\n\n");
        if let Some(r0) = self.registrar.first() {
            o.push_str(&format!("- Registrar: {r0}\n"));
        }
        if let Some(c) = whois_date(&self.whois, &["creation date", "created", "registered on"]) {
            o.push_str(&format!("- Created: {c}\n"));
        }
        if let Some(e) = whois_date(&self.whois, &["expiry", "expiration", "expires", "renewal"]) {
            o.push_str(&format!("- Expires: {e}\n"));
        }
        if !self.ns.is_empty() {
            o.push_str(&format!("- Nameservers: {}\n", self.ns.join(", ")));
        }
        o.push('\n');

        if !self.geo.is_empty() || !r.networks.is_empty() {
            o.push_str("## Infrastructure\n\n");
            let ips: Vec<String> = if !self.geo.is_empty() {
                self.geo.iter().map(|(ip, _)| ip.clone()).collect()
            } else {
                r.networks.iter().map(|(ip, _)| ip.clone()).collect()
            };
            for ip in &ips {
                let loc = self
                    .geo
                    .iter()
                    .find(|(a, _)| a == ip)
                    .map(|(_, l)| l.clone())
                    .unwrap_or_default();
                let owner = self.owner_of(ip).unwrap_or_default();
                let tail = [loc, owner]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ");
                o.push_str(&format!("- `{ip}` — {tail}\n"));
            }
            for p in &self.providers {
                o.push_str(&format!("- {p}\n"));
            }
            o.push('\n');
        }

        if !self.mx.is_empty() || !self.spf.is_empty() || !self.dmarc.is_empty() {
            o.push_str("## DNS & mail\n\n");
            if !self.mx.is_empty() {
                o.push_str(&format!("- MX: {}\n", self.mx.join(", ")));
            }
            if let Some(s) = self.spf.first() {
                o.push_str(&format!("- SPF: {s}\n"));
            }
            if let Some(d) = self.dmarc.first() {
                o.push_str(&format!("- DMARC: {d}\n"));
            }
            o.push('\n');
        }

        if !self.tech.is_empty() {
            o.push_str(&format!("## Technology\n\n{}\n\n", self.tech.join(", ")));
        }

        o.push_str("## Web footprint\n\n");
        for a in &self.analytics {
            o.push_str(&format!("- Tracking: {a}\n"));
        }
        let mut mails: BTreeSet<String> = BTreeSet::new();
        mails.extend(r.emails.iter().cloned());
        mails.extend(self.emails_generic.iter().cloned());
        if !mails.is_empty() {
            o.push_str(&format!(
                "- Emails: {}\n",
                mails.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        if !self.emails_affiliate.is_empty() {
            o.push_str(&format!(
                "- Off-domain emails: {}\n",
                self.emails_affiliate.len()
            ));
        }
        if !self.similar.is_empty() {
            o.push_str(&format!(
                "- Look-alike domains: {}\n",
                self.similar.join(", ")
            ));
        }
        o.push('\n');

        o.push_str("## Reputation\n\n");
        if self.reputation.is_empty() {
            o.push_str("- Clean — no blocklist or threat-feed hits\n\n");
        } else {
            for r0 in &self.reputation {
                o.push_str(&format!("- {r0}\n"));
            }
            o.push('\n');
        }

        if !r.hostnames.is_empty() {
            o.push_str(&format!("## Subdomains ({})\n\n", r.hostnames.len()));
            for h in r.hostnames.iter().take(200) {
                o.push_str(&format!("- {}\n", clean_host(h)));
            }
            o.push('\n');
        }

        o.push_str("## Security\n\n");
        if r.findings.is_empty() {
            o.push_str("_No findings._\n");
        } else {
            let mut sorted = r.findings.clone();
            sorted.sort_by_key(|f| risk_rank(&f.risk));
            for f in &sorted {
                o.push_str(&format!("- `{}` {}\n", f.risk, f.title));
            }
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::{clean_host, whois_date};

    #[test]
    fn clean_host_unwraps_markdown() {
        assert_eq!(
            clean_host("[www.osintverse.com](https://www.osintverse.com)"),
            "www.osintverse.com"
        );
        assert_eq!(clean_host("api.osintverse.com"), "api.osintverse.com");
        assert_eq!(clean_host("hub.osintverse.com"), "hub.osintverse.com");
    }

    #[test]
    fn pulls_dates_out_of_a_whois_blob() {
        let blob = vec![
            "Domain Name: ACME.TEST\nCreation Date: 2015-04-20T10:00:00Z\n\
             Registry Expiry Date: 2026-04-20T10:00:00Z\nRegistrar: Acme Registrar"
                .to_string(),
        ];
        assert_eq!(
            whois_date(&blob, &["creation date", "created"]),
            Some("2015-04-20T10:00:00Z".into())
        );
        assert_eq!(
            whois_date(&blob, &["expiry", "expiration", "expires"]),
            Some("2026-04-20T10:00:00Z".into())
        );
        assert_eq!(whois_date(&blob, &["nonexistent-key"]), None);
        assert_eq!(whois_date(&[], &["created"]), None);
    }
}
