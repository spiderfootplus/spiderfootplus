//! Native modules. Each one is small, async and self-contained. The macro
//! keeps the metadata declaration close to the legacy `meta` dict so the
//! two are easy to compare side by side.

use spiderfootplus_core::ModuleRegistry;
use std::sync::Arc;

pub mod abuseipdb;
pub mod account_hunt;
pub mod alienvault;
pub mod app_store;
pub mod archive_urls;
pub mod asn_map;
pub mod breach;
pub mod cdn;
pub mod censys;
pub mod cert_intel;
pub mod certspotter;
pub mod cloud_buckets;
pub mod cloud_ranges;
pub mod cms_detect;
pub mod code_host_recon;
pub mod cohost;
pub mod content_extract;
pub mod cookie_security;
pub mod cors_check;
pub mod crtsh;
pub mod crypto_address;
pub mod cve_lookup;
pub mod darkweb_search;
pub mod dns;
pub mod dns_brute;
pub mod dns_posture;
pub mod dns_records;
pub mod dns_resolve;
pub mod dns_srv;
pub mod duckduckgo;
pub mod email_check;
pub mod email_harvest;
pub mod email_security;
pub mod exposed_files;
pub mod favicon_hash;
pub mod file_meta;
pub mod fullhunt;
pub mod geoip;
pub mod gleif;
pub mod graphql_fingerprint;
pub mod gravatar;
pub mod greynoise;
pub mod http_probe;
pub mod hunter;
pub mod infostealer;
pub mod internetdb;
pub mod ip_anonymity;
pub mod ip_blocklists;
pub mod ip_noise;
pub mod ip_owner;
pub mod ipinfo;
pub mod js_endpoints;
pub mod junk_files;
mod keyed;
pub mod leakix;
pub mod mail_security;
pub mod name_pivot;
mod net;
pub mod netblock_hosts;
pub mod origin_discovery;
pub mod passive_dns;
pub mod phone_info;
pub mod port_scan;
pub mod projectdiscovery;
pub mod ptr_sweep;
pub mod related_domains;
pub mod reputation;
pub mod scandb_pivot;
pub mod secret_scan;
pub mod security_headers;
pub mod securitytrails;
pub mod service_fingerprint;
pub mod shodan;
pub mod similar_crossref;
pub mod site_map;
pub mod sourcemap_scan;
pub mod stopforumspam;
mod syn;
pub mod takeover_check;
pub mod tech_detect;
pub mod templates;
pub mod tls_cert;
pub mod tls_health;
pub mod tls_posture;
pub mod typosquat;
pub mod udp_probe;
pub mod urlscan;
pub mod virustotal;
pub mod waf_detect;
pub mod web_analytics;
pub mod well_known;
pub mod whois;
pub mod wikipedia_edits;

/// Register every built-in module.
pub fn register_all(reg: &mut ModuleRegistry) {
    reg.register(Arc::new(dns_resolve::DnsResolve::default()));
    reg.register(Arc::new(crtsh::CrtSh));
    reg.register(Arc::new(certspotter::CertSpotter));
    reg.register(Arc::new(http_probe::HttpProbe));
    reg.register(Arc::new(port_scan::PortScan));
    reg.register(Arc::new(archive_urls::ArchiveUrls));
    reg.register(Arc::new(dns_records::DnsRecords::default()));
    reg.register(Arc::new(dns_brute::DnsBrute::default()));
    reg.register(Arc::new(tls_cert::TlsCert));
    reg.register(Arc::new(tls_health::TlsHealth));
    reg.register(Arc::new(security_headers::SecurityHeaders));
    reg.register(Arc::new(well_known::WellKnown));
    reg.register(Arc::new(site_map::SiteMap));
    reg.register(Arc::new(whois::Whois));
    reg.register(Arc::new(ip_owner::IpOwner));
    reg.register(Arc::new(internetdb::InternetDb::default()));
    reg.register(Arc::new(asn_map::AsnMap));
    reg.register(Arc::new(ptr_sweep::PtrSweep::default()));
    reg.register(Arc::new(cloud_ranges::CloudRanges::default()));
    reg.register(Arc::new(passive_dns::PassiveDns));
    reg.register(Arc::new(tech_detect::TechDetect));
    reg.register(Arc::new(templates::TemplateScan::default()));
    reg.register(Arc::new(secret_scan::SecretScan));
    reg.register(Arc::new(code_host_recon::CodeHostRecon));
    reg.register(Arc::new(cms_detect::CmsDetect));
    reg.register(Arc::new(cookie_security::CookieSecurity));
    reg.register(Arc::new(takeover_check::TakeoverCheck));
    reg.register(Arc::new(js_endpoints::JsEndpoints));
    reg.register(Arc::new(sourcemap_scan::SourcemapScan));
    reg.register(Arc::new(cors_check::CorsCheck));
    reg.register(Arc::new(cve_lookup::CveLookup::default()));
    reg.register(Arc::new(typosquat::Typosquat::default()));
    reg.register(Arc::new(waf_detect::WafDetect));
    reg.register(Arc::new(web_analytics::WebAnalytics));
    reg.register(Arc::new(reputation::Reputation::default()));
    reg.register(Arc::new(ip_noise::IpNoise));
    reg.register(Arc::new(email_harvest::EmailHarvest));
    reg.register(Arc::new(email_security::EmailSecurity));
    reg.register(Arc::new(mail_security::MailSecurity::default()));
    reg.register(Arc::new(exposed_files::ExposedFiles));
    reg.register(Arc::new(favicon_hash::FaviconHash));
    reg.register(Arc::new(geoip::GeoIp));
    reg.register(Arc::new(cloud_buckets::CloudBuckets));
    reg.register(Arc::new(breach::Breach));
    reg.register(Arc::new(infostealer::Infostealer));
    reg.register(Arc::new(related_domains::RelatedDomains));
    reg.register(Arc::new(dns_posture::DnsPosture::default()));
    reg.register(Arc::new(tls_posture::TlsPosture));
    reg.register(Arc::new(gravatar::Gravatar));
    reg.register(Arc::new(graphql_fingerprint::GraphqlFingerprint));
    reg.register(Arc::new(origin_discovery::OriginDiscovery));
    reg.register(Arc::new(scandb_pivot::ScandbPivot));
    reg.register(Arc::new(service_fingerprint::ServiceFingerprint));
    reg.register(Arc::new(account_hunt::AccountHunt::default()));
    reg.register(Arc::new(cert_intel::CertIntel));
    // Targets that are not a host name or an address: without these a scan
    // of a netblock, an AS, a phone number, a name or a wallet has nothing to do.
    reg.register(Arc::new(netblock_hosts::NetblockHosts::default()));
    reg.register(Arc::new(phone_info::PhoneInfo));
    reg.register(Arc::new(name_pivot::NamePivot));
    reg.register(Arc::new(crypto_address::CryptoAddress));
    reg.register(Arc::new(content_extract::ContentExtract));
    reg.register(Arc::new(dns_srv::DnsSrv::default()));
    reg.register(Arc::new(ip_anonymity::IpAnonymity::default()));
    reg.register(Arc::new(ip_blocklists::IpBlocklists::default()));
    reg.register(Arc::new(email_check::EmailCheck::default()));
    reg.register(Arc::new(duckduckgo::DuckDuckGo));
    reg.register(Arc::new(darkweb_search::DarkwebSearch));
    reg.register(Arc::new(gleif::Gleif));
    reg.register(Arc::new(file_meta::FileMeta));
    reg.register(Arc::new(junk_files::JunkFiles));
    reg.register(Arc::new(cohost::Cohost));
    reg.register(Arc::new(udp_probe::UdpProbe));
    reg.register(Arc::new(stopforumspam::StopForumSpam));
    reg.register(Arc::new(app_store::AppStore));
    reg.register(Arc::new(wikipedia_edits::WikipediaEdits));
    reg.register(Arc::new(similar_crossref::SimilarCrossref));
    // Keyed third-party sources; each opts out of a scan without the operator's key
    // (urlscan works without one).
    reg.register(Arc::new(shodan::Shodan));
    reg.register(Arc::new(virustotal::VirusTotal));
    reg.register(Arc::new(securitytrails::SecurityTrails));
    reg.register(Arc::new(urlscan::UrlScan));
    reg.register(Arc::new(alienvault::AlienVault));
    reg.register(Arc::new(abuseipdb::AbuseIpDb));
    reg.register(Arc::new(censys::Censys));
    reg.register(Arc::new(greynoise::GreyNoise));
    reg.register(Arc::new(ipinfo::IpInfo));
    reg.register(Arc::new(hunter::Hunter));
    reg.register(Arc::new(projectdiscovery::ProjectDiscovery));
    reg.register(Arc::new(leakix::LeakIx));
    reg.register(Arc::new(fullhunt::FullHunt));
}

pub fn registry() -> ModuleRegistry {
    let mut r = ModuleRegistry::new();
    register_all(&mut r);
    r
}

#[macro_export]
macro_rules! module_meta {
    (
        name: $name:expr,
        summary: $summary:expr,
        categories: [$($cat:expr),*],
        use_cases: [$($uc:expr),*],
        flags: [$($flag:expr),*],
        watched: [$($w:expr),*],
        produced: [$($p:expr),*],
        options: [$(($ok:expr, $od:expr, $odesc:expr)),*]
        $(, source: $src:expr)?
    ) => {{
        $crate::__private::ModuleMeta {
            name: $name.into(),
            summary: $summary.into(),
            categories: vec![$($cat.into()),*],
            use_cases: vec![$($uc),*],
            flags: vec![$($flag.into()),*],
            watched: vec![$($w.into()),*],
            produced: vec![$($p.into()),*],
            options: vec![$($crate::__private::OptionSpec { key: $ok.into(), default: $od.into(), description: $odesc.into() }),*],
            source: None $(.or(Some($src.into())))?,
        }
    }};
}

/// The answer from a third-party data source, or why there is none.
///
/// `Ok(Some(_))` for a 2xx answer and `Ok(None)` for 404, which these
/// services use for "no record". Anything else (unreachable, blocked,
/// rate-limited, a server error) is an error naming the source, so an outage
/// is recorded against the module instead of reading as "nothing found".
pub(crate) fn source_answer(
    source: &str,
    res: anyhow::Result<spiderfootplus_core::http::Response>,
) -> anyhow::Result<Option<spiderfootplus_core::http::Response>> {
    let r = res.map_err(|e| anyhow::anyhow!("{source} unreachable: {e:#}"))?;
    match r.status {
        200..=299 => Ok(Some(r)),
        404 => Ok(None),
        429 => anyhow::bail!("{source} rate-limited this scan (HTTP 429)"),
        // The service is up and said no: it wants a key it was not given, or
        // it turns away this address or automated clients. Trying again in
        // the same scan will not help, so say which it is.
        s @ (401 | 403) => anyhow::bail!(
            "{source} refused the request (HTTP {s}): it needs a key it was not given, or it does not serve this address or automated clients"
        ),
        s => anyhow::bail!("{source} returned HTTP {s}"),
    }
}

#[doc(hidden)]
pub mod __private {
    pub use spiderfootplus_core::module::{ModuleMeta, OptionSpec};
}
