//! Scan profiles: a named set of modules plus option overrides, so a scan
//! is `spiderfootplus scan example.com -p web` instead of a long `-m` list.
//!
//! Five profiles are built in. Custom ones are saved with
//! `spiderfootplus profiles save` to `profiles.yaml` in the configuration folder
//! (the same folder as the key store), or to `$SPIDERFOOTPLUS_PROFILES`.

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use spiderfootplus_core::config::ModuleOptions;
use spiderfootplus_core::ModuleRegistry;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    #[serde(skip)]
    pub name: String,
    #[serde(default)]
    pub about: String,
    /// Modules to run. Empty means "the use case's modules".
    #[serde(default)]
    pub modules: Vec<String>,
    /// Use case whose modules to run when `modules` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_case: Option<String>,
    /// Option overrides per module: { port_scan: { ports: full } }.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, ModuleOptions>,
    #[serde(skip)]
    pub builtin: bool,
}

fn opts(pairs: &[(&str, &str, &str)]) -> BTreeMap<String, ModuleOptions> {
    let mut m: BTreeMap<String, ModuleOptions> = BTreeMap::new();
    for (module, k, v) in pairs {
        m.entry(module.to_string())
            .or_default()
            .insert(k.to_string(), v.to_string());
    }
    m
}

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

/// The built-in profiles, in the order `spiderfootplus profiles` lists them.
pub fn builtins() -> Vec<Profile> {
    vec![
        Profile {
            name: "quick".into(),
            about: "Main site only, in well under a minute: DNS, mail records, web server, headers, TLS and technology".into(),
            modules: list(&[
                "dns_resolve",
                "dns_records",
                "http_probe",
                "security_headers",
                "tls_cert",
                "tls_health",
                "tech_detect",
                "cookie_security",
            ]),
            ..Default::default()
        },
        Profile {
            name: "standard".into(),
            about: "The default: maps the external surface, including subdomains, common ports and exposure checks".into(),
            use_case: Some("footprint".into()),
            ..Default::default()
        },
        Profile {
            name: "web".into(),
            about: "Web applications: subdomains from certificates, then every site's headers, TLS, technology, well-known files, linked pages, exposure checks and archived URLs".into(),
            modules: list(&[
                "dns_resolve",
                "crtsh",
                "certspotter",
                "http_probe",
                "security_headers",
                "tls_cert",
                "tls_health",
                "tech_detect",
                "well_known",
                "site_map",
                "js_endpoints",
                "template_scan",
                "secret_scan",
                "takeover_check",
                "cors_check",
                "archive_urls",
                "web_analytics",
                "email_harvest",
                "cloud_buckets",
                "exposed_files",
                "cookie_security",
            ]),
            ..Default::default()
        },
        Profile {
            name: "passive".into(),
            about: "Sends nothing to the target's own servers: certificate logs, public DNS, registration data, web archives and the data sources you have keys for".into(),
            modules: list(&[
                "dns_resolve",
                "crtsh",
                "certspotter",
                "dns_records",
                "whois",
                "ip_owner",
                "archive_urls",
                "typosquat",
                "reputation",
                "geoip",
                "email_security",
                "internetdb",
                "asn_map",
                "cloud_ranges",
                "passive_dns",
                "dns_srv",
                "duckduckgo",
                "ip_anonymity",
                "ip_blocklists",
                "email_check",
                "cohost",
                "stopforumspam",
                "app_store",
                "wikipedia_edits",
                // What a target that is not a host name starts from.
                "netblock_hosts",
                "phone_info",
                "name_pivot",
                "crypto_address",
                // Third-party sources; all but urlscan skip themselves without your key.
                "urlscan",
                "shodan",
                "virustotal",
                "securitytrails",
                "alienvault",
                "abuseipdb",
                "censys",
                "greynoise",
                "ipinfo",
                "hunter",
                "projectdiscovery",
                "leakix",
                "fullhunt",
            ]),
            ..Default::default()
        },
        Profile {
            name: "dossier".into(),
            about: "Everything for a complete domain profile — identity, infrastructure, geo, DNS, tech, footprint, reputation and security — at common ports only. Pairs with `spiderfootplus dossier`".into(),
            use_case: Some("all".into()),
            ..Default::default()
        },
        Profile {
            name: "full".into(),
            about: "Every module, all 65,535 TCP ports. Slow and noisy; use only where you are authorised to test".into(),
            use_case: Some("all".into()),
            options: opts(&[("port_scan", "ports", "full")]),
            ..Default::default()
        },
    ]
    .into_iter()
    .map(|mut p| {
        p.builtin = true;
        p
    })
    .collect()
}

pub fn store_path() -> anyhow::Result<PathBuf> {
    if let Ok(p) = std::env::var("SPIDERFOOTPLUS_PROFILES") {
        return Ok(PathBuf::from(p));
    }
    Ok(spiderfootplus_core::keystore::default_dir()?.join("profiles.yaml"))
}

/// Custom profiles from disk (none if the file does not exist yet).
pub fn load_custom() -> anyhow::Result<Vec<Profile>> {
    let path = store_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let body =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let map: BTreeMap<String, Profile> = spiderfootplus_core::yaml::from_str(&body)
        .map_err(|e| anyhow::anyhow!("{} is not valid profile YAML: {e}", path.display()))?;
    Ok(map
        .into_iter()
        .map(|(name, mut p)| {
            p.name = name;
            p
        })
        .collect())
}

fn save_custom(all: &[Profile]) -> anyhow::Result<PathBuf> {
    let path = store_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let map: BTreeMap<&str, &Profile> = all.iter().map(|p| (p.name.as_str(), p)).collect();
    let text = spiderfootplus_core::yaml::to_string(&map).map_err(anyhow::Error::msg)?;
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Every profile: built-ins first, then custom ones.
pub fn all() -> anyhow::Result<Vec<Profile>> {
    let mut v = builtins();
    v.extend(load_custom()?);
    Ok(v)
}

pub fn find(name: &str) -> anyhow::Result<Profile> {
    let all = all()?;
    if let Some(p) = all.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
        return Ok(p.clone());
    }
    let names: Vec<&str> = all.iter().map(|p| p.name.as_str()).collect();
    bail!("no profile named {name:?}; available: {}", names.join(", "))
}

/// Parse `module.option=value`.
pub fn parse_set(s: &str) -> anyhow::Result<(String, String, String)> {
    let (lhs, value) = s
        .split_once('=')
        .with_context(|| format!("{s:?}: expected module.option=value"))?;
    let (module, key) = lhs
        .trim()
        .split_once('.')
        .with_context(|| format!("{s:?}: expected module.option=value"))?;
    if module.is_empty() || key.is_empty() {
        bail!("{s:?}: expected module.option=value");
    }
    Ok((
        module.to_string(),
        key.to_string(),
        value.trim().to_string(),
    ))
}

/// Check that every module and option a profile (or `--set`) names exists,
/// so a typo fails before a long scan instead of being silently ignored.
pub fn validate(
    reg: &ModuleRegistry,
    modules: &[String],
    options: &BTreeMap<String, ModuleOptions>,
) -> anyhow::Result<()> {
    let known: Vec<String> = reg.names().cloned().collect();
    for m in modules.iter().chain(options.keys()) {
        if reg.get(m).is_none() {
            bail!(
                "unknown module {m:?}; run `spiderfootplus modules` (known: {})",
                known.join(", ")
            );
        }
    }
    for (m, kv) in options {
        let defaults = reg
            .get(m)
            .map(|x| x.meta().default_options())
            .unwrap_or_default();
        for k in kv.keys() {
            if !defaults.contains_key(k) {
                let valid: Vec<&String> = defaults.keys().collect();
                bail!(
                    "module {m} has no option {k:?} (options: {})",
                    if valid.is_empty() {
                        "none".to_string()
                    } else {
                        valid
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                );
            }
        }
    }
    Ok(())
}

/// Create or replace a custom profile.
pub fn save(profile: Profile) -> anyhow::Result<PathBuf> {
    if builtins()
        .iter()
        .any(|b| b.name.eq_ignore_ascii_case(&profile.name))
    {
        bail!(
            "{:?} is a built-in profile; pick another name (or start from it with --from {})",
            profile.name,
            profile.name
        );
    }
    if !profile
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        || profile.name.is_empty()
    {
        bail!("profile names use letters, digits, - and _ only");
    }
    let mut custom = load_custom()?;
    custom.retain(|p| !p.name.eq_ignore_ascii_case(&profile.name));
    custom.push(profile);
    save_custom(&custom)
}

/// Delete a custom profile. Returns false if there was none by that name.
pub fn remove(name: &str) -> anyhow::Result<bool> {
    if builtins().iter().any(|b| b.name.eq_ignore_ascii_case(name)) {
        bail!("{name:?} is built in and cannot be removed");
    }
    let mut custom = load_custom()?;
    let before = custom.len();
    custom.retain(|p| !p.name.eq_ignore_ascii_case(name));
    if custom.len() == before {
        return Ok(false);
    }
    save_custom(&custom)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_reference_real_modules_and_options() {
        let reg = spiderfootplus_modules::registry();
        for p in builtins() {
            validate(&reg, &p.modules, &p.options)
                .unwrap_or_else(|e| panic!("profile {}: {e}", p.name));
            assert!(
                !p.modules.is_empty() || p.use_case.is_some(),
                "{} selects nothing",
                p.name
            );
        }
    }

    /// Every module in an explicit built-in profile must be fed by something
    /// in the same profile, or by the target itself: a profile is used with
    /// any kind of target, and a module such as `phone_info` exists to start
    /// from a phone-number target. Otherwise the module would sit idle and
    /// the scan would quietly miss it.
    #[test]
    fn builtin_module_inputs_are_produced_within_the_profile() {
        let reg = spiderfootplus_modules::registry();
        for p in builtins().into_iter().filter(|p| !p.modules.is_empty()) {
            use spiderfootplus_core::TargetKind as K;
            let mut available: Vec<String> = [
                K::Domain,
                K::Ip,
                K::Ipv6,
                K::Netblock,
                K::Netblockv6,
                K::Asn,
                K::Email,
                K::Phone,
                K::HumanName,
                K::Username,
                K::Bitcoin,
            ]
            .iter()
            .map(|k| k.event_type().to_string())
            .collect();
            for m in &p.modules {
                available.extend(reg.get(m).unwrap().meta().produced.iter().cloned());
            }
            for m in &p.modules {
                let meta = reg.get(m).unwrap().meta();
                assert!(
                    meta.watched.iter().any(|w| available.contains(w)),
                    "profile {}: {m} watches {:?} but nothing in the profile produces it",
                    p.name,
                    meta.watched
                );
            }
        }
    }

    #[test]
    fn validate_catches_typos() {
        let reg = spiderfootplus_modules::registry();
        let e = validate(&reg, &["http_prob".into()], &BTreeMap::new()).unwrap_err();
        assert!(
            e.to_string().contains("unknown module \"http_prob\""),
            "{e}"
        );
        let e = validate(&reg, &[], &opts(&[("port_scan", "port", "80")])).unwrap_err();
        assert!(e.to_string().contains("has no option \"port\""), "{e}");
        assert!(e.to_string().contains("ports"), "lists valid options: {e}");
    }

    #[test]
    fn parses_set_flags() {
        assert_eq!(
            parse_set("port_scan.ports=80,443").unwrap(),
            ("port_scan".into(), "ports".into(), "80,443".into())
        );
        assert!(parse_set("port_scan=80").is_err());
        assert!(parse_set("ports=80").is_err());
        assert!(parse_set(".x=1").is_err());
    }

    #[test]
    fn custom_profiles_round_trip() {
        let dir = std::env::temp_dir().join(format!("bs-prof-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // Tests in this module run in one process; scope the env var to this test.
        std::env::set_var("SPIDERFOOTPLUS_PROFILES", dir.join("profiles.yaml"));

        assert!(save(Profile {
            name: "web".into(),
            ..Default::default()
        })
        .is_err());
        assert!(save(Profile {
            name: "bad name".into(),
            modules: list(&["http_probe"]),
            ..Default::default()
        })
        .is_err());

        let p = Profile {
            name: "edge".into(),
            about: "web ports only".into(),
            modules: list(&["dns_resolve", "port_scan"]),
            options: opts(&[("port_scan", "ports", "80,443,8080,8443")]),
            ..Default::default()
        };
        save(p.clone()).unwrap();
        let got = find("EDGE").unwrap();
        assert_eq!(got.modules, p.modules);
        assert_eq!(got.options, p.options);
        assert!(!got.builtin);
        assert!(all().unwrap().iter().any(|x| x.name == "edge"));

        assert!(remove("edge").unwrap());
        assert!(!remove("edge").unwrap());
        assert!(find("edge").is_err());
        assert!(remove("quick").is_err());

        std::env::remove_var("SPIDERFOOTPLUS_PROFILES");
        let _ = std::fs::remove_dir_all(dir);
    }
}
