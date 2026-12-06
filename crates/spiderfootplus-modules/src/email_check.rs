//! What can be said about an e-mail address without writing to it:
//!
//! * its domain is a known disposable-mail service;
//! * its domain cannot receive mail at all (no MX and no address record);
//! * a public OpenPGP key is published for it.
//!
//! No message is sent and no mail server is connected to, so the mailbox
//! owner sees nothing. That also means a mailbox is never reported as
//! "deliverable": only a mail server can say that.

use crate::dns::{Dns, Failure, RecordType, Setup};
use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct EmailCheck {
    resolver: Arc<OnceCell<Dns>>,
    disposable: Arc<OnceCell<Option<HashSet<String>>>>,
}

impl Default for EmailCheck {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
            disposable: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "email_check",
        summary: "For each e-mail address: disposable-mail domain, domain that cannot receive mail, and a published OpenPGP key (no message is sent)",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["EMAILADDR", "EMAILADDR_GENERIC"],
        produced: ["EMAILADDR_DISPOSABLE", "EMAILADDR_UNDELIVERABLE", "PGP_KEY"],
        options: [
            ("disposable_list", "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf", "List of disposable-mail domains, one per line (empty to skip)"),
            ("keyserver", "https://keys.openpgp.org", "OpenPGP key server (VKS API) to ask for a key by address (empty to skip)"),
            ("max_addresses", "200", "Stop after this many addresses")
        ],
        source: "DNS, keys.openpgp.org, disposable-email-domains"
    }
});

/// The domain of an address, lower-cased.
pub fn domain_of(email: &str) -> Option<String> {
    let (local, domain) = email.trim().rsplit_once('@')?;
    (!local.is_empty() && domain.contains('.')).then(|| domain.to_lowercase())
}

/// True when `domain` or a parent of it is on the list.
pub fn is_disposable(list: &HashSet<String>, domain: &str) -> bool {
    let mut d = domain;
    loop {
        if list.contains(d) {
            return true;
        }
        match d.split_once('.') {
            Some((_, rest)) if rest.contains('.') => d = rest,
            _ => return false,
        }
    }
}

/// The fingerprint line of an ASCII-armoured key is not in the armour; a
/// short, stable label is its first line of key data.
pub fn key_label(armored: &str) -> Option<String> {
    if !armored.contains("BEGIN PGP PUBLIC KEY BLOCK") {
        return None;
    }
    let comment = armored
        .lines()
        .find_map(|l| l.strip_prefix("Comment: "))
        .map(str::trim)
        .filter(|c| !c.is_empty());
    Some(comment.unwrap_or("public key").to_string())
}

#[async_trait]
impl Module for EmailCheck {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let email = event.data.trim().to_lowercase();
        let Some(domain) = domain_of(&email) else {
            return Ok(());
        };
        if !ctx.first_in_capped("email", email.as_str(), ctx.opt_usize("max_addresses", 200)) {
            return Ok(());
        }

        let list = self
            .disposable
            .get_or_init(|| async {
                let url = ctx
                    .opt("disposable_list")
                    .map(str::trim)
                    .filter(|u| !u.is_empty())?;
                match ctx.http.get(url).await {
                    Ok(r) if r.status == 200 => Some(
                        r.body
                            .lines()
                            .map(|l| l.trim().to_lowercase())
                            .filter(|l| !l.is_empty() && !l.starts_with('#'))
                            .collect(),
                    ),
                    _ => None,
                }
            })
            .await;
        if list.as_ref().is_some_and(|l| is_disposable(l, &domain)) {
            ctx.emit(
                "EMAILADDR_DISPOSABLE",
                format!("{email} ({domain} is a disposable-mail service)"),
                event,
            )
            .await;
        }

        // The domain's verdict is the same for every address on it: ask once.
        let dns = self
            .resolver
            .get_or_init(|| async {
                Dns::new(
                    Setup::new(crate::dns::public_servers())
                        .timeout(std::time::Duration::from_secs(4))
                        .attempts(2),
                )
            })
            .await;
        #[derive(Default)]
        struct Dead(std::sync::Mutex<std::collections::HashMap<String, bool>>);
        let dead = ctx.state::<Dead>();
        let known = dead.0.lock().unwrap().get(&domain).copied();
        let cannot_receive = match known {
            Some(v) => v,
            None => {
                // Only "the servers answered: none" for both counts. A timeout proves nothing.
                let no_mx = matches!(
                    dns.records(&domain, RecordType::MX).await,
                    Err(Failure::NoRecords)
                );
                let v = no_mx && matches!(dns.addresses(&domain).await, Err(Failure::NoRecords));
                dead.0.lock().unwrap().insert(domain.clone(), v);
                v
            }
        };
        if cannot_receive {
            ctx.emit(
                "EMAILADDR_UNDELIVERABLE",
                format!("{email} ({domain} has no mail server and no address)"),
                event,
            )
            .await;
            return Ok(());
        }

        if let Some(ks) = ctx
            .opt("keyserver")
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            let q: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
            let url = format!("{}/vks/v1/by-email/{q}", ks.trim_end_matches('/'));
            if let Some(r) = crate::source_answer("key server", ctx.http.get(&url).await)? {
                if let Some(label) = key_label(&r.body) {
                    ctx.emit("PGP_KEY", format!("{email}: {label} ({url})"), event)
                        .await;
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
    fn disposable_domains_and_their_subdomains() {
        let list: HashSet<String> = ["mailinator.com".to_string()].into();
        assert!(is_disposable(&list, "mailinator.com"));
        assert!(is_disposable(&list, "x.mailinator.com"));
        assert!(!is_disposable(&list, "notmailinator.com"));
        assert!(!is_disposable(&list, "com"));
    }

    #[test]
    fn reads_addresses_and_keys() {
        assert_eq!(domain_of("A@Example.COM").as_deref(), Some("example.com"));
        assert_eq!(domain_of("nope"), None);
        assert_eq!(domain_of("@example.com"), None);
        let key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: ABCD 1234\n\nxsBN\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(key_label(key).as_deref(), Some("ABCD 1234"));
        assert_eq!(key_label("No key found"), None);
    }
}
