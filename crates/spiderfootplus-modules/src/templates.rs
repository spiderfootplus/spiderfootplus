//! Runs template-driven vulnerability checks against discovered web hosts,
//! and the templates' `dns` questions against discovered host names.
//! Templates come from `spiderfootplus-templates`: the bundled defaults plus,
//! when `templatedir` is set, the templates imported from that directory for
//! this scan. Each hit becomes a VULNERABILITY_* event sized by severity.

use crate::dns::{Dns, Setup};
use crate::module_meta;
use async_trait::async_trait;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Template;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::OnceCell;

/// Longest extracted value shown in a finding, and how many per extractor.
const SHOWN_CHARS: usize = 120;
const SHOWN_VALUES: usize = 5;

/// The templates of one scan, when `templatedir` adds to the bundled set.
#[derive(Default)]
struct ScanTemplates(OnceLock<Arc<Vec<Template>>>);

/// The text of a finding: which template fired where, the named matchers
/// that passed and what the extractors found.
pub fn describe(hit: &spiderfootplus_templates::Hit) -> String {
    let mut data = format!("[{}] {} at {}", hit.template_id, hit.name, hit.matched_url);
    if !hit.matchers.is_empty() {
        data.push_str(&format!(" ({})", hit.matchers.join(", ")));
    }
    for (name, values) in &hit.extracted {
        let shown: Vec<String> = values
            .iter()
            .take(SHOWN_VALUES)
            .map(|v| {
                let mut v: String = v.chars().filter(|c| !c.is_control()).collect();
                if v.chars().count() > SHOWN_CHARS {
                    v = v.chars().take(SHOWN_CHARS).collect::<String>() + "…";
                }
                v
            })
            .collect();
        data.push_str(&format!(" {name}={}", shown.join(",")));
        if values.len() > SHOWN_VALUES {
            data.push_str(&format!(",… ({} in all)", values.len()));
        }
    }
    data
}

pub struct TemplateScan {
    meta: ModuleMeta,
    templates: Arc<Vec<Template>>,
    /// For the templates' `dns` questions; set up when the first is asked.
    resolver: Arc<OnceCell<Dns>>,
    servers: Vec<IpAddr>,
    port: u16,
    timeout: Duration,
}

impl TemplateScan {
    pub fn new(templates: Vec<Template>) -> Self {
        Self {
            meta: module_meta! {
                name: "template_scan",
                summary: "Run template-driven vulnerability checks against web hosts, DNS names, port banners and certificates",
                categories: ["Crawling and Scanning"],
                use_cases: [UseCase::Footprint, UseCase::Investigate],
                flags: ["invasive", "slow"],
                watched: ["LINKED_URL_INTERNAL", "INTERNET_NAME", "TCP_PORT_OPEN_BANNER", "SSL_CERTIFICATE_RAW"],
                produced: ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW", "VULNERABILITY_GENERAL"],
                options: [("templatedir", "", "Directory of your own or imported templates to run on top of the built-in set")],
                source: "Template checks"
            },
            templates: Arc::new(templates),
            resolver: Arc::new(OnceCell::new()),
            servers: crate::dns::public_servers(),
            port: 53,
            timeout: Duration::from_secs(4),
        }
    }

    /// Ask specific name servers the templates' `dns` questions (tests
    /// point this at a server of their own).
    pub fn with_nameservers(mut self, servers: Vec<IpAddr>, port: u16, timeout: Duration) -> Self {
        self.servers = servers;
        self.port = port;
        self.timeout = timeout;
        self
    }

    async fn resolver(&self) -> &Dns {
        self.resolver
            .get_or_init(|| async {
                Dns::new(
                    Setup::new(self.servers.clone())
                        .port(self.port)
                        .timeout(self.timeout)
                        .attempts(2),
                )
            })
            .await
    }

    async fn report(&self, hit: spiderfootplus_templates::Hit, event: &Event, ctx: &ModuleCtx) {
        let ev = Event::new(
            ctx.scan_id,
            hit.severity.event_type(),
            describe(&hit),
            "template_scan",
            Some(event),
        )
        .with_risk(hit.severity.risk());
        ctx.emit_event(ev).await;
    }
}

impl Default for TemplateScan {
    fn default() -> Self {
        Self::new(spiderfootplus_templates::bundled())
    }
}

#[async_trait]
impl Module for TemplateScan {
    /// Each handler runs every template against a host.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &self.meta
    }

    /// Import the templates of `templatedir` for this scan. A directory
    /// that is not there stops the module with the reason; a file the engine
    /// cannot run is left out and named in the log.
    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let dir = ctx
            .opt("templatedir")
            .unwrap_or_default()
            .trim()
            .to_string();
        if dir.is_empty() {
            return Ok(());
        }
        let path = std::path::PathBuf::from(&dir);
        if !path.exists() {
            anyhow::bail!("templatedir {dir} does not exist");
        }
        let (extra, report) = tokio::task::spawn_blocking(move || {
            spiderfootplus_templates::import::import_dir(&path)
        })
        .await?;
        for (file, why) in &report.skipped {
            tracing::warn!(file = %file, reason = %why, "template not loaded");
        }
        if extra.is_empty() {
            anyhow::bail!(
                "templatedir {dir} has no template the engine can run ({} left out; `spiderfootplus templates --dir {dir}` lists the reasons)",
                report.skipped.len()
            );
        }
        tracing::info!(
            loaded = extra.len(),
            skipped = report.skipped.len(),
            "templates loaded from {dir}"
        );
        let all = spiderfootplus_templates::with_extra(self.templates.to_vec(), extra);
        let _ = ctx.state::<ScanTemplates>().0.set(Arc::new(all));
        Ok(())
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let templates = ctx
            .state::<ScanTemplates>()
            .0
            .get()
            .cloned()
            .unwrap_or_else(|| self.templates.clone());
        if event.event_type == "INTERNET_NAME" {
            // A host name: the templates' `dns` questions, once per name.
            let host = event.data.trim().trim_end_matches('.').to_ascii_lowercase();
            let asking: Vec<&Template> = templates.iter().filter(|t| !t.dns.is_empty()).collect();
            if asking.is_empty() || host.is_empty() || !ctx.first_in("dns", host.clone()) {
                return Ok(());
            }
            let dns = self.resolver().await;
            for tpl in asking {
                if ctx.is_cancelled() {
                    break;
                }
                for hit in spiderfootplus_templates::run_dns(tpl, &host, dns).await {
                    self.report(hit, event, ctx).await;
                }
            }
            return Ok(());
        }
        if event.event_type == "SSL_CERTIFICATE_RAW" {
            // The certificate `tls_cert` fetched. The templates' `ssl`
            // entries read it; no connection is opened here.
            for tpl in templates.iter().filter(|t| !t.ssl.is_empty()) {
                for hit in spiderfootplus_templates::run_ssl(tpl, &event.data) {
                    self.report(hit, event, ctx).await;
                }
            }
            return Ok(());
        }
        if event.event_type == "TCP_PORT_OPEN_BANNER" {
            // "address banner", as the port scan reports it. The templates'
            // `tcp` entries read it; nothing is sent to the port.
            let Some((address, banner)) = event.data.split_once(' ') else {
                return Ok(());
            };
            for tpl in templates.iter().filter(|t| !t.tcp.is_empty()) {
                for hit in spiderfootplus_templates::run_tcp(tpl, address, banner) {
                    self.report(hit, event, ctx).await;
                }
            }
            return Ok(());
        }
        // Act once per host root to avoid re-running every template on every URL.
        let Ok(u) = url::Url::parse(&event.data) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let base = match u.port() {
            Some(p) => format!("{}://{}:{p}", u.scheme(), u.host_str().unwrap_or_default()),
            None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default()),
        };
        for tpl in templates.iter().filter(|t| !t.requests.is_empty()) {
            if ctx.is_cancelled() {
                break;
            }
            for hit in spiderfootplus_templates::run(tpl, &base, &ctx.http).await {
                self.report(hit, event, ctx).await;
            }
        }
        Ok(())
    }
}
