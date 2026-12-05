//! Runs template-driven vulnerability checks against discovered web hosts.
//! Templates come from `spiderfootplus-templates` (bundled defaults plus an optional
//! directory). Each hit becomes a VULNERABILITY_* event sized by severity.

use crate::module_meta;
use async_trait::async_trait;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Template;
use std::sync::Arc;

pub struct TemplateScan {
    meta: ModuleMeta,
    templates: Arc<Vec<Template>>,
}

impl TemplateScan {
    pub fn new(templates: Vec<Template>) -> Self {
        Self {
            meta: module_meta! {
                name: "template_scan",
                summary: "Run template-driven vulnerability checks against web hosts",
                categories: ["Crawling and Scanning"],
                use_cases: [UseCase::Footprint, UseCase::Investigate],
                flags: ["invasive", "slow"],
                watched: ["LINKED_URL_INTERNAL"],
                produced: ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW", "VULNERABILITY_GENERAL"],
                options: [("templatedir", "", "Extra directory of templates to load (in addition to the built-in set)")],
                source: "Template checks"
            },
            templates: Arc::new(templates),
        }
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

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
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
        for tpl in self.templates.iter() {
            if ctx.is_cancelled() {
                break;
            }
            for hit in spiderfootplus_templates::run(tpl, &base, &ctx.http).await {
                let extra: String = hit
                    .extracted
                    .iter()
                    .map(|(k, v)| format!(" {k}={}", v.join(",")))
                    .collect();
                let data = format!(
                    "[{}] {} at {}{extra}",
                    hit.template_id, hit.name, hit.matched_url
                );
                let ev = Event::new(
                    ctx.scan_id,
                    hit.severity.event_type(),
                    data,
                    "template_scan",
                    Some(event),
                )
                .with_risk(hit.severity.risk());
                ctx.emit_event(ev).await;
            }
        }
        Ok(())
    }
}
