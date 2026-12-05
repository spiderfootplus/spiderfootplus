//! Legacy module bridge.
//!
//! With the `legacy` feature, every `sfp_*.py` in the configured directory
//! becomes a `Module` whose `handle()` runs the Python `handleEvent` under
//! the GIL on a blocking thread and feeds the captured events back into the
//! Rust event bus. Without the feature this crate is an empty registrar, so
//! the default binary has no Python dependency at all.

use spiderfootplus_core::ModuleRegistry;
use std::path::Path;

/// Register legacy modules found in `dir`. Returns how many were loaded.
pub fn register_legacy(
    reg: &mut ModuleRegistry,
    dir: &Path,
    proxy: Option<&str>,
) -> anyhow::Result<usize> {
    #[cfg(feature = "legacy")]
    {
        imp::register(reg, dir, proxy)
    }
    #[cfg(not(feature = "legacy"))]
    {
        let _ = (reg, dir, proxy);
        tracing::warn!("built without the `legacy` feature; Python modules are not available");
        Ok(0)
    }
}

pub fn legacy_supported() -> bool {
    cfg!(feature = "legacy")
}

#[cfg(feature = "legacy")]
mod imp {
    use async_trait::async_trait;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList, PyModule};
    use serde::Deserialize;
    use spiderfootplus_core::module::{ModuleMeta, OptionSpec};
    use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleRegistry, UseCase};
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    const BRIDGE_SRC: &str = include_str!("../../../modules/shim/bridge.py");

    #[derive(Deserialize)]
    struct Discovered {
        name: String,
        #[serde(default)]
        summary: String,
        #[serde(default)]
        categories: Vec<String>,
        #[serde(default)]
        use_cases: Vec<String>,
        #[serde(default)]
        flags: Vec<String>,
        #[serde(default)]
        watched: Vec<String>,
        #[serde(default)]
        produced: Vec<String>,
        #[serde(default)]
        options: Vec<OptionSpec>,
        #[serde(default)]
        source: Option<String>,
        error: Option<String>,
    }

    #[derive(Deserialize)]
    struct Emitted {
        #[serde(rename = "type")]
        event_type: String,
        data: String,
        confidence: u8,
        visibility: u8,
        risk: u8,
    }

    #[derive(Deserialize)]
    struct HandleResult {
        error: Option<String>,
        events: Vec<Emitted>,
    }

    fn bridge<'py>(py: Python<'py>, shim_dir: &Path) -> PyResult<Bound<'py, PyModule>> {
        let sys = py.import("sys")?;
        let path = sys.getattr("path")?.cast_into::<PyList>()?;
        let shim = shim_dir.to_string_lossy().to_string();
        if !path
            .iter()
            .any(|p| p.extract::<String>().map(|s| s == shim).unwrap_or(false))
        {
            path.insert(0, shim.as_str())?;
        }
        let src = std::ffi::CString::new(BRIDGE_SRC)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        PyModule::from_code(py, &src, c"bridge.py", c"bs_bridge")
    }

    pub fn register(
        reg: &mut ModuleRegistry,
        dir: &Path,
        proxy: Option<&str>,
    ) -> anyhow::Result<usize> {
        let dir = dir.canonicalize()?;
        let shim = dir
            .parent()
            .map(|p| p.join("shim"))
            .unwrap_or_else(|| PathBuf::from("modules/shim"));
        let json: String = Python::attach(|py| -> PyResult<String> {
            let b = bridge(py, &shim)?;
            let found = b
                .getattr("discover")?
                .call1((dir.to_string_lossy().to_string(),))?;
            let json = py.import("json")?.getattr("dumps")?.call1((found,))?;
            json.extract()
        })
        .map_err(|e| anyhow::anyhow!("python bridge failed: {e}"))?;
        let found: Vec<Discovered> = serde_json::from_str(&json)?;
        let mut n = 0;
        for d in found {
            if let Some(err) = d.error {
                tracing::warn!(module = %d.name, "legacy module skipped: {err}");
                continue;
            }
            let use_cases = d
                .use_cases
                .iter()
                .filter_map(|u| match u.as_str() {
                    "Passive" => Some(UseCase::Passive),
                    "Footprint" => Some(UseCase::Footprint),
                    "Investigate" => Some(UseCase::Investigate),
                    _ => None,
                })
                .collect();
            let mut flags = d.flags;
            flags.push("legacy".into());
            let meta = ModuleMeta {
                name: d.name,
                summary: d.summary,
                categories: d.categories,
                use_cases,
                flags,
                watched: d.watched,
                produced: d.produced,
                options: d.options,
                source: d.source,
            };
            reg.register(Arc::new(LegacyModule {
                meta,
                dir: dir.clone(),
                shim: shim.clone(),
                proxy: proxy.map(str::to_string),
                runners: Mutex::new(HashMap::new()),
            }));
            n += 1;
        }
        Ok(n)
    }

    pub struct LegacyModule {
        meta: ModuleMeta,
        dir: PathBuf,
        shim: PathBuf,
        proxy: Option<String>,
        runners: Mutex<HashMap<Uuid, Py<PyAny>>>,
    }

    #[async_trait]
    impl Module for LegacyModule {
        /// Legacy modules keep per-run state in Python objects that are not
        /// written for concurrent calls, and all share one interpreter lock.
        fn concurrency(&self) -> usize {
            1
        }

        fn meta(&self) -> &ModuleMeta {
            &self.meta
        }

        async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
            if self.meta.needs_api_key() && ctx.opt("api_key").map(|k| k.is_empty()).unwrap_or(true)
            {
                anyhow::bail!("no API key configured");
            }
            let (dir, shim, name, proxy) = (
                self.dir.clone(),
                self.shim.clone(),
                self.meta.name.clone(),
                self.proxy.clone(),
            );
            let target = ctx.target.clone();
            let opts: Vec<(String, String)> = ctx
                .opts
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let runner = tokio::task::spawn_blocking(move || {
                Python::attach(|py| -> PyResult<Py<PyAny>> {
                    let b = bridge(py, &shim)?;
                    let d = PyDict::new(py);
                    for (k, v) in opts {
                        d.set_item(k, v)?;
                    }
                    let r = b.getattr("Runner")?.call1((
                        dir.to_string_lossy().to_string(),
                        name,
                        target.value.clone(),
                        target.event_type(),
                        d,
                        proxy.unwrap_or_default(),
                    ))?;
                    if r.getattr("setup_error")?.extract::<bool>()? {
                        return Err(pyo3::exceptions::PyRuntimeError::new_err(
                            "module entered error state during setup",
                        ));
                    }
                    Ok(r.unbind())
                })
            })
            .await?
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            self.runners.lock().unwrap().insert(ctx.scan_id, runner);
            Ok(())
        }

        async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
            let runner = match self.runners.lock().unwrap().get(&ctx.scan_id) {
                Some(r) => Python::attach(|py| r.clone_ref(py)),
                None => return Ok(()),
            };
            let (t, d, m, on_t) = (
                event.event_type.clone(),
                event.data.clone(),
                event.module.clone(),
                event.on_target,
            );
            let json: String = tokio::task::spawn_blocking(move || {
                Python::attach(|py| -> PyResult<String> {
                    let r = runner.bind(py).getattr("handle")?.call1((t, d, m, on_t))?;
                    py.import("json")?.getattr("dumps")?.call1((r,))?.extract()
                })
            })
            .await?
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let res: HandleResult = serde_json::from_str(&json)?;
            for e in res.events {
                let ev = Event::new(
                    ctx.scan_id,
                    e.event_type,
                    e.data,
                    self.meta.name.clone(),
                    Some(event),
                )
                .with_confidence(e.confidence)
                .with_visibility(e.visibility)
                .with_risk(e.risk);
                ctx.emit_event(ev).await;
            }
            if let Some(err) = res.error {
                anyhow::bail!("{}", err.lines().last().unwrap_or("python error"));
            }
            Ok(())
        }
    }
}
