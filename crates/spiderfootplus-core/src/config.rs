//! Configuration. Global options apply to the engine; module options are a
//! flat string map per module (the same shape the legacy modules use, so legacy
//! modules' `opts` dicts map 1:1).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub type ModuleOptions = BTreeMap<String, String>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalConfig {
    /// SQLite file. `:memory:` is allowed for tests.
    pub database: PathBuf,
    /// Max module handlers running at once across the whole scan.
    pub max_concurrency: usize,
    /// Events a module may handle at once (also capped by each module's own
    /// limit). 1 handles every module's events strictly one at a time.
    pub module_concurrency: usize,
    /// Depth of the event bus modules emit into before back-pressure kicks in.
    pub queue_depth: usize,
    /// Memory, in MiB, that events waiting for modules may hold. Past it,
    /// waiting events are kept in the database only and read back when their
    /// turn comes. 0 means no limit.
    pub queue_memory_mb: usize,
    /// Longest one module may work on one event, in seconds. A handler that
    /// runs longer is abandoned and logged as an error; what it had already
    /// reported is kept. 0 means no limit.
    pub handler_timeout_secs: u64,
    /// Longest a scan may run, in seconds. It then stops with what it has,
    /// like a scan stopped by hand. 0 means no limit.
    pub max_scan_secs: u64,
    /// `serve` deletes ended scans older than this many days, always keeping
    /// the newest scan of each target. 0 keeps everything.
    pub retention_days: u64,
    pub http_timeout_secs: u64,
    /// HTTP requests in flight to one host at once, across every module.
    pub per_host_limit: usize,
    /// Retries for a request a data source refused with 429 or 503, or that
    /// failed to connect. Waits honour `Retry-After`. 0 disables retries.
    pub http_retries: u32,
    /// Largest response body read, in bytes; the rest is dropped.
    pub max_body_bytes: usize,
    pub user_agent: String,
    /// Optional proxy URL (http://, https://, socks5://). Tor is just a socks5 proxy.
    pub proxy: Option<String>,
    pub dns_servers: Vec<String>,
    /// Per-module option overrides: { "sfp_dnsresolve": { "validatereverse": "true" } }
    pub modules: BTreeMap<String, ModuleOptions>,
    /// API keys by module name; merged into that module's options as `api_key`.
    pub api_keys: BTreeMap<String, String>,
    /// Where the legacy Python modules live (used by the python bridge).
    pub legacy_modules_dir: Option<PathBuf>,
    /// Hosts and addresses to leave alone (`skip`) or to stay within (`only`).
    pub scope: crate::scope::Scope,
}

/// The file name of the config file that is found without `-c`.
pub const CONFIG_FILE: &str = "spiderfootplus.yaml";
/// Default scan database file name.
pub const DATABASE_FILE: &str = "spiderfootplus.db";

/// Where scan data lives by default: `SPIDERFOOTPLUS_DATA_DIR`, else the
/// per-user data folder (e.g. `~/.local/share/spiderfootplus`,
/// `%LOCALAPPDATA%\spiderfootplus\data`). None when neither can be resolved.
pub fn data_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("SPIDERFOOTPLUS_DATA_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    directories::ProjectDirs::from("", "", "spiderfootplus")
        .map(|pd| pd.data_local_dir().to_path_buf())
}

/// The default scan database: a `spiderfootplus.db` already in the current
/// folder keeps being used; otherwise the one in [`data_dir`], so every folder
/// sees the same scans.
pub fn default_database() -> PathBuf {
    let here = PathBuf::from(DATABASE_FILE);
    if here.exists() {
        return here;
    }
    match data_dir() {
        Some(d) => d.join(DATABASE_FILE),
        None => here,
    }
}

/// The per-user config file: `spiderfootplus.yaml` in the configuration
/// folder that also holds the key store and saved profiles.
pub fn user_config_file() -> Option<PathBuf> {
    crate::keystore::default_dir()
        .ok()
        .map(|d| d.join(CONFIG_FILE))
}

/// The config file to use when none is given: `./spiderfootplus.yaml`, else
/// the per-user one, whichever exists first.
pub fn find_config() -> Option<PathBuf> {
    let here = PathBuf::from(CONFIG_FILE);
    if here.is_file() {
        return Some(here);
    }
    user_config_file().filter(|p| p.is_file())
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            // ./spiderfootplus.db when there is one, else the per-user data folder.
            database: default_database(),
            max_concurrency: 64,
            module_concurrency: crate::module::DEFAULT_MODULE_CONCURRENCY,
            queue_depth: 10_000,
            queue_memory_mb: 256,
            handler_timeout_secs: 1800,
            max_scan_secs: 0,
            retention_days: 0,
            http_timeout_secs: 20,
            per_host_limit: 4,
            http_retries: 2,
            max_body_bytes: 10 * 1024 * 1024,
            user_agent: format!("Spiderfootplus/{}", env!("CARGO_PKG_VERSION")),
            proxy: None,
            dns_servers: vec![],
            modules: BTreeMap::new(),
            api_keys: BTreeMap::new(),
            legacy_modules_dir: None,
            scope: Default::default(),
        }
    }
}

impl GlobalConfig {
    /// Load from a YAML file, then overlay `SPIDERFOOTPLUS_*` environment variables.
    /// Env form: `SPIDERFOOTPLUS_API_KEY_SHODAN=...`, `SPIDERFOOTPLUS_DATABASE=...`, `SPIDERFOOTPLUS_PROXY=...`.
    pub fn load(path: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let mut cfg = match path {
            Some(p) if p.exists() => crate::yaml::from_str(&std::fs::read_to_string(p)?)
                .map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?,
            _ => Self::default(),
        };
        cfg.overlay(std::env::vars());
        Ok(cfg)
    }

    /// Lay `SPIDERFOOTPLUS_*` variables over the settings. A variable set to
    /// nothing (a blank field on a hosting platform, `VAR=` in an env file)
    /// is one that is not set: it never empties a setting.
    fn overlay(&mut self, vars: impl IntoIterator<Item = (String, String)>) {
        let cfg = self;
        for (k, v) in vars {
            if v.trim().is_empty() {
                continue;
            }
            if let Some(rest) = k.strip_prefix("SPIDERFOOTPLUS_API_KEY_") {
                cfg.api_keys.insert(rest.to_lowercase(), v);
            } else if k == "SPIDERFOOTPLUS_DATABASE" {
                cfg.database = PathBuf::from(v);
            } else if k == "SPIDERFOOTPLUS_PROXY" {
                cfg.proxy = Some(v);
            } else if k == "SPIDERFOOTPLUS_MAX_CONCURRENCY" {
                if let Ok(n) = v.parse() {
                    cfg.max_concurrency = n;
                }
            } else if k == "SPIDERFOOTPLUS_MODULE_CONCURRENCY" {
                if let Ok(n) = v.parse() {
                    cfg.module_concurrency = n;
                }
            } else if k == "SPIDERFOOTPLUS_HANDLER_TIMEOUT" {
                if let Ok(n) = v.parse() {
                    cfg.handler_timeout_secs = n;
                }
            } else if k == "SPIDERFOOTPLUS_MAX_TIME" {
                if let Ok(n) = v.parse() {
                    cfg.max_scan_secs = n;
                }
            } else if k == "SPIDERFOOTPLUS_RETENTION_DAYS" {
                if let Ok(n) = v.parse() {
                    cfg.retention_days = n;
                }
            } else if k == "SPIDERFOOTPLUS_LEGACY_MODULES" {
                cfg.legacy_modules_dir = Some(PathBuf::from(v));
            }
        }
    }

    /// Effective options for one module: module defaults, then config
    /// overrides, then an API key if one is configured.
    pub fn options_for(&self, module: &str, defaults: &ModuleOptions) -> ModuleOptions {
        let mut opts = defaults.clone();
        if let Some(over) = self.modules.get(module) {
            opts.extend(over.clone());
        }
        let short = module.strip_prefix("sfp_").unwrap_or(module);
        if let Some(key) = self
            .api_keys
            .get(short)
            .or_else(|| self.api_keys.get(module))
        {
            opts.insert("api_key".into(), key.clone());
        }
        opts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn environment_variables_lie_over_the_settings() {
        let mut cfg = GlobalConfig::default();
        cfg.overlay(vars(&[
            ("SPIDERFOOTPLUS_DATABASE", "postgres://u:p@db:5432/scans"),
            ("SPIDERFOOTPLUS_API_KEY_SHODAN", "k1"),
            ("SPIDERFOOTPLUS_RETENTION_DAYS", "90"),
            ("PATH", "/usr/bin"),
        ]));
        assert_eq!(cfg.database, PathBuf::from("postgres://u:p@db:5432/scans"));
        assert_eq!(cfg.api_keys.get("shodan").map(String::as_str), Some("k1"));
        assert_eq!(cfg.retention_days, 90);
    }

    #[test]
    fn a_variable_set_to_nothing_changes_nothing() {
        // A hosting platform's blank field and `VAR=` in an env file both
        // arrive as an empty value. It must not empty the database path,
        // set an empty proxy or count as an API key.
        let mut cfg = GlobalConfig {
            proxy: Some("socks5://127.0.0.1:9050".into()),
            ..GlobalConfig::default()
        };
        let before = cfg.database.clone();
        cfg.overlay(vars(&[
            ("SPIDERFOOTPLUS_DATABASE", ""),
            ("SPIDERFOOTPLUS_PROXY", "  "),
            ("SPIDERFOOTPLUS_API_KEY_SHODAN", ""),
            ("SPIDERFOOTPLUS_LEGACY_MODULES", ""),
        ]));
        assert_eq!(cfg.database, before);
        assert_eq!(cfg.proxy.as_deref(), Some("socks5://127.0.0.1:9050"));
        assert!(cfg.api_keys.is_empty());
        assert_eq!(
            cfg.legacy_modules_dir,
            GlobalConfig::default().legacy_modules_dir
        );
    }

    /// `init` writes this file, and it is now found without -c, so it must
    /// parse and must not change any default.
    #[test]
    fn the_starter_config_parses_and_keeps_the_defaults() {
        let starter = include_str!(env!("SFP_EXAMPLE_CONFIG"));
        let cfg: GlobalConfig = crate::yaml::from_str(starter).expect("starter config parses");
        let def = GlobalConfig::default();
        assert_eq!(cfg.database, def.database);
        assert_eq!(cfg.max_concurrency, def.max_concurrency);
        assert_eq!(cfg.http_timeout_secs, def.http_timeout_secs);
        assert_eq!(cfg.module_concurrency, def.module_concurrency);
        assert_eq!(cfg.per_host_limit, def.per_host_limit);
        assert_eq!(cfg.http_retries, def.http_retries);
        assert_eq!(cfg.handler_timeout_secs, def.handler_timeout_secs);
        assert_eq!(cfg.max_scan_secs, def.max_scan_secs);
        assert_eq!(cfg.queue_memory_mb, def.queue_memory_mb);
        assert_eq!(cfg.retention_days, def.retention_days);
        assert!(cfg.modules.is_empty());
        assert!(cfg.api_keys.is_empty());
        assert!(cfg.legacy_modules_dir.is_none());
    }
}
