//! The legacy bridge end to end: Python modules found on disk, registered
//! and run by the real scan engine. Needs the `legacy` feature and a Python
//! with the packages in `modules/requirements.txt`:
//!
//!     cargo test -p spiderfootplus-python --features legacy
//!
//! Without the feature the bridge is an empty registrar; that is checked too.

use spiderfootplus_core::ModuleRegistry;
use std::path::{Path, PathBuf};

#[cfg(not(feature = "legacy"))]
#[test]
fn without_the_feature_no_python_module_is_registered() {
    let mut reg = ModuleRegistry::new();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules/legacy");
    assert!(!spiderfootplus_python::legacy_supported());
    assert_eq!(
        spiderfootplus_python::register_legacy(&mut reg, &dir, None).unwrap(),
        0
    );
    assert!(reg.is_empty());
}

/// The repository's own `modules/` folder.
#[allow(dead_code)]
fn repo_modules() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../modules")
}

#[cfg(feature = "legacy")]
mod legacy {
    use super::*;
    use spiderfootplus_core::scan::ScanRequest;
    use spiderfootplus_core::{GlobalConfig, ScanStatus, Scanner, Store, Target, UseCase};
    use spiderfootplus_python::{legacy_supported, register_legacy};
    use std::sync::Arc;

    const ECHO: &str = r#"
from spiderfoot import SpiderFootEvent, SpiderFootPlugin

class sfp_echo(SpiderFootPlugin):
    meta = {
        "name": "Echo",
        "summary": "Says back what it hears.",
        "useCases": ["Footprint", "Investigate", "Nonsense"],
        "categories": ["Passive DNS"],
        "dataSource": {"website": "https://echo.example"},
    }
    opts = {"limit": 10, "verify": True}
    optdescs = {"limit": "How many."}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["INTERNET_NAME"]

    def producedEvents(self):
        return ["IP_ADDRESS", "RAW_RIR_DATA"]

    def handleEvent(self, event):
        ip = SpiderFootEvent("IP_ADDRESS", "192.0.2.7", self.__name__, event)
        ip.confidence = 80
        ip.risk = 5
        self.notifyListeners(ip)
        note = "limit=%s verify=%s" % (self.opts["limit"], self.opts["verify"])
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", note, self.__name__, event))
"#;

    const RAISES: &str = r#"
from spiderfoot import SpiderFootEvent, SpiderFootPlugin

class sfp_raises(SpiderFootPlugin):
    meta = {"name": "Raises", "summary": "Fails on every event."}
    opts = {}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc

    def watchedEvents(self):
        return ["INTERNET_NAME"]

    def producedEvents(self):
        return ["IP_ADDRESS"]

    def handleEvent(self, event):
        self.notifyListeners(SpiderFootEvent("IP_ADDRESS", "192.0.2.66", self.__name__, event))
        raise RuntimeError("the source answered nonsense")
"#;

    const KEYED: &str = r#"
from spiderfoot import SpiderFootEvent, SpiderFootPlugin

class sfp_keyed(SpiderFootPlugin):
    meta = {"name": "Keyed", "summary": "Needs a key.", "flags": ["apikey"]}
    opts = {"api_key": ""}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["INTERNET_NAME"]

    def producedEvents(self):
        return ["RAW_RIR_DATA"]

    def handleEvent(self, event):
        # Says only whether it was given the key, never the key.
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", "key:%d" % len(self.opts["api_key"]), self.__name__, event))
"#;

    /// A throwaway `modules/` folder: the real shim next to `legacy/` holding
    /// the given module files. Removed when dropped.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(tag: &str, modules: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!(
                "sfp-bridge-{tag}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            copy_dir(&repo_modules().join("shim"), &root.join("shim"));
            std::fs::create_dir_all(root.join("legacy")).unwrap();
            for (name, src) in modules {
                std::fs::write(root.join("legacy").join(name), src).unwrap();
            }
            Self(root)
        }
        fn legacy(&self) -> PathBuf {
            self.0.join("legacy")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let (p, name) = (e.path(), e.file_name());
            if name == "__pycache__" {
                continue;
            }
            if p.is_dir() {
                copy_dir(&p, &to.join(&name));
            } else {
                std::fs::copy(&p, to.join(&name)).unwrap();
            }
        }
    }

    /// Scan example.com with `modules`; the scanner, the scan and how it ended.
    async fn scan(
        fx: &Fixture,
        cfg: GlobalConfig,
        modules: &[&str],
    ) -> (Arc<Scanner>, uuid::Uuid, ScanStatus) {
        let mut reg = ModuleRegistry::new();
        register_legacy(&mut reg, &fx.legacy(), None).unwrap();
        let scanner = Arc::new(Scanner::new(
            cfg,
            Store::open_for_tests().await.unwrap(),
            reg,
        ));
        let handle = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: modules.iter().map(|m| m.to_string()).collect(),
                resolve_deps: false,
            })
            .await
            .unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(120), handle.wait())
            .await
            .expect("the scan ends");
        (scanner, handle.id, status)
    }

    #[test]
    fn modules_are_found_described_and_marked_legacy() {
        assert!(legacy_supported());
        let fx = Fixture::new(
            "meta",
            &[
                ("sfp_echo.py", ECHO),
                ("sfp_keyed.py", KEYED),
                ("sfp_broken.py", "class sfp_broken(:\n"),
                ("helper.py", "raise RuntimeError('must not be imported')\n"),
            ],
        );
        let mut reg = ModuleRegistry::new();
        // The broken file is skipped with a warning; the rest still load.
        assert_eq!(register_legacy(&mut reg, &fx.legacy(), None).unwrap(), 2);
        assert!(reg.get("sfp_broken").is_none());

        let echo = reg.get("sfp_echo").unwrap();
        let meta = echo.meta();
        assert_eq!(meta.summary, "Says back what it hears.");
        assert_eq!(meta.watched, ["INTERNET_NAME"]);
        assert_eq!(meta.produced, ["IP_ADDRESS", "RAW_RIR_DATA"]);
        assert_eq!(meta.categories, ["Passive DNS"]);
        // Use cases the engine does not know are dropped, not an error.
        assert_eq!(meta.use_cases, [UseCase::Footprint, UseCase::Investigate]);
        assert_eq!(meta.source.as_deref(), Some("https://echo.example"));
        assert!(meta.flags.iter().any(|f| f == "legacy"));
        let limit = meta.options.iter().find(|o| o.key == "limit").unwrap();
        assert_eq!(limit.default, "10");
        assert_eq!(limit.description, "How many.");
        // Python objects are not written for concurrent calls.
        assert_eq!(echo.concurrency(), 1);

        let keyed = reg.get("sfp_keyed").unwrap().meta();
        assert!(keyed.needs_api_key());
        assert!(keyed.flags.iter().any(|f| f == "legacy"));
    }

    #[test]
    fn a_folder_that_does_not_exist_is_an_error() {
        let mut reg = ModuleRegistry::new();
        let nowhere = std::env::temp_dir().join("sfp-bridge-no-such-folder");
        assert!(register_legacy(&mut reg, &nowhere, None).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_python_module_runs_inside_a_scan() {
        let fx = Fixture::new("run", &[("sfp_echo.py", ECHO)]);
        let mut cfg = GlobalConfig::default();
        // An option set in the configuration reaches the module, typed.
        cfg.modules.insert(
            "sfp_echo".into(),
            [("limit".to_string(), "3".to_string())]
                .into_iter()
                .collect(),
        );
        let (scanner, id, status) = scan(&fx, cfg, &["sfp_echo"]).await;
        assert_eq!(status, ScanStatus::Finished);

        let events = scanner.store.events(id, None, 100, 0).await.unwrap();
        let ip = events
            .iter()
            .find(|e| e.event_type == "IP_ADDRESS")
            .expect("the module's address");
        assert_eq!(ip.data, "192.0.2.7");
        assert_eq!(ip.module, "sfp_echo");
        // What the module set on its event survives the crossing.
        assert_eq!((ip.confidence, ip.risk), (80, 5));
        let note = events
            .iter()
            .find(|e| e.event_type == "RAW_RIR_DATA")
            .unwrap();
        assert_eq!(note.data, "limit=3 verify=True");
        // Each event is linked to the one that caused it.
        let parent = events.iter().find(|e| Some(e.id) == ip.source_id).unwrap();
        assert_eq!(parent.event_type, "INTERNET_NAME");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_module_that_raises_is_counted_and_the_scan_goes_on() {
        let fx = Fixture::new("raise", &[("sfp_echo.py", ECHO), ("sfp_raises.py", RAISES)]);
        let (scanner, id, status) =
            scan(&fx, GlobalConfig::default(), &["sfp_echo", "sfp_raises"]).await;
        assert_eq!(status, ScanStatus::Finished);
        let stats = scanner.store.module_stats(id).await.unwrap();
        let of = |name: &str| stats.iter().find(|s| s.module == name).unwrap();
        assert!(of("sfp_raises").errors >= 1);
        assert_eq!(of("sfp_echo").errors, 0);
        let events = scanner
            .store
            .events(id, Some("IP_ADDRESS"), 100, 0)
            .await
            .unwrap();
        // The other module's results are there, and so is what the failing
        // one had reported before it raised.
        assert!(events.iter().any(|e| e.data == "192.0.2.7"));
        // The reason is in the scan's log, as one line.
        let log = scanner.store.logs(id, 100).await.unwrap();
        let line = log
            .iter()
            .map(|l| l.message.as_str())
            .find(|m| m.contains("the source answered nonsense"))
            .expect("the error is logged");
        assert!(!line.contains("Traceback"), "{line}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_keyed_module_runs_only_with_a_key() {
        let fx = Fixture::new("key", &[("sfp_keyed.py", KEYED), ("sfp_echo.py", ECHO)]);
        // Without a key the module is skipped at setup, with the reason in
        // the log, and the rest of the scan runs.
        let both = ["sfp_keyed", "sfp_echo"];
        let (scanner, id, status) = scan(&fx, GlobalConfig::default(), &both).await;
        assert_eq!(status, ScanStatus::Finished);
        let raw = scanner
            .store
            .events(id, Some("RAW_RIR_DATA"), 10, 0)
            .await
            .unwrap();
        assert!(raw.iter().all(|e| e.module == "sfp_echo"), "{raw:?}");
        let log = scanner.store.logs(id, 100).await.unwrap();
        assert!(log.iter().any(|l| l
            .message
            .contains("sfp_keyed skipped: no API key configured")));

        let mut cfg = GlobalConfig::default();
        cfg.api_keys
            .insert("sfp_keyed".into(), "secret-key-1".into());
        let (scanner, id, status) = scan(&fx, cfg, &["sfp_keyed"]).await;
        assert_eq!(status, ScanStatus::Finished);
        let raw = scanner
            .store
            .events(id, Some("RAW_RIR_DATA"), 10, 0)
            .await
            .unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].data, "key:12");
    }

    #[test]
    fn every_shipped_legacy_module_registers() {
        let dir = repo_modules().join("legacy");
        let files = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("sfp_") && n.ends_with(".py")
            })
            .count();
        let mut reg = ModuleRegistry::new();
        let n = register_legacy(&mut reg, &dir, None).unwrap();
        assert_eq!(n, files, "a shipped module failed to load");
        // Everything a legacy module watches or emits is a known event type.
        let types = spiderfootplus_core::EventTypes::global();
        for meta in reg.metas() {
            for t in meta.watched.iter().chain(&meta.produced) {
                assert!(
                    t == "*" || types.get(t).is_some(),
                    "{}: unknown event type {t}",
                    meta.name
                );
            }
        }
    }
}
