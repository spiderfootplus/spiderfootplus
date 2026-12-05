//! Engine, correlation and storage benchmarks on synthetic data. Ignored by
//! default; run with
//!
//! ```sh
//! cargo test --release -p spiderfootplus-core --test bench -- --ignored --nocapture --test-threads 1
//! ```
//!
//! The scan benchmark simulates network latency with sleeps, so it measures
//! how well the engine overlaps waiting, not how fast any real source is.

use async_trait::async_trait;
use spiderfootplus_core::module::{Module, ModuleCtx, ModuleMeta};
use spiderfootplus_core::scan::{ScanRequest, ScanStatus};
use spiderfootplus_core::store::ScanRecord;
use spiderfootplus_core::{Event, GlobalConfig, ModuleRegistry, Scanner, Store, Target};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

fn meta(name: &str, watched: &str, produced: &[&str]) -> ModuleMeta {
    ModuleMeta {
        name: name.into(),
        summary: "bench".into(),
        categories: vec![],
        use_cases: vec![],
        flags: vec![],
        watched: vec![watched.into()],
        produced: produced.iter().map(|s| s.to_string()).collect(),
        options: vec![],
        source: None,
    }
}

/// Emits `n` sub-domains of the target, as a certificate log would.
struct Subdomains(ModuleMeta, usize);
#[async_trait]
impl Module for Subdomains {
    fn meta(&self) -> &ModuleMeta {
        &self.0
    }
    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if event.module != "spiderfootplus" {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        for i in 0..self.1 {
            ctx.emit("INTERNET_NAME", format!("h{i}.example.com"), event)
                .await;
        }
        Ok(())
    }
}

/// Waits `ms` per event, then emits `out` events derived from it.
struct Lookup {
    meta: ModuleMeta,
    ms: u64,
    out: Vec<(&'static str, &'static str)>,
}
#[async_trait]
impl Module for Lookup {
    fn meta(&self) -> &ModuleMeta {
        &self.meta
    }
    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if !event.data.starts_with('h') && self.meta.watched[0] == "INTERNET_NAME" {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(self.ms)).await;
        let n: u32 = event
            .data
            .trim_start_matches('h')
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(event.data.len() as u32);
        for (ty, prefix) in &self.out {
            let data = match *ty {
                "IP_ADDRESS" => format!("10.{}.{}.{}", n / 65536 % 256, n / 256 % 256, n % 256),
                _ => format!("{prefix}{}", event.data),
            };
            ctx.emit(ty, data, event).await;
        }
        Ok(())
    }
}

fn temp_db(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sfp-bench-{name}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("bench.db")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_scan() {
    let hosts = 400;
    let mut reg = ModuleRegistry::new();
    reg.register(Arc::new(Subdomains(
        meta("subdomains", "INTERNET_NAME", &["INTERNET_NAME"]),
        hosts,
    )));
    // DNS-like: 20ms per name, one address each.
    reg.register(Arc::new(Lookup {
        meta: meta("resolve", "INTERNET_NAME", &["IP_ADDRESS"]),
        ms: 20,
        out: vec![("IP_ADDRESS", "")],
    }));
    // HTTP-like: 60ms per name, status and banner.
    reg.register(Arc::new(Lookup {
        meta: meta("probe", "INTERNET_NAME", &["HTTP_CODE", "WEBSERVER_BANNER"]),
        ms: 60,
        out: vec![("HTTP_CODE", "200 "), ("WEBSERVER_BANNER", "nginx ")],
    }));
    // Intel-like: 40ms per address.
    reg.register(Arc::new(Lookup {
        meta: meta("intel", "IP_ADDRESS", &["GEOINFO"]),
        ms: 40,
        out: vec![("GEOINFO", "Somewhere ")],
    }));
    let store = Store::open(&temp_db("scan")).await.unwrap();
    let cfg = GlobalConfig {
        database: ":memory:".into(),
        ..Default::default()
    };
    let scanner = Scanner::new(cfg, store.clone(), reg);
    let started = Instant::now();
    let h = scanner
        .start(ScanRequest {
            name: None,
            target: Target::parse("example.com").unwrap(),
            modules: vec![
                "subdomains".into(),
                "resolve".into(),
                "probe".into(),
                "intel".into(),
            ],
            resolve_deps: false,
        })
        .await
        .unwrap();
    let status = h.wait().await;
    let took = started.elapsed();
    assert_eq!(status, ScanStatus::Finished);
    let n = store.all_events(h.id).await.unwrap().len();
    println!(
        "bench_scan: {hosts} hosts, {n} events in {:.2}s ({:.0} events/s)",
        took.as_secs_f64(),
        n as f64 / took.as_secs_f64()
    );
}

/// Events shaped like a real attack-surface scan.
fn synthetic_events(scan: Uuid, hosts: usize) -> Vec<Event> {
    let root = Event::root(scan, "example.com");
    let mut evs = vec![root.clone()];
    for i in 0..hosts {
        let host = Event::new(
            scan,
            "INTERNET_NAME",
            format!("h{i}.example.com"),
            "m",
            Some(&root),
        );
        let ip = Event::new(
            scan,
            "IP_ADDRESS",
            format!("10.0.{}.{}", i / 250 % 250, i % 250),
            "m",
            Some(&host),
        );
        let port = Event::new(
            scan,
            "TCP_PORT_OPEN",
            format!("10.0.{}.{}:{}", i / 250 % 250, i % 250, 20 + i % 60),
            "m",
            Some(&ip),
        );
        let banner = Event::new(
            scan,
            "WEBSERVER_BANNER",
            format!("nginx/1.{}", i % 20),
            "m",
            Some(&host),
        );
        let code = Event::new(scan, "HTTP_CODE", "200", "m", Some(&host));
        let soft = Event::new(
            scan,
            "SOFTWARE_USED",
            format!("WordPress 6.{}", i % 5),
            "m",
            Some(&host),
        );
        let vuln = Event::new(
            scan,
            "VULNERABILITY_CVE_HIGH",
            format!("CVE-2024-{}", i % 50),
            "m",
            Some(&soft),
        );
        let header = Event::new(
            scan,
            "VULNERABILITY_GENERAL",
            format!("Missing security header: X-Frame-Options ({i})"),
            "m",
            Some(&host),
        );
        evs.extend([host, ip, port, banner, code, soft, vuln, header]);
    }
    evs
}

#[test]
#[ignore]
fn bench_correlation() {
    let scan = Uuid::new_v4();
    let evs = synthetic_events(scan, 6_250); // 50,001 events
    let rules = spiderfootplus_core::correlation::bundled_rules();
    let started = Instant::now();
    let found = spiderfootplus_core::correlation::run_all(&rules, scan, evs.clone());
    let took = started.elapsed();
    println!(
        "bench_correlation: {} events, {} rules, {} findings in {:.2}s",
        evs.len(),
        rules.len(),
        found.len(),
        took.as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_store() {
    let store = Store::open(&temp_db("store")).await.unwrap();
    let mut ids = vec![];
    let mut insert_time = Duration::ZERO;
    for s in 0..20 {
        let id = Uuid::new_v4();
        store
            .create_scan(&ScanRecord {
                id,
                name: format!("s{s}"),
                target: "example.com".into(),
                target_kind: "domain".into(),
                status: ScanStatus::Finished,
                modules: vec![],
                created: chrono::Utc::now(),
                started: None,
                ended: None,
                event_count: 0,
            })
            .await
            .unwrap();
        let evs = synthetic_events(id, 1_000); // 8,001 events per scan
        let t = Instant::now();
        for chunk in evs.chunks(512) {
            store.insert_events(chunk).await.unwrap();
        }
        insert_time += t.elapsed();
        ids.push(id);
    }
    let t = Instant::now();
    for _ in 0..20 {
        let scans = store.list_scans().await.unwrap();
        assert_eq!(scans.len(), 20);
    }
    let list = t.elapsed() / 20;
    let t = Instant::now();
    for id in &ids[..5] {
        store.events(*id, None, 500, 4_000).await.unwrap();
    }
    let page = t.elapsed() / 5;
    let t = Instant::now();
    let all = store.all_events(ids[0]).await.unwrap();
    let load = t.elapsed();
    println!(
        "bench_store: insert 160,020 events {:.2}s ({:.0}/s); list 20 scans {:.1}ms; events page {:.1}ms; load {} events {:.0}ms",
        insert_time.as_secs_f64(),
        160_020.0 / insert_time.as_secs_f64(),
        list.as_secs_f64() * 1000.0,
        page.as_secs_f64() * 1000.0,
        all.len(),
        load.as_secs_f64() * 1000.0
    );
}
