//! Running a scan from the command line: the plan (which modules, on what),
//! the scan itself with its live output, exports, the findings gate and alerts.

use super::*;

/// Map the CLI's use-case argument to the engine enum. `All` means "don't
/// filter", so it returns None.
pub(crate) fn use_case_filter(arg: UseCaseArg) -> Option<UseCase> {
    match arg {
        UseCaseArg::Passive => Some(UseCase::Passive),
        UseCaseArg::Footprint => Some(UseCase::Footprint),
        UseCaseArg::Investigate => Some(UseCase::Investigate),
        UseCaseArg::All => None,
    }
}

/// Run one local scan to completion, streaming events and printing the banner,
/// summary, findings and module health. Returns the number of modules that had
/// issues (for the closing status line). Shared by single- and multi-target
/// scans so every target gets the same treatment.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_local_scan(
    scanner: &Scanner,
    target: Target,
    wanted: Vec<String>,
    resolve_deps: bool,
    scope: &str,
    name: Option<String>,
    output: &str,
    show: &TypeFilter,
    out: Option<&std::path::Path>,
    stream: bool,
    multi: bool,
    full: bool,
) -> anyhow::Result<uuid::Uuid> {
    let tgt_value = target.value.clone();
    let kind_str = format!("{:?}", target.kind).to_lowercase();
    let started = std::time::Instant::now();
    // Module set-up warnings come as the scan starts, before the panel draws.
    let _hold = ui::live_panel_wanted(output, stream).then(ui::LogHold::start);
    let handle = scanner
        .start(ScanRequest {
            name,
            target,
            modules: wanted,
            resolve_deps,
        })
        .await?;
    drive_scan(
        scanner, handle, tgt_value, kind_str, scope, output, show, out, stream, multi, full,
        started,
    )
    .await
}

/// Drive a started (or resumed) scan to completion: banner, live/stream
/// read-out, then the summary, findings, posture and module health. Shared by
/// `scan` and `resume`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn drive_scan(
    scanner: &Scanner,
    handle: spiderfootplus_core::ScanHandle,
    tgt_value: String,
    kind_str: String,
    scope: &str,
    output: &str,
    show: &TypeFilter,
    out: Option<&std::path::Path>,
    stream: bool,
    multi: bool,
    full: bool,
    started: std::time::Instant,
) -> anyhow::Result<uuid::Uuid> {
    let quiet = ui::quiet();
    let limits = ui::scope_rows(&scanner.cfg.scope);
    if !quiet {
        ui::banner(
            &tgt_value,
            &kind_str,
            scope,
            &handle.id.to_string(),
            &limits,
        );
    }

    let h2 = handle.clone();
    let stopper = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("\nstopping scan…");
        h2.stop();
    });

    // Two read-outs: a live, fixed-height progress dashboard (default on a
    // terminal) that keeps a big scan readable, or the classic per-event
    // firehose (--stream, or whenever output is piped/JSON/CSV so pipelines and
    // machine formats keep every row).
    // -q on a terminal: nothing while the scan runs, then the findings and
    // the one-line result.
    let silent = quiet && ui::fancy() && output == "tab" && !stream;
    let live = ui::live_panel_wanted(output, stream);
    let status = if silent {
        handle.wait().await
    } else if live {
        let planned = scanner
            .store
            .get_scan(handle.id)
            .await
            .ok()
            .flatten()
            .map(|r| r.modules.len())
            .unwrap_or(0);
        let mut rx = handle.subscribe();
        let mut board = ui::LiveProgress::new(&tgt_value, planned);
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(120));
        let wait_fut = handle.wait();
        tokio::pin!(wait_fut);
        let status = loop {
            tokio::select! {
                biased;
                s = &mut wait_fut => break s,
                ev = rx.recv() => match ev {
                    Ok(ev) => board.record(&ev),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => {}
                },
                _ = ticker.tick() => board.render(),
            }
        };
        // Drain anything still buffered, then wipe the panel for the summary.
        while let Ok(ev) = rx.try_recv() {
            board.record(&ev);
        }
        board.finish();
        status
    } else {
        let mut rx = handle.subscribe();
        let show = show.clone();
        let printer = std::sync::Arc::new(ui::EventPrinter::new(output));
        printer.header();
        // Rows printed so far. If the printer falls behind the live feed it
        // misses events; those are printed from the store once the scan ends,
        // so piped and machine-readable output still holds every row.
        let printed = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::<
            uuid::Uuid,
        >::new()));
        let lagged = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (printed_w, lagged_w, show_w, printer_w) = (
            printed.clone(),
            lagged.clone(),
            show.clone(),
            printer.clone(),
        );
        let printer_task = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if show_w.allows(&ev.event_type) {
                            printer_w.print(&ev);
                        }
                        printed_w.lock().unwrap().insert(ev.id);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        lagged_w.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) => break,
                }
            }
        });
        let status = handle.wait().await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        printer_task.abort();
        if lagged.load(std::sync::atomic::Ordering::Relaxed) {
            let printed = std::mem::take(&mut *printed.lock().unwrap());
            let filter = spiderfootplus_core::EventFilter::default();
            let mut after = None;
            while let Ok(page) = scanner
                .store
                .events_after(handle.id, &filter, after, 2000)
                .await
            {
                let Some(last) = page.last() else { break };
                after = Some(last.id);
                for ev in page
                    .iter()
                    .filter(|e| !printed.contains(&e.id) && show.allows(&e.event_type))
                {
                    printer.print(ev);
                }
            }
        }
        status
    };

    // `full` = the normal read-out; watch mode skips the type table and the
    // next-step hints, keeping each cycle to findings, posture and changes.
    let counts = scanner.store.summary(handle.id).await.unwrap_or_default();
    if full && !quiet {
        ui::summary(&counts);
    }
    let mut grade = None;
    let conf = confidence::for_scan(&scanner.store, handle.id).await.ok();
    if let Ok(found) = scanner.store.correlations(handle.id).await {
        ui::findings(&found);
        if !quiet {
            ui::posture(&found, conf.as_ref());
        }
        grade = Some(ui::grade_for(&found).0);
    }
    let issues = match scanner.store.module_health(handle.id).await {
        Ok(h) if quiet => h.iter().filter(|m| !m.ok()).count(),
        Ok(h) => {
            ui::modules_health(&h, false);
            // Keyed modules that were skipped: name them and say how to add a key.
            let keyless: Vec<String> = h
                .iter()
                .filter(|m| m.skipped)
                .filter(|m| {
                    scanner.registry.metas().iter().any(|meta| {
                        meta.name == m.module
                            && meta.needs_api_key()
                            && !scanner.cfg.api_keys.contains_key(key_name(&meta.name))
                    })
                })
                .map(|m| key_name(&m.module).to_string())
                .collect();
            ui::missing_keys(&keyless);
            h.iter().filter(|m| !m.ok()).count()
        }
        Err(_) => 0,
    };
    let left: Vec<String> = handle
        .out_of_scope
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .collect();
    if !quiet {
        ui::out_of_scope(&left);
    }
    if let Some(path) = out {
        let ext = path.extension().and_then(|e| e.to_str());
        let parsed = ext.and_then(spiderfootplus_core::ExportFormat::parse);
        if parsed.is_none() {
            eprintln!(
                "note: unrecognised extension, exporting as json (use .json/.csv/.gexf/.sarif)"
            );
        }
        let fmt = parsed.unwrap_or(spiderfootplus_core::ExportFormat::Json);
        match write_export(&scanner.store, handle.id, fmt, Some(path)).await {
            Ok(()) => eprintln!("exported to {}", path.display()),
            Err(e) => eprintln!("note: could not export to {}: {e:#}", path.display()),
        }
    }
    let events = handle
        .events_stored
        .load(std::sync::atomic::Ordering::Relaxed);
    ui::scan_result(
        &format!("{status:?}"),
        events,
        started.elapsed(),
        &tgt_value,
        issues,
        grade,
        conf.as_ref().map(|c| c.level),
    );
    // `last` is the easiest thing to type; after a multi-target run it would
    // point at the final target only, so use the short id there.
    let reference = if multi {
        scanref::short(handle.id)
    } else {
        "last".to_string()
    };
    if full && !quiet {
        ui::next_steps(&reference, ui::explore_hint(&counts));
    }
    // Stop listening for Ctrl+C so a later wait (watch mode) gets it instead.
    stopper.abort();
    Ok(handle.id)
}

/// A scan running on a server, as the read-out names it.
pub(crate) struct RemoteScan<'a> {
    pub(crate) id: uuid::Uuid,
    pub(crate) target: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) scope: &'a str,
}

/// Follow a scan running on a server: its events as they arrive, then its
/// findings and a one-line result.
pub(crate) async fn follow_remote(
    remote: &client::Remote,
    scan: RemoteScan<'_>,
    output: &str,
    show: &TypeFilter,
    started: std::time::Instant,
) -> anyhow::Result<()> {
    let quiet = ui::quiet();
    if !quiet {
        ui::banner(
            scan.target,
            scan.kind,
            scan.scope,
            &scan.id.to_string(),
            &[],
        );
    }
    // -q on a terminal prints nothing until the result; piped rows are data.
    let rows = !(quiet && ui::fancy() && output == "tab");
    let printer = ui::EventPrinter::new(output);
    if rows {
        printer.header();
    }
    let mut seen = 0u64;
    remote
        .stream(scan.id, |ev| {
            seen += 1;
            if rows && show.allows(&ev.event_type) {
                printer.print(&ev);
            }
        })
        .await?;
    let status = remote.scan_status(scan.id).await.unwrap_or_default();
    if let Ok(found) = remote.correlations(scan.id).await {
        ui::findings(&found);
    }
    ui::scan_result(&status, seen, started.elapsed(), scan.target, 0, None, None);
    Ok(())
}

/// Run one scan to completion with no live read-out, returning a one-line
/// result. Used by the concurrent multi-target path (`scan -j N`).
pub(crate) async fn scan_quiet(
    scanner: &Scanner,
    target: Target,
    wanted: Vec<String>,
    resolve_deps: bool,
    name: Option<String>,
    out: Option<&std::path::Path>,
) -> anyhow::Result<String> {
    let tgt = target.value.clone();
    let started = std::time::Instant::now();
    let handle = scanner
        .start(ScanRequest {
            name,
            target,
            modules: wanted,
            resolve_deps,
        })
        .await?;
    let status = handle.wait().await;
    if let Some(path) = out {
        let fmt = path
            .extension()
            .and_then(|e| e.to_str())
            .and_then(spiderfootplus_core::ExportFormat::parse)
            .unwrap_or(spiderfootplus_core::ExportFormat::Json);
        let _ = write_export(&scanner.store, handle.id, fmt, Some(path)).await;
    }
    let events = handle
        .events_stored
        .load(std::sync::atomic::Ordering::Relaxed);
    let found = scanner
        .store
        .correlations(handle.id)
        .await
        .unwrap_or_default();
    let (grade, score) = ui::grade_for(&found);
    Ok(format!(
        "{tgt}  grade {grade} {score:.0}  ·  {} findings · {} events · {:.0}s [{status:?}]",
        found.len(),
        events,
        started.elapsed().as_secs_f64(),
    ))
}

/// Collect scan targets from the positional list and an optional file (one per
/// line, `#` comments allowed).
pub(crate) fn collect_targets(
    positional: &[String],
    file: Option<&std::path::Path>,
) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = positional.to_vec();
    if let Some(path) = file {
        let body = std::fs::read_to_string(path)
            .with_context(|| format!("reading targets file {}", path.display()))?;
        for line in body.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                out.push(t.to_string());
            }
        }
    }
    // De-duplicate, preserve order.
    let mut seen = std::collections::HashSet::new();
    out.retain(|t| seen.insert(t.clone()));
    Ok(out)
}

/// A per-target export path when scanning several targets: `out.json` becomes
/// `out-example.com.json` so runs don't clobber each other.
pub(crate) fn per_target_path(base: &std::path::Path, target: &str) -> PathBuf {
    let safe: String = target
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("json");
    base.with_file_name(format!("{stem}-{safe}.{ext}"))
}

/// The engine's name for a use case.
pub(crate) fn uc_name(a: UseCaseArg) -> &'static str {
    match a {
        UseCaseArg::Passive => "passive",
        UseCaseArg::Footprint => "footprint",
        UseCaseArg::Investigate => "investigate",
        UseCaseArg::All => "all",
    }
}

/// What a scan will run, after applying a profile, `-m`, `-u` and `--set`.
pub(crate) struct Plan {
    pub(crate) wanted: Vec<String>,
    pub(crate) resolve_deps: bool,
    /// Shown in the banner: "6 modules · quick".
    pub(crate) scope: String,
}

pub(crate) fn uc_from_name(name: &str) -> UseCaseArg {
    match name {
        "passive" => UseCaseArg::Passive,
        "investigate" => UseCaseArg::Investigate,
        "all" => UseCaseArg::All,
        _ => UseCaseArg::Footprint,
    }
}

pub(crate) fn modules_for(reg: &ModuleRegistry, uc: UseCaseArg) -> Vec<String> {
    match use_case_filter(uc) {
        Some(u) => reg.for_use_case(u),
        None => reg.default_names(),
    }
}

/// Resolve the module list and option overrides for a scan, validate them
/// (so a typo fails before a long scan), and apply the options to `cfg`.
pub(crate) fn plan_scan(
    reg: &ModuleRegistry,
    cfg: &mut GlobalConfig,
    profile: Option<&str>,
    modules: Vec<String>,
    use_case: Option<UseCaseArg>,
    sets: &[String],
) -> anyhow::Result<Plan> {
    let prof = profile.map(profiles::find).transpose()?;
    let mut options = prof.as_ref().map(|p| p.options.clone()).unwrap_or_default();
    for s in sets {
        let (m, k, v) = profiles::parse_set(s)?;
        options.entry(m).or_default().insert(k, v);
    }
    let (wanted, resolve_deps, label) = if !modules.is_empty() {
        let label = match &prof {
            Some(p) => format!("{} (modules from -m)", p.name),
            None => "chosen modules".to_string(),
        };
        (modules, false, label)
    } else if let Some(p) = prof.as_ref().filter(|p| !p.modules.is_empty()) {
        (p.modules.clone(), false, p.name.clone())
    } else {
        let uc = use_case
            .or_else(|| {
                prof.as_ref()
                    .and_then(|p| p.use_case.as_deref())
                    .map(uc_from_name)
            })
            .unwrap_or(UseCaseArg::Footprint);
        let label = match &prof {
            Some(p) => p.name.clone(),
            None => uc_name(uc).to_string(),
        };
        (modules_for(reg, uc), true, label)
    };
    profiles::validate(reg, &wanted, &options)?;
    for (m, kv) in options {
        cfg.modules.entry(m).or_default().extend(kv);
    }
    Ok(Plan {
        scope: format!("{} modules · {label}", wanted.len()),
        wanted,
        resolve_deps,
    })
}

/// Print a one-time OPSEC summary before a scan: whether outbound traffic is
/// proxied, and whether any enabled module leaks the operator's IP by opening
/// raw TCP connections that a proxy cannot carry.
pub(crate) fn print_opsec(proxy: Option<&str>, rawtcp: &[String], strict: bool) {
    use colored::Colorize;
    if ui::quiet() {
        return;
    }
    match proxy {
        Some(p) => eprintln!("{} web traffic routed via {}", "OPSEC:".bold(), p.cyan()),
        None => eprintln!(
            "{} no proxy set — direct checks reveal your IP to targets (use --proxy or --tor)",
            "OPSEC:".bold().yellow()
        ),
    }
    if rawtcp.is_empty() {
        return;
    }
    if strict {
        eprintln!(
            "  strict: skipped {} raw-TCP module(s) that bypass the proxy: {}",
            rawtcp.len(),
            rawtcp.join(", ").bright_black()
        );
    } else if proxy.is_some() {
        eprintln!(
            "  {} {} raw-TCP module(s) connect directly and bypass the proxy, leaking your IP: {} — add --strict to skip",
            "⚠".yellow(),
            rawtcp.len(),
            rawtcp.join(", ").yellow()
        );
    }
}

/// Add `--skip` / `--only` entries (lists or files) to the configured scope
/// and check them all now, so a typo fails before any scan starts.
pub(crate) fn apply_scope(
    cfg: &mut GlobalConfig,
    skip: &[String],
    only: &[String],
) -> anyhow::Result<()> {
    cfg.scope
        .skip
        .extend(spiderfootplus_core::Scope::expand(skip)?);
    cfg.scope
        .only
        .extend(spiderfootplus_core::Scope::expand(only)?);
    cfg.scope.compile("")?;
    Ok(())
}

/// Exit code of `scan --fail-on` when a finding reaches the threshold.
pub(crate) const EXIT_FINDINGS: i32 = 5;

pub(crate) const SEVERITY_ORDER: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

pub(crate) fn parse_severity(s: &str) -> Result<String, String> {
    let up = s.trim().to_ascii_uppercase();
    if SEVERITY_ORDER.contains(&up.as_str()) {
        Ok(up)
    } else {
        Err("use critical, high, medium, low or info".into())
    }
}

/// "512 B", "3.4 MB", "1.2 GB".
pub(crate) fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Write a scan's export to `path`, or to stdout, as it is read from the
/// database. Nothing is created when the export cannot start, and a file
/// that could not be finished is removed rather than left looking whole.
pub(crate) async fn write_export(
    store: &Store,
    scan: uuid::Uuid,
    fmt: spiderfootplus_core::ExportFormat,
    path: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    use std::io::Write;
    let mut pieces = store.export_stream(scan, fmt);
    let first = match pieces.recv().await {
        Some(piece) => piece?,
        None => String::new(),
    };
    let mut out: Box<dyn Write + Send> = match path {
        Some(p) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(p).with_context(|| format!("creating {}", p.display()))?,
        )),
        None => Box::new(std::io::stdout()),
    };
    let rest = async {
        out.write_all(first.as_bytes())?;
        while let Some(piece) = pieces.recv().await {
            out.write_all(piece?.as_bytes())?;
        }
        if path.is_none() {
            out.write_all(b"\n")?;
        }
        out.flush()?;
        anyhow::Ok(())
    }
    .await;
    if let (Err(_), Some(p)) = (&rest, path) {
        drop(out);
        let _ = std::fs::remove_file(p);
    }
    rest
}

/// `scan --max-time`: how long a scan may run (`30m`, `2h`, `1h30m`).
pub(crate) fn parse_max_time(s: &str) -> Result<std::time::Duration, String> {
    watch::parse_interval(s).map_err(|e| e.to_string())
}

/// The worst finding at or above `min`, if any (for `scan --fail-on`).
pub(crate) fn gate_breach(found: &[spiderfootplus_core::Correlation], min: &str) -> Option<String> {
    let rank = |s: &str| {
        SEVERITY_ORDER
            .iter()
            .position(|x| x.eq_ignore_ascii_case(s))
            .unwrap_or(SEVERITY_ORDER.len())
    };
    let limit = rank(min);
    found
        .iter()
        .map(|c| rank(&c.risk))
        .filter(|r| *r <= limit)
        .min()
        .map(|r| SEVERITY_ORDER[r].to_lowercase())
}

/// Upload a scan to the account. A failure is reported here and returned as
/// `false`; the scan itself stays stored locally either way.
pub(crate) async fn cloud_push(store: &Store, id: uuid::Uuid) -> bool {
    use colored::Colorize;
    let client = match spiderfootplus_core::cloud::Client::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("  {} not pushed: {e:#}", "✗".red());
            return false;
        }
    };
    match client.push(store, id).await {
        Ok(p) => {
            eprintln!("  {} saved to your account: {}", ui::accent("☁"), p.url);
            true
        }
        Err(e) => {
            eprintln!("  {} not pushed: {e:#}", "✗".red());
            false
        }
    }
}

/// Where and when `watch` sends change alerts.
pub(crate) struct Alerts<'a> {
    pub(crate) url: Option<&'a str>,
    pub(crate) secret: Option<&'a str>,
    pub(crate) on: spiderfootplus_core::alert::AlertOn,
}

pub(crate) fn parse_alert_on(s: &str) -> Result<spiderfootplus_core::alert::AlertOn, String> {
    spiderfootplus_core::alert::AlertOn::parse(s)
        .ok_or_else(|| "use any, findings, critical, high, medium or low".to_string())
}

pub(crate) fn parse_kind(s: &str) -> Result<TargetKind, String> {
    TargetKind::from_name(s).ok_or_else(|| format!("use one of: {}", TargetKind::NAMES))
}

/// Classify a target typed on the command line, as `--as` says or from its
/// shape. When it is not recognised, say what it probably is and how to mark it.
pub(crate) fn classify_target(raw: &str, as_kind: Option<TargetKind>) -> anyhow::Result<Target> {
    if let Some(k) = as_kind {
        return Target::parse_as(raw, k)
            .ok_or_else(|| anyhow::anyhow!("{raw:?} is not a valid {} target", k.name()));
    }
    Target::parse(raw).ok_or_else(|| match Target::suggest(raw) {
        Some(s) => anyhow::anyhow!(
            "could not classify target {raw:?}
  if it is {}, add --as {} (or write it as {})",
            if s.kind == TargetKind::HumanName { "a person's name" } else { "a username" },
            s.kind.name(),
            s.spec()
        ),
        None => anyhow::anyhow!(
            "could not classify target {raw:?}
  targets are a domain, IP, netblock, ASN, email, phone (+country code), name, username or bitcoin address"
        ),
    })
}

/// After a watch run: compare with the previous scan of the target, print
/// what changed and post it to the webhook. Returns whether anything changed.
pub(crate) async fn report_changes(
    store: &Store,
    scan: uuid::Uuid,
    target: &str,
    alerts: &Alerts<'_>,
) -> anyhow::Result<bool> {
    match watch::compare(store, scan).await? {
        None => {
            ui::section("CHANGES", "baseline");
            eprintln!("  first scan of {target}: the next run will report what changed");
            Ok(false)
        }
        Some((d, prev, same_modules)) => {
            ui::section("CHANGES", &format!("since {}", scanref::short(prev)));
            if !same_modules {
                eprintln!(
                    "  note: the previous scan ran different modules, so some differences may come from that"
                );
            }
            if d.is_empty() {
                eprintln!("  no change");
                return Ok(false);
            }
            eprintln!("  {}", spiderfootplus_core::alert::headline(&d));
            d.print_body();
            if let Some(url) = alerts.url {
                if alerts.on.wants(&d) {
                    let a = spiderfootplus_core::alert::Alert {
                        target,
                        diff: &d,
                        scan_id: scan,
                        previous_scan_id: prev,
                        link: None,
                    };
                    match spiderfootplus_core::alert::send(url, &a, alerts.secret).await {
                        Ok(()) => eprintln!("  posted to webhook"),
                        Err(e) => eprintln!("  webhook failed: {e:#}"),
                    }
                } else {
                    eprintln!("  no alert: nothing at --alert-on {}", alerts.on.as_str());
                }
            }
            Ok(true)
        }
    }
}
