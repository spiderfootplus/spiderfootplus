//! `spiderfootplus health`: prints the data-source check from
//! `spiderfootplus_core::health`.

pub use spiderfootplus_core::health::{run, Report, Status};

pub fn print(report: &Report) {
    use colored::Colorize;
    for r in &report.results {
        let label = format!("{:<9}", r.status.label());
        let label = match r.status {
            Status::Ok => label.green(),
            Status::Degraded | Status::Skipped => label.yellow(),
            _ => label.red(),
        };
        let detail = r.detail.as_deref().unwrap_or("").replace('\n', " ");
        let detail: String = detail.chars().take(80).collect();
        println!(
            "  {label} {:<18} {:>4} ev {:>6} ms  {}",
            r.module,
            r.events,
            r.millis,
            detail.dimmed()
        );
    }
    let failed = report.failed();
    let total = report.results.len();
    if failed == 0 {
        eprintln!("{} {total} sources healthy", "✓".green());
    } else {
        eprintln!("{} {failed} of {total} sources failing", "✗".red());
    }
}

#[cfg(test)]
mod tests {
    use spiderfootplus_core::health::probes;

    #[test]
    fn probes_name_real_modules() {
        let reg = spiderfootplus_modules::registry();
        let list = probes().unwrap();
        for p in &list {
            let m = reg
                .get(&p.module)
                .unwrap_or_else(|| panic!("probe names unknown module {}", p.module));
            assert!(
                m.meta().watched.contains(&p.event_type),
                "{} does not watch {}",
                p.module,
                p.event_type
            );
        }
    }
}
