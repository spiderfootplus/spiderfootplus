//! Detect the host's specs and suggest how best to run Spiderfootplus on it, so
//! a new user knows at a glance whether their machine is up to it and which
//! settings to use. Backs `spiderfootplus doctor` and the one-line note in `init`.

use colored::Colorize;

pub struct SysSpec {
    pub os: String,
    pub arch: &'static str,
    pub cores: usize,
    pub total_ram: u64, // bytes
    pub avail_ram: u64, // bytes
}

/// What we recommend for this machine.
pub struct Advice {
    pub verdict: &'static str, // well suited / adequate / limited
    pub jobs: usize,           // suggested -j (parallel targets)
    pub profile: &'static str, // heaviest profile we'd suggest by default
    pub notes: Vec<String>,
}

pub fn detect() -> SysSpec {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let sys = sysinfo::System::new_all();
    let os = sysinfo::System::long_os_version()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    SysSpec {
        os,
        arch: std::env::consts::ARCH,
        cores,
        total_ram: sys.total_memory(),
        avail_ram: sys.available_memory(),
    }
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / 1024.0 / 1024.0 / 1024.0
}

pub fn advise(s: &SysSpec) -> Advice {
    let gb = gib(s.total_ram);
    // Spiderfootplus is light (a Rust engine over SQLite), so the bar is low; the
    // advice is about how hard you can push it, not whether it runs at all.
    let (verdict, profile): (&str, &str) = if gb >= 4.0 && s.cores >= 4 {
        ("well suited", "full")
    } else if gb >= 1.0 {
        ("adequate", "standard")
    } else {
        ("limited", "quick")
    };
    // -j is parallel targets; each already runs many module workers, so keep it
    // modest. Up to the core count, capped so we never stampede a small box.
    let jobs = s.cores.clamp(1, 8);
    let mut notes = Vec::new();
    match verdict {
        "well suited" => notes.push(format!(
            "Comfortably runs any profile, including full, and up to {jobs} targets at once (-j {jobs})."
        )),
        "adequate" => notes.push(
            "Runs standard scans fine; for very large targets prefer the quick profile.".into(),
        ),
        _ => notes.push(
            "Low memory — use the quick profile and scan one target at a time (-j 1).".into(),
        ),
    }
    if s.cores <= 1 {
        notes.push("Single core: scans still run, just slower; keep -j at 1.".into());
    }
    if gib(s.avail_ram) < 0.5 {
        notes.push("Less than 512 MB free right now — close other apps before a big scan.".into());
    }
    Advice {
        verdict,
        jobs,
        profile,
        notes,
    }
}

/// Full `spiderfootplus doctor` read-out.
pub fn print_report(s: &SysSpec, a: &Advice) {
    let field = |k: &str| {
        format!(
            "  {} {}",
            "·".bright_black(),
            format!("{k:<9}").bright_black()
        )
    };
    println!("{}", "SYSTEM CHECK".bold());
    println!("{} {}", field("os"), s.os);
    println!("{} {} cores ({})", field("cpu"), s.cores, s.arch);
    println!(
        "{} {:.1} GB total, {:.1} GB free",
        field("memory"),
        gib(s.total_ram),
        gib(s.avail_ram)
    );

    let colour = match a.verdict {
        "well suited" => a.verdict.green(),
        "adequate" => a.verdict.yellow(),
        _ => a.verdict.red(),
    };
    println!("\n{}  this machine is {}", "VERDICT".bold(), colour.bold());
    for n in &a.notes {
        println!("  {} {}", "›".bright_black(), n);
    }
    println!("\n{}", "SUGGESTED".bold());
    println!(
        "  {}",
        format!("spiderfootplus scan <target> -p {}", a.profile).cyan()
    );
    if a.jobs > 1 {
        println!(
            "  {}",
            format!(
                "spiderfootplus scan -f targets.txt -j {}   # several targets at once",
                a.jobs
            )
            .cyan()
        );
    }
}

/// One-line summary for `init`.
pub fn one_line(s: &SysSpec, a: &Advice) -> String {
    format!(
        "{} cores, {:.1} GB RAM — {} (suggested profile: {})",
        s.cores,
        gib(s.total_ram),
        a.verdict,
        a.profile
    )
}
