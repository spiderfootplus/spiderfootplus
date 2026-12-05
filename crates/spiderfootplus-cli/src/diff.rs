//! `spiderfootplus diff`: what changed between two scans, printed for the
//! terminal. The comparison itself lives in `spiderfootplus_core::diff` so the
//! web UI and the API share it.

use colored::Colorize;
pub use spiderfootplus_core::diff::{gather, Diff};

use crate::ui;

/// Terminal rendering of a [`Diff`].
pub trait PrintDiff {
    fn print_text(&self);
    /// The changes themselves, without the old/new header (watch mode).
    fn print_body(&self);
}

impl PrintDiff for Diff {
    fn print_text(&self) {
        println!("{}", "scan diff".bold());
        println!("{}", ui::rule());
        println!(
            "{}{}  {}",
            ui::key("old"),
            self.old_target.bold(),
            self.old_id.to_string().bright_black()
        );
        println!(
            "{}{}  {}",
            ui::key("new"),
            self.new_target.bold(),
            self.new_id.to_string().bright_black()
        );

        if self.is_empty() {
            println!("\n{}", "no changes".bright_black());
            return;
        }
        self.print_body();
    }

    fn print_body(&self) {
        for d in &self.deltas {
            println!(
                "\n{}  {} {}",
                d.label.bold(),
                format!("+{}", d.added.len()).green(),
                format!("-{}", d.removed.len()).red(),
            );
            for a in d.added.iter().take(60) {
                println!("  {} {}", "+".green().bold(), a);
            }
            for r in d.removed.iter().take(60) {
                println!("  {} {}", "-".red().bold(), r.bright_black());
            }
        }

        if !self.findings_new.is_empty() {
            println!("\n{}  {}", "NEW FINDINGS".bold(), self.findings_new.len());
            for f in &self.findings_new {
                println!("  {} {}", "+".green().bold(), paint_finding(f));
            }
        }
        if !self.findings_gone.is_empty() {
            println!("\n{}  {}", "RESOLVED".bold(), self.findings_gone.len());
            for f in &self.findings_gone {
                println!("  {} {}", "-".red().bold(), f.bright_black());
            }
        }
    }
}

/// Colour the risk word at the front of a "RISK  title" finding key.
fn paint_finding(f: &str) -> String {
    match f.split_once("  ") {
        Some((risk, rest)) => format!("{}  {}", risk.color(ui::sev_color(risk)).bold(), rest),
        None => f.to_string(),
    }
}
