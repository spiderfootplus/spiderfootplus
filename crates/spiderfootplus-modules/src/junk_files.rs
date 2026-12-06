//! Copies an editor or an administrator left beside a live file:
//! `login.php.bak`, `config.php~`, `index.php.old`. A web server runs
//! `login.php` but hands out `login.php.bak` as text, source code and all.
//!
//! For each server-side file the crawl found, the usual backup names are
//! asked for with a plain GET. Nothing is sent but the request, and what
//! comes back is not kept: the finding is the URL.
//!
//! A site that answers 200 to every address would make every guess look like
//! a hit, so each host is first asked for a name that cannot exist, and is
//! left alone if it "finds" that too.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashMap;
use std::sync::Mutex;

pub struct JunkFiles;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "junk_files",
        summary: "Look for backup and editor copies left beside the site's server-side files (login.php.bak, config.php~)",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["slow"],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["JUNK_FILE"],
        options: [
            ("extensions", "php,asp,aspx,jsp,cgi,pl,py,rb,inc,cfg,conf,config,ini", "File extensions whose backup copies are looked for"),
            ("suffixes", ".bak,.old,~,.orig,.save,.swp", "What is added to a file's name to make each guess"),
            ("max_files", "25", "Most files whose copies are looked for in one scan"),
            ("max_per_host", "10", "Most files tried on one host")
        ]
    }
});

/// Per scan: whether each host answers 200 to anything.
#[derive(Default)]
struct Hosts {
    answers_anything: Mutex<HashMap<String, bool>>,
    /// Files tried on each host.
    tried: Mutex<HashMap<String, usize>>,
}

/// The guesses for one file URL: each suffix added to its path. Nothing for
/// a URL whose extension is not one that is looked for.
pub fn guesses(url: &url::Url, extensions: &[String], suffixes: &[String]) -> Vec<String> {
    let path = url.path();
    let last = path.rsplit('/').next().unwrap_or("");
    let Some((stem, ext)) = last.rsplit_once('.') else {
        return Vec::new();
    };
    if stem.is_empty() || !extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
        return Vec::new();
    }
    let mut base = url.clone();
    base.set_query(None);
    base.set_fragment(None);
    suffixes
        .iter()
        .map(|s| {
            let mut u = base.clone();
            u.set_path(&format!("{path}{s}"));
            u.to_string()
        })
        .collect()
}

fn list(ctx: &ModuleCtx, key: &str) -> Vec<String> {
    ctx.opt(key)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A copy of a source file, not an error page dressed as a 200.
fn looks_real(status: u16, body: &str) -> bool {
    let start = body.trim_start();
    let head: String = start.chars().take(200).collect::<String>().to_lowercase();
    status == 200
        && !start.is_empty()
        && !head.starts_with("<!doctype html")
        && !head.starts_with("<html")
}

#[async_trait]
impl Module for JunkFiles {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(url) = url::Url::parse(event.data.trim()) else {
            return Ok(());
        };
        let Some(host) = url.host_str().map(str::to_lowercase) else {
            return Ok(());
        };
        if !ctx.is_on_target_host(&host) || !ctx.url_in_scope(url.as_str()) {
            return Ok(());
        }
        let tries = guesses(&url, &list(ctx, "extensions"), &list(ctx, "suffixes"));
        if tries.is_empty() || !ctx.first_in("file", url.path().to_string() + "@" + &host) {
            return Ok(());
        }
        let state = ctx.state::<Hosts>();
        {
            let mut tried = state.tried.lock().unwrap();
            let n = tried.entry(host.clone()).or_insert(0);
            if *n >= ctx.opt_usize("max_per_host", 10)
                || !ctx.take_budget("files", ctx.opt_usize("max_files", 25))
            {
                return Ok(());
            }
            *n += 1;
        }
        let known = state.answers_anything.lock().unwrap().get(&host).copied();
        let answers_anything = match known {
            Some(v) => v,
            None => {
                let mut probe = url.clone();
                probe.set_query(None);
                probe.set_path(&format!(
                    "{}.sfp-no-such-copy.bak",
                    url.path().trim_end_matches('/')
                ));
                let v = match ctx.http.get(probe.as_str()).await {
                    Ok(r) => looks_real(r.status, &r.body),
                    // Unreachable: there is nothing to find either way.
                    Err(_) => true,
                };
                state
                    .answers_anything
                    .lock()
                    .unwrap()
                    .insert(host.clone(), v);
                v
            }
        };
        if answers_anything {
            return Ok(());
        }
        for guess in tries {
            if ctx.is_cancelled() {
                break;
            }
            if let Ok(r) = ctx.http.get(&guess).await {
                if looks_real(r.status, &r.body) {
                    ctx.emit("JUNK_FILE", guess, event).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split(',').map(str::to_string).collect()
    }

    #[test]
    fn guesses_copies_of_server_side_files_only() {
        let u = url::Url::parse("https://a.test/admin/login.php?next=/x#top").unwrap();
        assert_eq!(
            guesses(&u, &v("php,asp"), &v(".bak,~")),
            vec![
                "https://a.test/admin/login.php.bak",
                "https://a.test/admin/login.php~"
            ]
        );
        for other in [
            "https://a.test/",
            "https://a.test/about",
            "https://a.test/app.js",
            "https://a.test/.php",
        ] {
            let u = url::Url::parse(other).unwrap();
            assert!(guesses(&u, &v("php,asp"), &v(".bak")).is_empty(), "{other}");
        }
    }

    #[test]
    fn an_error_page_is_not_a_copy() {
        assert!(looks_real(200, "<?php $db_password = 'x';"));
        assert!(!looks_real(
            200,
            "  <!DOCTYPE html><title>Not found</title>"
        ));
        assert!(!looks_real(200, "<HTML><body>home</body></html>"));
        assert!(!looks_real(404, "<?php"));
        assert!(!looks_real(200, ""));
    }
}
