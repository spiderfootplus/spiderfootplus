//! Sensitive files left reachable on a web host: an exposed `.git` directory
//! (whole source tree recoverable), a `.env` with live secrets, a SQL dump, a
//! config backup, AWS credentials, a `.DS_Store` leaking file names, and the
//! like. These are among the highest-signal findings a domain scan can produce —
//! one exposed `.env` or `.git/config` often hands over credentials or source.
//!
//! Read-only and defensive: it does a plain GET of each well-known path and
//! decides purely from the response. Every probe carries a **content signature**
//! so a 200 only counts when the body actually looks like the file in question —
//! that keeps single-page apps and custom 200 error pages (which return the same
//! HTML shell for everything) from producing false positives.

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// How we confirm a 200 really is the sensitive file and not a catch-all page.
#[derive(Clone, Copy)]
enum Sig {
    /// Body (lowercased) contains every one of these substrings.
    All(&'static [&'static str]),
    /// Body (lowercased) contains at least one of these substrings.
    Any(&'static [&'static str]),
    /// Looks like a dotenv file: several `KEY=value` lines and not HTML.
    DotEnv,
}

static ENV_LINE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?m)^[A-Z][A-Z0-9_]*=\S").unwrap());

fn looks_html(body: &str) -> bool {
    let t = body.trim_start().to_ascii_lowercase();
    t.starts_with("<!doctype") || t.starts_with("<html") || t.starts_with("<?xml")
}

impl Sig {
    fn matches(&self, body: &str) -> bool {
        match self {
            Sig::All(subs) => {
                let b = body.to_lowercase();
                subs.iter().all(|s| b.contains(s))
            }
            Sig::Any(subs) => {
                let b = body.to_lowercase();
                subs.iter().any(|s| b.contains(s))
            }
            Sig::DotEnv => !looks_html(body) && ENV_LINE.find_iter(body).count() >= 2,
        }
    }
}

struct Probe {
    path: &'static str,
    sev: Severity,
    label: &'static str,
    sig: Sig,
}

/// The curated probe list. Signatures are specific enough that an HTML error
/// page served with a 200 will not match (e.g. "repositoryformatversion",
/// "aws_secret_access_key"), so no blanket "is it HTML" guard is needed except
/// where the file format itself is loose (dotenv).
const PROBES: &[Probe] = &[
    Probe {
        path: "/.git/config",
        sev: Severity::High,
        label: "exposed .git/config — the whole source tree may be recoverable",
        sig: Sig::All(&["repositoryformatversion"]),
    },
    Probe {
        path: "/.env",
        sev: Severity::High,
        label: "exposed .env file — likely contains live credentials",
        sig: Sig::DotEnv,
    },
    Probe {
        path: "/.env.production",
        sev: Severity::High,
        label: "exposed production .env file",
        sig: Sig::DotEnv,
    },
    Probe {
        path: "/.env.local",
        sev: Severity::High,
        label: "exposed local .env file",
        sig: Sig::DotEnv,
    },
    Probe {
        path: "/config.php.bak",
        sev: Severity::High,
        label: "exposed PHP config backup",
        sig: Sig::Any(&["<?php", "define("]),
    },
    Probe {
        path: "/wp-config.php.bak",
        sev: Severity::High,
        label: "exposed WordPress config backup (database credentials)",
        sig: Sig::Any(&["db_password", "define("]),
    },
    Probe {
        path: "/.htpasswd",
        sev: Severity::Medium,
        label: "exposed .htpasswd (hashed login credentials)",
        sig: Sig::Any(&["$apr1$", "$2y$", "$2a$", "{sha}"]),
    },
    Probe {
        path: "/backup.sql",
        sev: Severity::High,
        label: "exposed SQL database dump",
        sig: Sig::Any(&["create table", "insert into", "mysql dump", "drop table"]),
    },
    Probe {
        path: "/dump.sql",
        sev: Severity::High,
        label: "exposed SQL database dump",
        sig: Sig::Any(&["create table", "insert into", "mysql dump", "drop table"]),
    },
    Probe {
        path: "/database.sql",
        sev: Severity::High,
        label: "exposed SQL database dump",
        sig: Sig::Any(&["create table", "insert into", "mysql dump", "drop table"]),
    },
    Probe {
        path: "/db.sql",
        sev: Severity::High,
        label: "exposed SQL database dump",
        sig: Sig::Any(&["create table", "insert into", "mysql dump", "drop table"]),
    },
    Probe {
        path: "/.aws/credentials",
        sev: Severity::High,
        label: "exposed AWS credentials file",
        sig: Sig::Any(&["aws_secret_access_key", "aws_access_key_id"]),
    },
    Probe {
        path: "/.DS_Store",
        sev: Severity::Low,
        label: "exposed .DS_Store (leaks directory and file names)",
        sig: Sig::Any(&["bud1"]),
    },
    Probe {
        path: "/docker-compose.yml",
        sev: Severity::Medium,
        label: "exposed docker-compose.yml (infrastructure disclosure)",
        sig: Sig::All(&["services:"]),
    },
    Probe {
        path: "/phpinfo.php",
        sev: Severity::Medium,
        label: "exposed phpinfo() page (environment disclosure)",
        sig: Sig::Any(&["phpinfo()"]),
    },
    Probe {
        path: "/info.php",
        sev: Severity::Medium,
        label: "exposed phpinfo() page (environment disclosure)",
        sig: Sig::Any(&["phpinfo()"]),
    },
    Probe {
        path: "/server-status",
        sev: Severity::Medium,
        label: "exposed Apache server-status page",
        sig: Sig::Any(&["apache server status", "server uptime"]),
    },
];

#[derive(Default)]
pub struct ExposedFiles;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "exposed_files",
        summary: "Probe each web host for sensitive files left reachable (.git, .env, SQL dumps, config backups, credentials)",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["EXPOSED_FILE", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: [
            ("concurrency", "6", "Simultaneous probes per host")
        ]
    }
});

impl ExposedFiles {
    async fn report(&self, url: &str, p: &Probe, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(url) {
            return;
        }
        // The exposed artefact itself…
        let file = Event::new(
            ctx.scan_id,
            "EXPOSED_FILE",
            url.to_string(),
            "exposed_files",
            Some(src),
        );
        ctx.emit_event(file.clone()).await;
        // …and a graded finding so it lands in the report and moves the grade.
        let ev = Event::new(
            ctx.scan_id,
            p.sev.event_type(),
            format!("[exposed_files] {} ({url})", p.label),
            "exposed_files",
            Some(&file),
        )
        .with_risk(p.sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for ExposedFiles {
    /// Each handler already probes many paths at once.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Act once per host, on the site root only.
        let Ok(u) = url::Url::parse(&event.data) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let base = {
            let b = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
            match u.port() {
                Some(p) => format!("{b}:{p}"),
                None => b,
            }
        };

        // Baseline: a path that cannot exist. If the host answers 200 anyway it
        // has a catch-all, so we later ignore any probe whose body is identical
        // to this one (signatures already guard the rest).
        let baseline = ctx
            .http
            .get_cached(&format!("{base}/spiderfootplus-not-a-real-path-404.txt"))
            .await;
        let (catch_all, base_body) = match baseline {
            Ok(r) if r.status == 200 => (true, r.body),
            _ => (false, String::new()),
        };

        let concurrency = ctx.opt_usize("concurrency", 6).max(1);
        // Owned (index, url) pairs so the concurrent stream borrows no &Probe.
        let targets: Vec<(usize, String)> = PROBES
            .iter()
            .enumerate()
            .map(|(i, p)| (i, format!("{base}{}", p.path)))
            .collect();
        let hits: Vec<(usize, String, u16, String)> = stream::iter(targets)
            .map(|(i, url)| async move {
                match ctx.http.get_cached(&url).await {
                    Ok(r) => (i, url, r.status, r.body),
                    Err(_) => (i, url, 0, String::new()),
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        for (i, url, status, body) in hits {
            if status != 200 {
                continue;
            }
            if catch_all && body == base_body {
                continue; // just the catch-all page
            }
            let p = &PROBES[i];
            if p.sig.matches(&body) {
                self.report(&url, p, ctx, event).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig_for(path: &str) -> Sig {
        PROBES.iter().find(|p| p.path == path).unwrap().sig
    }

    #[test]
    fn git_config_signature() {
        let real = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n";
        assert!(sig_for("/.git/config").matches(real));
        // an HTML catch-all page must not match
        assert!(!sig_for("/.git/config").matches("<!doctype html><html><body>404</body></html>"));
    }

    #[test]
    fn dotenv_signature() {
        let real = "APP_KEY=base64:abcd\nDB_PASSWORD=hunter2\nDB_HOST=localhost\n";
        assert!(sig_for("/.env").matches(real));
        // HTML shell is rejected even if it has an = sign
        assert!(!sig_for("/.env").matches("<!doctype html><html>x=y page</html>"));
        // a single stray KEY=val line is not enough
        assert!(!sig_for("/.env").matches("just one LINE=value here"));
    }

    #[test]
    fn sql_dump_signature() {
        assert!(sig_for("/backup.sql").matches("-- MySQL dump 10.13\nCREATE TABLE users ("));
        assert!(!sig_for("/backup.sql").matches("<html>not a dump</html>"));
    }

    #[test]
    fn ds_store_and_phpinfo() {
        assert!(sig_for("/.DS_Store").matches("Bud1\u{0}\u{0}somebinary"));
        assert!(sig_for("/phpinfo.php").matches("<title>phpinfo()</title>"));
        assert!(!sig_for("/phpinfo.php").matches("<title>My Site</title>"));
    }

    #[test]
    fn aws_credentials() {
        let real = "[default]\naws_access_key_id = AKIA...\naws_secret_access_key = abc\n";
        assert!(sig_for("/.aws/credentials").matches(real));
    }
}
