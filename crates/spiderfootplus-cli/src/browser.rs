//! What the CLI does with a browser: signing in to the Cloud, opening a
//! report or an issue form, and printing a report to PDF with a local Chromium.

use super::*;

/// Open a file in the OS default application (browser for .html).
/// Sign in to Spiderfootplus Cloud through the browser (see
/// `spiderfootplus_core::cloud::login_start`). `None` when the site does not
/// offer it, so the caller asks for a pasted token instead.
pub(crate) async fn browser_login(base: &str) -> anyhow::Result<Option<String>> {
    use colored::Colorize;
    use spiderfootplus_core::cloud::{self, LoginPoll};
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .map(|h| format!("CLI on {h}"))
        .unwrap_or_else(|| "CLI".to_string());
    let Some(start) = cloud::login_start(base, &name).await? else {
        return Ok(None);
    };
    eprintln!(
        "Approve this computer in your browser. Check the page shows {}",
        start.user_code.bold()
    );
    eprintln!("  {}", start.verify_url.color(colored::Color::Green));
    if open_in_browser(&start.verify_url).is_err() {
        eprintln!("  (open the address above yourself)");
    }
    eprintln!(
        "{}",
        "waiting for you to approve… (Ctrl+C to stop)".bright_black()
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(start.expires_in);
    let every = std::time::Duration::from_secs(start.interval.clamp(1, 30));
    let mut told = false;
    loop {
        tokio::time::sleep(every).await;
        if std::time::Instant::now() > deadline {
            anyhow::bail!(
                "the code expired before it was approved; run `{} cloud login` again",
                ui::invoked_as()
            );
        }
        match cloud::login_poll(base, &start.device_code).await {
            Ok(LoginPoll::Pending) => continue,
            Ok(LoginPoll::Held(why)) => {
                if !told {
                    eprintln!("{why}; still waiting");
                    told = true;
                }
            }
            Ok(LoginPoll::Approved(t)) => return Ok(Some(t)),
            Ok(LoginPoll::Denied) => anyhow::bail!("the sign-in was declined in the browser"),
            Ok(LoginPoll::Expired) => anyhow::bail!(
                "the code expired before it was approved; run `{} cloud login` again",
                ui::invoked_as()
            ),
            // A dropped connection is not the end: keep asking until the deadline.
            Err(e) => tracing::debug!("polling the sign-in: {e:#}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum FeedbackKind {
    /// Something does not work as it should (the default).
    Bug,
    /// A new module, check or improvement.
    Idea,
    /// A question, in GitHub Discussions.
    Question,
    /// A vulnerability in Spiderfootplus itself, reported privately.
    Security,
}

pub(crate) const REPO_URL: &str = "https://github.com/spiderfootplus/spiderfootplus";

/// The page `feedback` opens. The bug form gets the version and platform in
/// its `version` and `os` fields (.github/ISSUE_TEMPLATE/bug_report.yml).
pub(crate) fn feedback_url(kind: FeedbackKind, version: &str, platform: &str) -> String {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    match kind {
        FeedbackKind::Bug => format!(
            "{REPO_URL}/issues/new?template=bug_report.yml&version={}&os={}",
            enc(version),
            enc(platform)
        ),
        FeedbackKind::Idea => format!("{REPO_URL}/issues/new?template=feature_request.yml"),
        FeedbackKind::Question => format!("{REPO_URL}/discussions"),
        FeedbackKind::Security => format!("{REPO_URL}/security/advisories/new"),
    }
}

pub(crate) fn open_in_browser(path: impl AsRef<std::ffi::OsStr>) -> anyhow::Result<()> {
    let path = path.as_ref();
    // `cmd /C start` would cut a URL at its first `&`, so a web address goes
    // to the URL handler, which takes it whole.
    #[cfg(target_os = "windows")]
    let mut cmd = if path
        .to_str()
        .is_some_and(|p| p.starts_with("https://") || p.starts_with("http://"))
    {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler").arg(path);
        c
    } else {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]).arg(path);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    cmd.spawn()
        .with_context(|| "launching the default browser")?;
    Ok(())
}

/// Find a name on `PATH` (trying `.exe` on Windows).
pub(crate) fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(target_os = "windows")]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// Locate a Chromium-based browser for headless PDF rendering. Honours
/// `$SPIDERFOOTPLUS_CHROME`, then the usual install locations, then `PATH`. Edge ships
/// with Windows, so this almost always finds something there.
pub(crate) fn find_chromium() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SPIDERFOOTPLUS_CHROME") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    #[cfg(target_os = "windows")]
    {
        for env in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
            if let Ok(base) = std::env::var(env) {
                for rel in [
                    r"Microsoft\Edge\Application\msedge.exe",
                    r"Google\Chrome\Application\chrome.exe",
                    r"Chromium\Application\chrome.exe",
                    r"BraveSoftware\Brave-Browser\Application\brave.exe",
                ] {
                    let p = PathBuf::from(&base).join(rel);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ] {
            let p = PathBuf::from(p);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for name in [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "brave-browser",
        "chrome",
    ] {
        if let Some(p) = which_on_path(name) {
            return Some(p);
        }
    }
    None
}

/// Render an HTML file to a PDF with a headless Chromium browser, using a
/// throwaway profile so a running browser session is never touched.
pub(crate) fn render_pdf(
    browser: &std::path::Path,
    html: &std::path::Path,
    pdf: &std::path::Path,
) -> anyhow::Result<()> {
    let profile = std::env::temp_dir().join(format!("spiderfootplus-pdf-{}", std::process::id()));
    let file_url = url::Url::from_file_path(html)
        .map_err(|_| anyhow::anyhow!("could not form a file URL for {}", html.display()))?;
    // The browser resolves a relative --print-to-pdf against ITS OWN working
    // directory (on Windows that is the chrome.exe folder under Program Files,
    // which is not writable → "Access is denied"). Always hand it an absolute
    // path so the PDF lands where the user expects.
    let pdf_abs = if pdf.is_absolute() {
        pdf.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(pdf)
    };
    let _ = std::fs::remove_file(&pdf_abs);
    let out = std::process::Command::new(browser)
        .arg("--headless")
        .arg("--disable-gpu")
        // The report is our own generated, fully self-contained HTML — there is
        // no untrusted web content for the sandbox to guard, and disabling it
        // lets the render work for admin/root and locked-down corporate setups.
        .arg("--no-sandbox")
        .arg("--no-pdf-header-footer")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--print-to-pdf={}", pdf_abs.display()))
        .arg(file_url.as_str())
        .output()
        .with_context(|| format!("running {}", browser.display()))?;
    let _ = std::fs::remove_dir_all(&profile);
    if !pdf_abs.is_file() {
        let tail = String::from_utf8_lossy(&out.stderr);
        let tail = tail.lines().last().unwrap_or("").trim();
        anyhow::bail!(
            "{} did not produce a PDF{}",
            browser.display(),
            if tail.is_empty() {
                String::new()
            } else {
                format!(": {tail}")
            }
        );
    }
    Ok(())
}
