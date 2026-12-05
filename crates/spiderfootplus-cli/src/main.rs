mod client;
mod confidence;
mod diff;
mod dossier;
mod health;
mod mcp;
mod profiles;
mod report;
mod report_html;
mod scanref;
mod summarize;
mod sysspec;
mod ui;
mod watch;

use anyhow::Context;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use diff::PrintDiff;
use spiderfootplus_core::{
    scan::ScanRequest, GlobalConfig, ModuleRegistry, Scanner, Store, Target, TargetKind, UseCase,
};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "spiderfootplus",
    version,
    about = "Spiderfootplus: OSINT automation that finishes its scans",
    after_help = "Docs: https://spiderfootplus.com/docs
Found a bug or have an idea? spiderfootplus feedback"
)]
struct Cli {
    /// Config file (YAML). Env vars SPIDERFOOTPLUS_* override it.
    #[arg(
        short,
        long,
        global = true,
        env = "SPIDERFOOTPLUS_CONFIG",
        help_heading = "Global options"
    )]
    config: Option<PathBuf>,
    /// Directory of legacy Python modules (sfp_*.py). Needs the `legacy` build.
    #[arg(long, global = true, env = "SPIDERFOOTPLUS_LEGACY_MODULES", help_heading = "Global options",
          hide = !cfg!(feature = "legacy"))]
    legacy: Option<PathBuf>,
    /// Increase log detail: -v info, -vv debug, -vvv trace (default: warnings only).
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help_heading = "Global options")]
    verbose: u8,
    /// Only errors and results: no banner, live panel, summary or hints.
    /// Overrides -v.
    #[arg(short, long, global = true, help_heading = "Global options")]
    quiet: bool,
    /// Use a running `spiderfootplus serve` instead of this machine: `scan`,
    /// `scans`, `show`, `report`, `dossier`, `summarize`, `events`, `export`,
    /// `diff`, `delete`, `resume`, `modules` and `keys` work against it.
    /// E.g. http://127.0.0.1:5001
    #[arg(
        long,
        global = true,
        env = "SPIDERFOOTPLUS_SERVER",
        help_heading = "Global options"
    )]
    server: Option<String>,
    /// API token for --server
    #[arg(
        long,
        global = true,
        env = "SPIDERFOOTPLUS_TOKEN",
        help_heading = "Global options"
    )]
    token: Option<String>,
    /// Route outbound web traffic through this proxy to hide your IP from
    /// targets, e.g. socks5://127.0.0.1:9050 or http://127.0.0.1:8080.
    /// Overrides the config file and SPIDERFOOTPLUS_PROXY.
    #[arg(long, global = true, help_heading = "Global options")]
    proxy: Option<String>,
    /// Shortcut for --proxy socks5://127.0.0.1:9050 (route through local Tor).
    #[arg(long, global = true, help_heading = "Global options")]
    tor: bool,
    /// Override the User-Agent sent on web requests (OPSEC: blend in or identify).
    #[arg(long, global = true, help_heading = "Global options")]
    user_agent: Option<String>,
    /// With no command, a short welcome with the first commands to run.
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Clone, Copy, ValueEnum)]
enum UseCaseArg {
    Passive,
    Footprint,
    Investigate,
    All,
}

#[derive(Subcommand)]
enum CloudAction {
    /// Sign in: opens spiderfootplus.com in your browser, where you approve
    /// this computer, and keeps the token it gets. On a machine without a
    /// browser, use --paste with a token made on the account page.
    Login {
        /// A token made on the account page (sfp_…). Prefer --paste, so it
        /// stays out of shell history.
        token: Option<String>,
        /// Paste a token made on the account page instead of approving in
        /// the browser (hidden input).
        #[arg(long, conflicts_with = "token")]
        paste: bool,
    },
    /// Forget the stored token.
    Logout,
    /// Show the account the stored token belongs to, and its quota.
    Whoami {
        #[arg(long)]
        json: bool,
    },
    /// Upload scans to your account (default: the latest scan).
    Push {
        /// Which scans: `last`, a short id, a full id or a target (its newest scan).
        #[arg(default_value = "last")]
        scans: Vec<String>,
    },
    /// List the scans stored in your account.
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// Print the snippet that adds Spiderfootplus to an MCP client: claude-code,
    /// claude-desktop, cursor, vscode or codex (all of them when omitted).
    Config { client: Option<String> },
}

#[derive(Subcommand)]
enum KeysAction {
    /// Store a key for a module (prompts with hidden input if the value is omitted).
    Set {
        /// The module, as `spiderfootplus modules --needs-key` lists it.
        module: String,
        /// The key. Leave it out to be prompted, so it stays out of your
        /// shell history.
        value: Option<String>,
        /// Store it even if no module of that name takes a key in this build.
        #[arg(long)]
        force: bool,
    },
    /// List modules that have a key stored (values are never shown).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a module's key.
    Rm { module: String },
    /// Show where the encrypted key store lives.
    Path,
}

#[derive(Subcommand)]
enum ProfilesAction {
    /// List every profile (the default).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a profile's modules and option overrides.
    Show { name: String },
    /// Save a custom profile (replaces one of the same name).
    Save {
        name: String,
        /// Start from this profile's modules and options.
        #[arg(long)]
        from: Option<String>,
        /// Modules (replaces those from --from).
        #[arg(short, long, value_delimiter = ',')]
        modules: Vec<String>,
        /// Option override, e.g. --set port_scan.ports=80,443 (repeatable).
        #[arg(long = "set", value_name = "MODULE.OPTION=VALUE")]
        set: Vec<String>,
        /// One-line description.
        #[arg(long)]
        about: Option<String>,
    },
    /// Delete a custom profile.
    Rm { name: String },
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a scan and print results as they arrive.
    #[command(after_help = "Examples:
  spiderfootplus scan example.com
  spiderfootplus scan example.com -p passive --tor
  spiderfootplus scan jsmith --as username -u investigate
  spiderfootplus scan -f targets.txt -j 4 --json > events.jsonl")]
    Scan {
        /// One or more targets: domain, IP, netblock, ASN, email, phone,
        /// "Human Name", "username", bitcoin address.
        #[arg(required_unless_present = "targets_file")]
        targets: Vec<String>,
        /// Read the targets as this kind: domain, ip, netblock, asn, email,
        /// phone, name, username or bitcoin. Needed for usernames and people's
        /// names, which look like other words: `scan jsmith --as username`.
        /// (`username:jsmith` on its own works too.)
        #[arg(long = "as", value_name = "KIND", value_parser = parse_kind)]
        as_kind: Option<TargetKind>,
        /// Read targets from a file (one per line, # comments allowed).
        #[arg(short = 'f', long = "targets-file")]
        targets_file: Option<PathBuf>,
        /// Scan profile: quick, standard, web, passive, full, or one you saved
        /// (`spiderfootplus profiles`). Default: standard.
        #[arg(short, long)]
        profile: Option<String>,
        /// Modules to run instead of the profile's (dependencies are not added).
        #[arg(short, long, value_delimiter = ',')]
        modules: Vec<String>,
        /// Run the modules of a use case instead of a profile.
        #[arg(short, long, value_enum, conflicts_with = "profile")]
        use_case: Option<UseCaseArg>,
        /// Set a module option for this scan, e.g. --set port_scan.ports=80,443
        /// (repeatable).
        #[arg(long = "set", value_name = "MODULE.OPTION=VALUE")]
        set: Vec<String>,
        /// Output format: tab (the live read-out on a terminal), json or csv
        /// (one event per line).
        #[arg(short, long, default_value = "tab", value_parser = ["tab", "json", "csv"])]
        output: String,
        /// Same as -o json.
        #[arg(long, conflicts_with = "output")]
        json: bool,
        /// Only print these event types (comma separated)
        #[arg(short = 't', long, value_delimiter = ',')]
        types: Vec<String>,
        /// Hide these event types from the live read-out (still stored), e.g.
        /// -x LINKED_URL_INTERNAL,RAW_RIR_DATA
        #[arg(short = 'x', long, value_delimiter = ',')]
        exclude: Vec<String>,
        /// Leave these alone: hostnames (a name covers everything under it;
        /// *.name covers only what is under it), IP addresses or CIDR ranges,
        /// comma separated or a file with one per line (repeatable).
        #[arg(long, value_name = "HOST|IP|CIDR|FILE")]
        skip: Vec<String>,
        /// Stay within these hosts / addresses / ranges (same forms as --skip).
        /// Hosts are limited only if you list hosts, addresses only if you list
        /// addresses. The target itself is always scanned.
        #[arg(long, value_name = "HOST|IP|CIDR|FILE")]
        only: Vec<String>,
        /// Stream every event as it arrives (the classic firehose) instead of the
        /// live progress dashboard. Handy for watching or piping a scan live.
        #[arg(short = 'S', long)]
        stream: bool,
        /// OPSEC: skip modules that open raw TCP connections to the target
        /// (port scan, TLS and DNS-posture checks). These bypass any --proxy and
        /// reveal your IP, so --strict keeps a proxied scan from leaking it.
        #[arg(long)]
        strict: bool,
        /// Scan this many targets at once (default 1). Speeds up multi-target
        /// runs; each target then prints a one-line result as it finishes.
        #[arg(short = 'j', long, default_value = "1")]
        jobs: usize,
        /// After the scan, write a full export here (format from the extension: .json/.csv/.gexf/.sarif)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Name this operation
        #[arg(short, long)]
        name: Option<String>,
        /// After the scan, upload it to your account on spiderfootplus.com
        /// (see `spiderfootplus cloud login`).
        #[arg(long)]
        push: bool,
        /// Exit with code 5 when a finding of this severity or worse turns up
        /// (critical, high, medium, low, info). For CI pipelines.
        #[arg(long, value_name = "SEVERITY", value_parser = parse_severity)]
        fail_on: Option<String>,
    },
    /// List stored scans (operations).
    Scans {
        #[arg(long)]
        json: bool,
    },
    /// Continue a scan that was stopped, failed or paused, keeping its results.
    Resume {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Print every event as it arrives instead of the live dashboard.
        #[arg(long)]
        stream: bool,
    },
    /// Show a stored scan: status, type counts and findings.
    Show {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Print the scan, its type counts, findings and module health as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compare two scans: new and removed hosts, ports, URLs and findings.
    #[command(after_help = "Examples:
  spiderfootplus diff example.com            # that target's two newest scans
  spiderfootplus diff last~1 last -o md --out changes.md")]
    Diff {
        /// The earlier scan (`last~1`, a short id, …). A target name on its own
        /// compares that target's two newest scans.
        old_scan: String,
        /// The later scan. Defaults to the newest.
        new_scan: Option<String>,
        /// Output format: text or md.
        #[arg(short, long, default_value = "text", ignore_case = true,
              value_parser = ["text", "md", "markdown"])]
        output: String,
        /// Write to a file instead of stdout (always Markdown).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Write a plain-language executive brief of a scan with Claude, using your
    /// own Anthropic API key (ANTHROPIC_API_KEY, or `keys set anthropic`).
    /// Sends a digest of the scan (findings, grade, assets; emails only as a
    /// count) to the Anthropic API. Nothing is sent unless you run this.
    Summarize {
        /// Which scan: `last`, a short id, the full id, or a target you scanned.
        #[arg(default_value = "last")]
        scan_id: String,
        /// Claude model to use.
        #[arg(long, default_value = summarize::DEFAULT_MODEL)]
        model: String,
        /// How hard the model thinks: low, medium, high, xhigh or max.
        #[arg(long, default_value = "medium")]
        effort: String,
        /// Write the Markdown brief to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print the digest that would be sent, and send nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Build a shareable report of a scan (terminal brief, Markdown, JSON, or an
    /// interactive HTML page with collapsible dropdowns for every section).
    #[command(after_help = "Examples:
  spiderfootplus report last
  spiderfootplus report last --brief
  spiderfootplus report last -o html --open
  spiderfootplus report example.com -o md --out report.md")]
    Report {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Output format: text, md, json, html or pdf. `pdf` renders the HTML
        /// report through a headless Chrome/Edge/Chromium (Edge ships with
        /// Windows); set SPIDERFOOTPLUS_CHROME to point at a specific browser.
        #[arg(short, long, default_value = "text", ignore_case = true,
              value_parser = ["text", "md", "markdown", "json", "html", "pdf"])]
        output: String,
        /// Same as -o json.
        #[arg(long, conflicts_with = "output")]
        json: bool,
        /// Write to a file instead of stdout (md unless -o json/html/pdf; html
        /// and pdf default to report-<id>.{html,pdf} when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Open the HTML or PDF report once it is written.
        #[arg(long)]
        open: bool,
        /// One-screen summary: grade, headline counts and top findings
        /// (text output only).
        #[arg(long, short_alias = 'b')]
        brief: bool,
    },
    /// One-screen domain intelligence profile from a stored scan.
    Dossier {
        /// Which scan: `last`, a short id from `scans`, the full id, or a target
        /// you scanned (its newest scan).
        scan_id: String,
        /// Output format: text or md.
        #[arg(short, long, default_value = "text", ignore_case = true,
              value_parser = ["text", "md", "markdown"])]
        output: String,
        /// Write to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the events of a stored scan.
    #[command(after_help = "Examples:
  spiderfootplus events last -t DNS_TEXT,EMAILADDR
  spiderfootplus events last --json > events.jsonl")]
    Events {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Only these event types (comma-separated, e.g. URL_FORM,URL_PARAMETER)
        #[arg(short = 't', long)]
        r#type: Option<String>,
        #[arg(short, long, default_value = "1000")]
        limit: i64,
        /// Skip this many rows (for paging with --limit).
        #[arg(long, default_value = "0")]
        offset: i64,
        #[arg(long)]
        json: bool,
    },
    /// Delete a stored scan and its data.
    Delete {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// Print a shell completion script (bash, zsh, fish, powershell, elvish).
    Completions { shell: clap_complete::Shell },
    /// Manage encrypted API keys for data providers.
    #[command(after_help = "Examples:
  spiderfootplus modules --needs-key         # which modules take a key
  spiderfootplus keys set shodan             # prompts for the key
  spiderfootplus keys list")]
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Keep scan results in your account on spiderfootplus.com and browse them
    /// there: `cloud login` once, then `cloud push` or `scan --push`.
    #[command(after_help = "Examples:
  spiderfootplus cloud login
  spiderfootplus scan example.com --push
  spiderfootplus cloud push last")]
    Cloud {
        #[command(subcommand)]
        action: CloudAction,
    },
    /// List data providers and their status (alive/dead, free tier or paid).
    Providers {
        /// Only this status: alive, degraded or dead.
        #[arg(short, long)]
        status: Option<String>,
        /// Only providers with a free tier or trial.
        #[arg(long, short_alias = 'f')]
        free: bool,
        /// Filter by category text (substring, case-insensitive).
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List available modules.
    Modules {
        /// Only modules that run for this use case.
        #[arg(short, long, value_enum)]
        use_case: Option<UseCaseArg>,
        /// Only modules that take an API key, with their data source and
        /// whether a key is stored.
        #[arg(long)]
        needs_key: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show the resolved configuration: paths, proxy, and which modules have
    /// an API key configured (names only, never the secrets).
    Config {
        /// Write a starter config file (spiderfootplus.yaml, or the -c path).
        #[arg(long)]
        init: bool,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// First-run setup: write a starter config, check everything is ready, and
    /// show the first commands to run.
    Init {
        /// Overwrite the config file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// List event types.
    Types {
        #[arg(long)]
        json: bool,
    },
    /// List the bundled correlation rules.
    Rules {
        #[arg(long)]
        json: bool,
    },
    /// List loaded vulnerability-check templates (bundled + --dir).
    Templates {
        /// Extra template directory to load.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Re-run correlation rules against a stored scan.
    Correlate {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
    },
    /// Export a stored scan as json, csv, gexf or sarif.
    #[command(after_help = "Examples:
  spiderfootplus export last --out scan.json
  spiderfootplus export last -o csv > events.csv
  spiderfootplus export last -o gexf --out graph.gexf
  spiderfootplus export last -o sarif --out findings.sarif")]
    Export {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Output format: json, csv, gexf or sarif (findings, for code scanning).
        #[arg(short, long, visible_alias = "format", default_value = "json", ignore_case = true,
              value_parser = ["json", "csv", "gexf", "sarif"])]
        output: String,
        /// Write to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run one module against one event and print what it emits. Handy for
    /// checking whether a module (or an API key) works.
    Try {
        module: String,
        /// Event type to feed in, e.g. INTERNET_NAME
        event_type: String,
        /// Event data, e.g. example.com
        data: String,
        /// Target the module should consider "on target" (defaults to data)
        #[arg(long)]
        target: Option<String>,
    },
    /// List, show, save and remove scan profiles.
    Profiles {
        #[command(subcommand)]
        action: Option<ProfilesAction>,
    },
    /// Re-scan a target on a schedule and report what changed since last time.
    #[command(after_help = "Examples:
  spiderfootplus watch example.com --every 6h --webhook https://hooks.slack.com/services/...
  spiderfootplus watch example.com --once --alert-on high   # for cron: exit 3 = changed")]
    Watch {
        /// The target to watch (domain, IP, …).
        target: String,
        /// Read the target as this kind (see `scan --as`).
        #[arg(long = "as", value_name = "KIND", value_parser = parse_kind)]
        as_kind: Option<TargetKind>,
        /// Scan profile for every run (default: standard).
        #[arg(short, long)]
        profile: Option<String>,
        /// Modules to run instead of the profile's.
        #[arg(short, long, value_delimiter = ',')]
        modules: Vec<String>,
        /// Module option for every run, e.g. --set port_scan.ports=top100.
        #[arg(long = "set", value_name = "MODULE.OPTION=VALUE")]
        set: Vec<String>,
        /// Time between scans: 30m, 6h, 1d, 1h30m (default 1d).
        #[arg(short, long, conflicts_with = "once")]
        every: Option<String>,
        /// Run one scan, report changes and exit: code 0 = no change,
        /// 3 = something changed. For cron or Task Scheduler.
        #[arg(long)]
        once: bool,
        /// POST the changes to this URL. Slack and Discord webhook URLs get
        /// a message in their own format; any other URL gets JSON whose
        /// `text` field is the readable message.
        #[arg(long)]
        webhook: Option<String>,
        /// Sign the webhook body with HMAC-SHA256 under this secret, in the
        /// X-Spiderfootplus-Signature header (sha256=<hex>).
        #[arg(long, env = "SPIDERFOOTPLUS_WEBHOOK_SECRET", requires = "webhook")]
        webhook_secret: Option<String>,
        /// When to send the webhook: any (any change, the default), findings
        /// (new findings only), or critical / high / medium / low (new
        /// findings of that severity or worse).
        #[arg(long, default_value = "any", value_parser = parse_alert_on)]
        alert_on: spiderfootplus_core::alert::AlertOn,
        /// Leave these hosts / addresses / ranges alone (see `scan --skip`).
        #[arg(long, value_name = "HOST|IP|CIDR|FILE")]
        skip: Vec<String>,
        /// Stay within these hosts / addresses / ranges (see `scan --only`).
        #[arg(long, value_name = "HOST|IP|CIDR|FILE")]
        only: Vec<String>,
        /// Upload every finished scan to your account on spiderfootplus.com,
        /// where the Changes view compares it with the previous one.
        #[arg(long)]
        push: bool,
    },
    /// Start the web UI and API server.
    #[command(after_help = "Examples:
  spiderfootplus serve                       # prints a sign-in link for the browser
  spiderfootplus serve -b 0.0.0.0:5001       # reachable from other machines; keep the token
  spiderfootplus scans --server http://127.0.0.1:5001   # then read its scans from here")]
    Serve {
        #[arg(short, long, default_value = "127.0.0.1:5001")]
        bind: String,
        /// Turn the API token off. Only allowed on 127.0.0.1, ::1 or localhost.
        #[arg(long)]
        no_auth: bool,
        /// API token. Default: one made on first start and kept in the
        /// encrypted key store, so a browser stays signed in across restarts.
        #[arg(long, env = "SPIDERFOOTPLUS_API_TOKEN")]
        token: Option<String>,
        /// Replace the kept token with a new one (signs every browser and API
        /// client out).
        #[arg(long, conflicts_with_all = ["token", "no_auth"])]
        new_token: bool,
    },
    /// Run as a Model Context Protocol (MCP) server over stdio, so an AI agent
    /// can drive scans and read reports. Speaks JSON-RPC on stdin/stdout.
    /// `spiderfootplus mcp config` prints how to add it to your client.
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
    },
    /// Check this machine's specs and suggest how best to run Spiderfootplus on
    /// it (which profile, how many parallel targets).
    Doctor,
    /// Report a bug, suggest an idea, ask a question, or report a security
    /// issue privately. Opens the GitHub page for it with your version and
    /// platform filled in; nothing is sent until you submit it there.
    #[command(after_help = "Examples:
  spiderfootplus feedback
  spiderfootplus feedback idea
  spiderfootplus feedback --print")]
    Feedback {
        /// What it is about.
        #[arg(value_enum, default_value_t = FeedbackKind::Bug)]
        kind: FeedbackKind,
        /// Print the link and do not open a browser.
        #[arg(long)]
        print: bool,
    },
    /// Check that each module's outside data source still answers, by
    /// running every module on a known-good input. Exit code 4 when a
    /// source is failing.
    Health {
        /// Only these modules (comma-separated).
        #[arg(short, long, value_delimiter = ',')]
        modules: Vec<String>,
        /// Print the results as JSON.
        #[arg(long)]
        json: bool,
        /// Seconds to wait for each module.
        #[arg(long, default_value_t = 90)]
        timeout: u64,
        /// Modules to check at once.
        #[arg(short, long, default_value_t = 8)]
        jobs: usize,
    },
}

/// Map the CLI's use-case argument to the engine enum. `All` means "don't
/// filter", so it returns None.
fn use_case_filter(arg: UseCaseArg) -> Option<UseCase> {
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
async fn run_local_scan(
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
async fn drive_scan(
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
    let live = ui::fancy() && output == "tab" && !stream && !quiet;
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
            if let Ok(all) = scanner.store.all_events(handle.id).await {
                let printed = printed.lock().unwrap();
                for ev in all
                    .iter()
                    .filter(|e| !e.is_root())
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
        if let Ok(rendered) = scanner.store.export(handle.id, fmt).await {
            std::fs::write(path, rendered)?;
            eprintln!("exported to {}", path.display());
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

/// A key from the command line (with a note about shell history), or typed
/// at a hidden prompt, or read from stdin when it is not a terminal.
fn read_key(module: &str, value: Option<String>) -> anyhow::Result<String> {
    use colored::Colorize;
    let key = match value {
        Some(v) => {
            eprintln!(
                "{}",
                "note: a key typed on the command line can end up in your shell history; leave it out to be prompted"
                    .bright_black()
            );
            v
        }
        None => {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                rpassword::prompt_password(format!("key for {module}: "))?
            } else {
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                s
            }
        }
    };
    let key = key.trim().to_string();
    if key.is_empty() {
        anyhow::bail!("no key given");
    }
    Ok(key)
}

/// `keys` with `--server`: the server's key store, through its API. Values
/// never come back; the server shows the last four characters.
async fn keys_on_server(
    srv: &str,
    token: Option<String>,
    action: KeysAction,
) -> anyhow::Result<()> {
    use colored::Colorize;
    let remote = client::Remote::new(srv, token)?;
    match action {
        KeysAction::Set { module, value, .. } => {
            let module = key_name(&module.to_lowercase()).to_string();
            let key = read_key(&module, value)?;
            remote.set_key(&module, &key).await?;
            eprintln!("{} key for {} on {srv}", ui::accent("stored"), module.cyan());
        }
        KeysAction::Rm { module } => {
            let module = key_name(&module.to_lowercase()).to_string();
            remote.delete_key(&module).await?;
            eprintln!("{} key for {} on {srv}", ui::accent("removed"), module.cyan());
        }
        KeysAction::List { json } => {
            let rows = remote.keys().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            let set: Vec<_> = rows.iter().filter(|r| r["set"] == true).collect();
            for r in &set {
                println!(
                    "{} {:<20} {:<7} {}",
                    "●".green(),
                    r["module"].as_str().unwrap_or("?").cyan(),
                    r["from"].as_str().unwrap_or(""),
                    r["hint"].as_str().unwrap_or("").bright_black()
                );
            }
            ui::count(set.len(), "keys");
            if set.len() < rows.len() {
                eprintln!(
                    "{}",
                    format!(
                        "{} more modules on {srv} take a key and have none; `keys list --json` lists them all",
                        rows.len() - set.len()
                    )
                    .bright_black()
                );
            }
        }
        KeysAction::Path => anyhow::bail!(
            "the server keeps its keys on its own machine; `keys path` without --server shows this one's"
        ),
    }
    Ok(())
}

/// A scan running on a server, as the read-out names it.
struct RemoteScan<'a> {
    id: uuid::Uuid,
    target: &'a str,
    kind: &'a str,
    scope: &'a str,
}

/// Follow a scan running on a server: its events as they arrive, then its
/// findings and a one-line result.
async fn follow_remote(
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
async fn scan_quiet(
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
        if let Ok(rendered) = scanner.store.export(handle.id, fmt).await {
            let _ = std::fs::write(path, rendered);
        }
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

/// Open a file in the OS default application (browser for .html).
/// Sign in to Spiderfootplus Cloud through the browser (see
/// `spiderfootplus_core::cloud::login_start`). `None` when the site does not
/// offer it, so the caller asks for a pasted token instead.
async fn browser_login(base: &str) -> anyhow::Result<Option<String>> {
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
enum FeedbackKind {
    /// Something does not work as it should (the default).
    Bug,
    /// A new module, check or improvement.
    Idea,
    /// A question, in GitHub Discussions.
    Question,
    /// A vulnerability in Spiderfootplus itself, reported privately.
    Security,
}

const REPO_URL: &str = "https://github.com/spiderfootplus/spiderfootplus";

/// The page `feedback` opens. The bug form gets the version and platform in
/// its `version` and `os` fields (.github/ISSUE_TEMPLATE/bug_report.yml).
fn feedback_url(kind: FeedbackKind, version: &str, platform: &str) -> String {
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

fn open_in_browser(path: impl AsRef<std::ffi::OsStr>) -> anyhow::Result<()> {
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
fn which_on_path(name: &str) -> Option<PathBuf> {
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
fn find_chromium() -> Option<PathBuf> {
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
fn render_pdf(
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

/// Collect scan targets from the positional list and an optional file (one per
/// line, `#` comments allowed).
fn collect_targets(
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
fn per_target_path(base: &std::path::Path, target: &str) -> PathBuf {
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
fn uc_name(a: UseCaseArg) -> &'static str {
    match a {
        UseCaseArg::Passive => "passive",
        UseCaseArg::Footprint => "footprint",
        UseCaseArg::Investigate => "investigate",
        UseCaseArg::All => "all",
    }
}

/// What a scan will run, after applying a profile, `-m`, `-u` and `--set`.
struct Plan {
    wanted: Vec<String>,
    resolve_deps: bool,
    /// Shown in the banner: "6 modules · quick".
    scope: String,
}

fn uc_from_name(name: &str) -> UseCaseArg {
    match name {
        "passive" => UseCaseArg::Passive,
        "investigate" => UseCaseArg::Investigate,
        "all" => UseCaseArg::All,
        _ => UseCaseArg::Footprint,
    }
}

fn modules_for(reg: &ModuleRegistry, uc: UseCaseArg) -> Vec<String> {
    match use_case_filter(uc) {
        Some(u) => reg.for_use_case(u),
        None => reg.names().cloned().collect(),
    }
}

/// Resolve the module list and option overrides for a scan, validate them
/// (so a typo fails before a long scan), and apply the options to `cfg`.
fn plan_scan(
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
fn print_opsec(proxy: Option<&str>, rawtcp: &[String], strict: bool) {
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
fn apply_scope(cfg: &mut GlobalConfig, skip: &[String], only: &[String]) -> anyhow::Result<()> {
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
const EXIT_FINDINGS: i32 = 5;

const SEVERITY_ORDER: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

fn parse_severity(s: &str) -> Result<String, String> {
    let up = s.trim().to_ascii_uppercase();
    if SEVERITY_ORDER.contains(&up.as_str()) {
        Ok(up)
    } else {
        Err("use critical, high, medium, low or info".into())
    }
}

/// The worst finding at or above `min`, if any (for `scan --fail-on`).
fn gate_breach(found: &[spiderfootplus_core::Correlation], min: &str) -> Option<String> {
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
async fn cloud_push(store: &Store, id: uuid::Uuid) -> bool {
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
struct Alerts<'a> {
    url: Option<&'a str>,
    secret: Option<&'a str>,
    on: spiderfootplus_core::alert::AlertOn,
}

fn parse_alert_on(s: &str) -> Result<spiderfootplus_core::alert::AlertOn, String> {
    spiderfootplus_core::alert::AlertOn::parse(s)
        .ok_or_else(|| "use any, findings, critical, high, medium or low".to_string())
}

/// The `serve` API token: the one kept in the key store, or a new one that is
/// then kept (`rotate` always makes a new one). Also says where it came from.
fn serve_token(rotate: bool) -> (String, String) {
    use spiderfootplus_core::keystore::SERVE_TOKEN;
    let fresh = || uuid::Uuid::new_v4().simple().to_string();
    let mut ks = match spiderfootplus_core::Keystore::open() {
        Ok(ks) => ks,
        Err(e) => {
            return (
                fresh(),
                format!("new: the key store could not be opened ({e:#}), so it changes on restart"),
            )
        }
    };
    if !rotate {
        if let Some(t) = ks.get(SERVE_TOKEN).filter(|t| !t.is_empty()) {
            return (
                t.to_string(),
                "kept from last time; --new-token replaces it".into(),
            );
        }
    }
    let t = fresh();
    match ks.set(SERVE_TOKEN, &t) {
        Ok(()) if rotate => (t, "new; the old one no longer works".into()),
        Ok(()) => (t, "new; kept for next time".into()),
        Err(e) => (
            t,
            format!("new: could not be saved ({e:#}), so it changes on restart"),
        ),
    }
}

/// The name a module's API key is stored under: the module name without the
/// legacy `sfp_` prefix.
fn key_name(module: &str) -> &str {
    module.strip_prefix("sfp_").unwrap_or(module)
}

fn parse_kind(s: &str) -> Result<TargetKind, String> {
    TargetKind::from_name(s).ok_or_else(|| format!("use one of: {}", TargetKind::NAMES))
}

/// Classify a target typed on the command line, as `--as` says or from its
/// shape. When it is not recognised, say what it probably is and how to mark it.
fn classify_target(raw: &str, as_kind: Option<TargetKind>) -> anyhow::Result<Target> {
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
async fn report_changes(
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

/// Colour for a scan status label.
fn status_color(status: &str) -> colored::Color {
    match status.to_ascii_uppercase().as_str() {
        "FINISHED" => colored::Color::Green,
        "RUNNING" => colored::Color::Cyan,
        "PAUSED" | "STOPPING" | "ABORTED" => colored::Color::Yellow,
        "FAILED" => colored::Color::BrightRed,
        _ => colored::Color::White,
    }
}

fn build_registry(cfg: &GlobalConfig, legacy: Option<&PathBuf>) -> ModuleRegistry {
    let mut reg = spiderfootplus_modules::registry();
    if let Some(dir) = legacy.or(cfg.legacy_modules_dir.as_ref()) {
        match spiderfootplus_python::register_legacy(&mut reg, dir, cfg.proxy.as_deref()) {
            Ok(n) => tracing::info!("loaded {n} legacy modules from {}", dir.display()),
            Err(e) => tracing::error!("legacy modules not loaded: {e:#}"),
        }
    }
    reg
}

/// Which event types the live read-out shows: `-t` narrows to a set, `-x`
/// hides some. Hidden events are still stored and counted.
#[derive(Clone)]
struct TypeFilter {
    only: std::collections::HashSet<String>,
    hide: std::collections::HashSet<String>,
}

impl TypeFilter {
    fn new(only: &[String], hide: &[String]) -> Self {
        let norm = |v: &[String]| v.iter().map(|s| s.trim().to_ascii_uppercase()).collect();
        Self {
            only: norm(only),
            hide: norm(hide),
        }
    }
    fn allows(&self, t: &str) -> bool {
        (self.only.is_empty() || self.only.contains(t)) && !self.hide.contains(t)
    }
}

/// Ask for a y/N confirmation on an interactive terminal. When input is not a
/// terminal (a script, a pipe) there is nobody to answer, so we refuse unless
/// the caller passed an explicit flag.
fn confirm(prompt: &str) -> bool {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        eprintln!("{prompt} — refusing without --yes (not a terminal)");
        return false;
    }
    eprint!("{prompt} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Short flags that mean one thing in one command and another elsewhere
/// (`-b` is `--bind` in `serve`, `-f` is `--targets-file` in `scan`). They
/// still work in `report` and `providers` for this release, with a note, and
/// are then removed. Returns the notes to print for `args` (without argv[0]).
fn deprecated_shorts(args: &[String]) -> Vec<&'static str> {
    // (command, flag letter, boolean short flags that may share a cluster, note)
    const OLD: &[(&str, char, &str, &str)] = &[
        (
            "report",
            'b',
            "bvq",
            "`report -b` is now `report --brief`; -b will stop working in a later release",
        ),
        (
            "providers",
            'f',
            "fvq",
            "`providers -f` is now `providers --free`; -f will stop working in a later release",
        ),
    ];
    let Some(at) = args
        .iter()
        .position(|a| !a.starts_with('-') && OLD.iter().any(|o| o.0 == a))
    else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    for (cmd, letter, cluster, note) in OLD {
        if args[at] != *cmd {
            continue;
        }
        let used = args[at + 1..].iter().take_while(|a| *a != "--").any(|a| {
            a.strip_prefix('-').is_some_and(|flags| {
                !flags.starts_with('-')
                    && flags.contains(*letter)
                    && flags.chars().all(|c| cluster.contains(c))
            })
        });
        if used {
            notes.push(*note);
        }
    }
    notes
}

/// Whether `bind` (host:port) listens only on this machine.
fn is_loopback(bind: &str) -> bool {
    let host = match bind.rsplit_once(':') {
        Some((h, _)) => h,
        None => bind,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `--server` was typed on the command line (not just set through
/// SPIDERFOOTPLUS_SERVER), for commands that only ever run here.
fn server_flag_typed() -> bool {
    std::env::args_os().any(|a| {
        let a = a.to_string_lossy();
        a == "--server" || a.starts_with("--server=")
    })
}

/// A reader that went away (`spiderfootplus events last | head`) makes the
/// next print fail. On Unix SIGPIPE ends the process quietly; on Windows the
/// print panics with "The pipe is being closed". End quietly there too, and
/// leave every other panic to the default hook.
fn quiet_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if is_broken_pipe(msg) {
            std::process::exit(0);
        }
        default(info);
    }));
}

fn is_broken_pipe(panic_message: &str) -> bool {
    // print!/println! say "failed printing to stdout: … (os error N)"; other
    // writers (clap_complete) panic with the error's Debug form.
    panic_message.contains("kind: BrokenPipe")
        || (panic_message.starts_with("failed printing to std")
            && (panic_message.contains("(os error 232)") // Windows: ERROR_NO_DATA
                || panic_message.contains("(os error 109)") // Windows: ERROR_BROKEN_PIPE
                || panic_message.contains("(os error 32)"))) // Unix: EPIPE
}

/// Where the commands that read scans find them: the local database or, with
/// `--server`, a copy of the server's scan list in memory. A scan's events
/// are copied when a command asks for that scan, so `show`, `report`,
/// `dossier`, `diff`, `events` and `export` work the same against a server.
struct Scans {
    store: Store,
    remote: Option<client::Remote>,
}

impl Scans {
    async fn open(
        cfg: &GlobalConfig,
        server: Option<&str>,
        token: Option<String>,
    ) -> anyhow::Result<Self> {
        match server {
            Some(srv) => {
                let remote = client::Remote::new(srv, token)?;
                let store = remote
                    .mirror()
                    .await
                    .with_context(|| format!("reading the scans on {srv}"))?;
                Ok(Self {
                    store,
                    remote: Some(remote),
                })
            }
            None => Ok(Self {
                store: Store::open(&cfg.database).await?,
                remote: None,
            }),
        }
    }

    /// Which scan `reference` means (`last`, a short id, a target, …),
    /// without fetching its events from a server.
    async fn resolve(&self, reference: &str) -> anyhow::Result<uuid::Uuid> {
        scanref::resolve(&self.store, reference).await
    }

    /// Which scan `reference` means, with its events and findings at hand.
    async fn get(&self, reference: &str) -> anyhow::Result<uuid::Uuid> {
        let id = self.resolve(reference).await?;
        self.fetch(id).await?;
        Ok(id)
    }

    async fn pair(&self, a: &str, b: Option<&str>) -> anyhow::Result<(uuid::Uuid, uuid::Uuid)> {
        let (x, y) = scanref::resolve_pair(&self.store, a, b).await?;
        self.fetch(x).await?;
        self.fetch(y).await?;
        Ok((x, y))
    }

    async fn fetch(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        if let Some(remote) = &self.remote {
            remote.fetch_scan(&self.store, id).await?;
        }
        Ok(())
    }
}

/// stderr writer for logs. While the live dashboard is drawing, a log line
/// would land in the middle of the in-place redraw, so lines are held back
/// and printed once the panel is gone.
struct GatedStderr;

impl std::io::Write for GatedStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if ui::live_panel_active() {
            ui::hold_log(buf);
            Ok(buf.len())
        } else {
            std::io::Write::write(&mut std::io::stderr(), buf)
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if ui::live_panel_active() {
            Ok(())
        } else {
            std::io::Write::flush(&mut std::io::stderr())
        }
    }
}

fn main() -> anyhow::Result<()> {
    quiet_broken_pipe();
    // The command future is large. Windows gives the main thread a 1 MiB stack, which a debug
    // build overflows, so the runtime is driven from a thread with Linux's default 8 MiB.
    std::thread::Builder::new()
        .name("main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("starting the async runtime")?
                .block_on(run())
        })
        .context("starting the main thread")?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

async fn run() -> anyhow::Result<()> {
    // Let `spiderfootplus ... | head` end quietly instead of panicking on EPIPE.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // Windows consoles that do not interpret colour and cursor codes by
    // default (the old conhost) are switched to; where that fails, plain text
    // and no live panel.
    #[cfg(windows)]
    {
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() && colored::control::set_virtual_terminal(true).is_err()
        {
            colored::control::set_override(false);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cli = Cli::parse();
    for note in deprecated_shorts(&args) {
        eprintln!("note: {note}");
    }
    let Some(cmd) = cli.cmd.take() else {
        ui::welcome();
        return Ok(());
    };
    ui::set_quiet(cli.quiet);
    // Commands that only ever run on this machine. A typed --server is a
    // mistake worth naming; SPIDERFOOTPLUS_SERVER in the environment is not.
    let here_only = match &cmd {
        Cmd::Try { .. } => Some("`try` runs a module on this machine"),
        Cmd::Health { .. } => Some("`health` checks the modules on this machine"),
        Cmd::Cloud { .. } => Some(
            "`cloud` works with this machine's scans and sign-in (a server's web UI has Save to account)",
        ),
        _ => None,
    };
    if let Some(why) = here_only {
        if cli.server.is_some() && server_flag_typed() {
            anyhow::bail!("{why}; drop --server");
        }
    }
    let level = if cli.quiet {
        "error"
    } else {
        match cli.verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    };
    // The DNS and TLS stacks log routine network hiccups (late UDP replies,
    // dropped ids) at warn. They are not actionable, so keep them out of the
    // read-out unless someone asks for everything with -vvv.
    let filter = if cli.verbose >= 3 {
        level.to_string()
    } else {
        format!("{level},hickory_proto=error,hickory_resolver=error,rustls=error")
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| filter.into()),
        )
        // Write logs to stderr, EXCEPT while the live dashboard owns the screen:
        // the panel redraws on stderr, so a log line landing mid-panel desyncs
        // the in-place redraw and strands "ghost" frames. Errors are still saved
        // to the scan store and surfaced in the end-of-scan module-health and
        // confidence read-outs, so nothing is lost.
        .with_writer(|| GatedStderr)
        .init();

    // A config path that doesn't exist is a mistake, not a request for defaults,
    // except for the commands that create the file.
    let creates_config = matches!(cmd, Cmd::Init { .. } | Cmd::Config { init: true, .. });
    if let Some(p) = cli.config.as_deref() {
        if !p.exists() && !creates_config {
            anyhow::bail!(
                "config file not found: {} (from -c or SPIDERFOOTPLUS_CONFIG)\n  \
                 create it with `{} init -c {}`, or leave out -c to use the defaults",
                p.display(),
                ui::invoked_as(),
                p.display()
            );
        }
    }
    // Without -c: ./spiderfootplus.yaml, else the one `init` writes to the
    // configuration folder.
    let config_path = cli
        .config
        .clone()
        .or_else(spiderfootplus_core::config::find_config);
    let mut cfg =
        GlobalConfig::load(config_path.as_deref()).with_context(|| match &config_path {
            Some(p) => format!("reading config file {}", p.display()),
            None => "loading config".to_string(),
        })?;
    // Overlay stored API keys (config file / env still take precedence). A
    // passphrase-protected store that can't be opened here is simply skipped;
    // the `keys` command surfaces the error when the user works with it directly.
    if let Ok(ks) = spiderfootplus_core::Keystore::open() {
        ks.merge_into(&mut cfg);
    }
    // OPSEC overrides from the command line take precedence over file/env/keystore.
    if cli.tor {
        cfg.proxy = Some("socks5://127.0.0.1:9050".to_string());
    }
    if let Some(p) = cli.proxy.as_ref() {
        cfg.proxy = Some(p.clone());
    }
    if let Some(ua) = cli.user_agent.as_ref() {
        cfg.user_agent = ua.clone();
    }

    // Where `init` and `config --init` write: -c, else the file already in
    // use, else the configuration folder (found from every folder).
    let write_config_to = || -> PathBuf {
        config_path
            .clone()
            .or_else(spiderfootplus_core::config::user_config_file)
            .unwrap_or_else(|| PathBuf::from(spiderfootplus_core::config::CONFIG_FILE))
    };

    match cmd {
        Cmd::Init { force } => {
            use colored::Colorize;
            const STARTER: &str = include_str!("../../../spiderfootplus.example.yaml");
            let ok = |label: &str, detail: String| {
                println!("  {} {}  {}", "✓".green(), label, detail.bright_black());
            };
            let note = |label: &str, detail: String| {
                println!(
                    "  {} {}  {}",
                    "·".bright_black(),
                    label,
                    detail.bright_black()
                );
            };
            println!("{}", "SETTING UP SPIDERFOOTPLUS".bold());

            // 1. Config file.
            let path = write_config_to();
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            if path.exists() && !force {
                note(
                    "config  ",
                    format!(
                        "{} already exists (keeping it; --force to replace)",
                        path.display()
                    ),
                );
            } else {
                std::fs::write(&path, STARTER)?;
                ok("config  ", format!("wrote {}", path.display()));
            }

            // 2. Database is writable.
            match Store::open(&cfg.database).await {
                Ok(_) => ok("database", format!("ready at {}", cfg.database.display())),
                Err(e) => note(
                    "database",
                    format!("cannot open {}: {e}", cfg.database.display()),
                ),
            }

            // 3. Modules available, and how many want an API key.
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let metas = reg.metas();
            let need_key = metas.iter().filter(|m| m.needs_api_key()).count();
            ok(
                "modules ",
                format!("{} ready ({} can use an API key)", metas.len(), need_key),
            );

            // 4. API keys and proxy, for awareness.
            if cfg.api_keys.is_empty() {
                note(
                    "api keys",
                    "none set (optional; most modules need none)".into(),
                );
            } else {
                ok("api keys", format!("{} set", cfg.api_keys.len()));
            }
            if let Some(p) = &cfg.proxy {
                ok("proxy   ", p.clone());
            }

            // 5. This machine, and how hard it can be pushed.
            let spec = sysspec::detect();
            let advice = sysspec::advise(&spec);
            ok("system  ", sysspec::one_line(&spec, &advice));

            let exe = ui::invoked_as();
            println!("\n{}", "NEXT".bold());
            println!("  {}", format!("{exe} scan <your-domain.com>").cyan());
            println!("  {}", format!("{exe} report last --brief").cyan());
            println!(
                "  {}",
                format!("{exe} modules --needs-key   which modules can use an API key")
                    .bright_black()
            );
            println!(
                "  {}",
                format!("edit {} for options (found automatically)", path.display()).bright_black()
            );
        }
        Cmd::Config { init, force } if init => {
            const STARTER: &str = include_str!("../../../spiderfootplus.example.yaml");
            let path = write_config_to();
            if path.exists() && !force {
                anyhow::bail!(
                    "{} already exists; pass --force to overwrite",
                    path.display()
                );
            }
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, STARTER)?;
            eprintln!("{} {}", ui::accent("wrote"), path.display());
            eprintln!(
                "edit it; it is found automatically (see `{} config`)",
                ui::invoked_as()
            );
        }
        Cmd::Config { .. } => {
            let src = match (&cli.config, &config_path) {
                (Some(p), _) => format!("{} (from -c or SPIDERFOOTPLUS_CONFIG)", p.display()),
                (None, Some(p)) => format!("{} (found automatically)", p.display()),
                (None, None) => format!(
                    "(none; built-in defaults; `{} init` writes one)",
                    ui::invoked_as()
                ),
            };
            println!("{}{src}", ui::key("config file"));
            let db_note = if std::env::var_os("SPIDERFOOTPLUS_DATABASE").is_some() {
                " (from SPIDERFOOTPLUS_DATABASE)"
            } else if cfg.database.is_relative() && cfg.database.exists() {
                " (in this folder; scans elsewhere use your data folder)"
            } else {
                ""
            };
            println!("{}{}{db_note}", ui::key("database"), cfg.database.display());
            println!("{}{}", ui::key("concurrency"), cfg.max_concurrency);
            println!("{}{}", ui::key("queue depth"), cfg.queue_depth);
            println!("{}{}s", ui::key("http timeout"), cfg.http_timeout_secs);
            println!("{}{}", ui::key("user agent"), cfg.user_agent);
            println!(
                "{}{}",
                ui::key("proxy"),
                cfg.proxy.as_deref().unwrap_or("(none)")
            );
            println!(
                "{}{}",
                ui::key("dns servers"),
                if cfg.dns_servers.is_empty() {
                    "(system)".to_string()
                } else {
                    cfg.dns_servers.join(", ")
                }
            );
            println!(
                "{}{}",
                ui::key("legacy dir"),
                cfg.legacy_modules_dir
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(none)".into())
            );
            if cfg.api_keys.is_empty() {
                println!("{}(none configured)", ui::key("api keys"));
            } else {
                let mut names: Vec<&str> = cfg.api_keys.keys().map(|s| s.as_str()).collect();
                names.sort_unstable();
                println!(
                    "{}{} set: {}",
                    ui::key("api keys"),
                    ui::accent(&names.len().to_string()),
                    names.join(", ")
                );
            }
        }
        Cmd::Types { json } => {
            use colored::Colorize;
            let mut v: Vec<_> = spiderfootplus_core::EventTypes::global().all().collect();
            v.sort_by(|a, b| a.name.cmp(&b.name));
            if json {
                let rows: Vec<_> = v
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "name": t.name,
                            "kind": format!("{:?}", t.kind).to_lowercase(),
                            "description": t.description,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            ui::columns(&format!("{:<36} {:<11} {}", "TYPE", "KIND", "DESCRIPTION"));
            for t in &v {
                let kind = format!("{:?}", t.kind).to_uppercase();
                println!(
                    "{:<36} {:<11} {}",
                    t.name.color(colored::Color::Cyan),
                    kind,
                    t.description.bright_black()
                );
            }
            ui::count(v.len(), "types");
        }
        Cmd::Cloud { action } => {
            use colored::Colorize;
            use spiderfootplus_core::cloud;
            match action {
                CloudAction::Login { token, paste } => {
                    use std::io::IsTerminal;
                    let browser = token.is_none() && !paste && std::io::stdin().is_terminal();
                    let from_browser = if browser {
                        browser_login(&cloud::base_url()).await?
                    } else {
                        None
                    };
                    let token = match (token, from_browser) {
                        (Some(t), _) => t,
                        (None, Some(t)) => t,
                        (None, None) => {
                            eprintln!(
                                "Make a token on {}/account (Sign in with OSINTverse), then paste it here.",
                                cloud::base_url()
                            );
                            use std::io::IsTerminal;
                            if std::io::stdin().is_terminal() {
                                rpassword::prompt_password("token: ")?
                            } else {
                                let mut s = String::new();
                                std::io::stdin().read_line(&mut s)?;
                                s
                            }
                        }
                    };
                    let token = token.trim().to_string();
                    let client = cloud::Client::new(cloud::base_url(), &token)?;
                    let me = client.me().await?;
                    spiderfootplus_core::Keystore::open()?.set(cloud::KEY_NAME, &token)?;
                    eprintln!(
                        "{} signed in as {} ({}) · {} of {} scans stored",
                        ui::accent("✓"),
                        me.name.bold(),
                        me.email,
                        me.quota.scans,
                        me.quota.max_scans
                    );
                    eprintln!("  push a scan: {} cloud push last", ui::invoked_as());
                }
                CloudAction::Logout => {
                    let removed = spiderfootplus_core::Keystore::open()?.remove(cloud::KEY_NAME)?;
                    eprintln!(
                        "{}",
                        if removed {
                            "token removed"
                        } else {
                            "no token was stored"
                        }
                    );
                }
                CloudAction::Whoami { json } => {
                    let client = cloud::Client::from_env()?;
                    let me = client.me().await?;
                    if json {
                        let v = serde_json::json!({
                            "name": me.name,
                            "email": me.email,
                            "site": client.base(),
                            "quota": {
                                "scans": me.quota.scans,
                                "max_scans": me.quota.max_scans,
                                "bytes": me.quota.bytes,
                            },
                        });
                        println!("{}", serde_json::to_string_pretty(&v)?);
                        return Ok(());
                    }
                    println!("{} ({}) on {}", me.name.bold(), me.email, client.base());
                    println!(
                        "{} of {} scans stored · {:.1} MB",
                        me.quota.scans,
                        me.quota.max_scans,
                        me.quota.bytes as f64 / 1048576.0
                    );
                }
                CloudAction::Push { scans } => {
                    let store = Store::open(&cfg.database).await?;
                    let client = cloud::Client::from_env()?;
                    for r in &scans {
                        let id = scanref::resolve(&store, r).await?;
                        match client.push(&store, id).await {
                            Ok(p) => eprintln!(
                                "{} {} {}{}",
                                ui::accent("✓"),
                                if p.replaced { "updated" } else { "saved" },
                                p.url,
                                if p.removed_oldest > 0 {
                                    format!(
                                        " ({} oldest removed to stay within the quota)",
                                        p.removed_oldest
                                    )
                                } else {
                                    String::new()
                                }
                            ),
                            Err(e) => {
                                eprintln!("{} {}: {e:#}", "✗".red(), scanref::short(id));
                                std::process::exit(1);
                            }
                        }
                    }
                }
                CloudAction::List { json } => {
                    let client = cloud::Client::from_env()?;
                    let list = client.list().await?;
                    if json {
                        let rows: Vec<_> = list
                            .iter()
                            .map(|s| {
                                serde_json::json!({
                                    "id": s.id,
                                    "target": s.target,
                                    "created": s.created,
                                    "grade": s.grade,
                                    "findings": s.findings,
                                    "event_count": s.event_count,
                                    "url": format!("{}/account/scan?id={}", client.base(), s.id),
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                        return Ok(());
                    }
                    if list.is_empty() {
                        eprintln!("no scans stored yet: {} cloud push last", ui::invoked_as());
                    }
                    for s in &list {
                        println!(
                            "{:<3} {:<32} {:<20} {:>5} findings {:>7} events  {}/account/scan?id={}",
                            s.grade.as_deref().unwrap_or("-"),
                            s.target,
                            s.created.get(..16).unwrap_or(&s.created).replace('T', " "),
                            s.findings,
                            s.event_count,
                            client.base(),
                            s.id
                        );
                    }
                }
            }
        }
        Cmd::Keys { action } => {
            use colored::Colorize;
            if let Some(srv) = cli.server.as_deref() {
                return keys_on_server(srv, cli.token.clone(), action).await;
            }
            let mut ks = spiderfootplus_core::Keystore::open()?;
            match action {
                KeysAction::Set {
                    module,
                    value,
                    force,
                } => {
                    let module = key_name(&module.to_lowercase()).to_string();
                    if spiderfootplus_core::keystore::is_reserved(&module) {
                        anyhow::bail!(
                            "`{module}` is not a module; use `{} cloud login` for the Cloud token",
                            ui::invoked_as()
                        );
                    }
                    if !force {
                        let reg = build_registry(&cfg, cli.legacy.as_ref());
                        let keyed: Vec<String> = reg
                            .metas()
                            .iter()
                            .filter(|m| m.needs_api_key())
                            .map(|m| key_name(&m.name).to_string())
                            .collect();
                        if !keyed.contains(&module) {
                            anyhow::bail!(
                                "no module named `{module}` takes an API key{}
  modules that do: {}
  (--force stores it anyway)",
                                ui::did_you_mean(&module, &keyed)
                                    .map(|m| format!("; did you mean `{m}`?"))
                                    .unwrap_or_default(),
                                keyed.join(", ")
                            );
                        }
                    }
                    let key = read_key(&module, value)?;
                    ks.set(&module, &key)?;
                    eprintln!("{} key for {}", ui::accent("stored"), module.cyan());
                }
                KeysAction::List { json } => {
                    let names = ks.names();
                    let masked = |n: &str| {
                        ks.get(n)
                            .map(|v| {
                                let tail: String = v.chars().rev().take(4).collect();
                                let tail: String = tail.chars().rev().collect();
                                format!("••••{tail}")
                            })
                            .unwrap_or_default()
                    };
                    if json {
                        let rows: Vec<_> = names
                            .iter()
                            .map(|n| serde_json::json!({"module": n, "hint": masked(n)}))
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else if names.is_empty() {
                        eprintln!(
                            "{}",
                            "no keys stored yet — add one with: spiderfootplus keys set <module>"
                                .bright_black()
                        );
                    } else {
                        for n in &names {
                            println!(
                                "{} {:<20} {}",
                                "●".green(),
                                n.cyan(),
                                masked(n).bright_black()
                            );
                        }
                        ui::count(names.len(), "keys");
                    }
                }
                KeysAction::Rm { module } => {
                    let module = key_name(&module.to_lowercase()).to_string();
                    if ks.remove(&module)? {
                        eprintln!("{} key for {}", ui::accent("removed"), module.cyan());
                    } else {
                        eprintln!("{}", format!("no key stored for {module}").bright_black());
                    }
                }
                KeysAction::Path => {
                    println!("{}", ks.path().display());
                }
            }
        }
        Cmd::Providers {
            status,
            free,
            category,
            json,
        } => {
            use colored::Colorize;
            if json {
                ui::plain_mode();
            }
            let mut ps = spiderfootplus_core::providers::load();
            if let Some(s) = &status {
                ps.retain(|p| p.status.eq_ignore_ascii_case(s));
            }
            if free {
                ps.retain(|p| p.free_trial == "yes" || p.free_trial == "limited");
            }
            if let Some(c) = &category {
                let c = c.to_lowercase();
                ps.retain(|p| p.category.to_lowercase().contains(&c));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&ps)?);
            } else {
                let status_color = |s: &str| match s {
                    "alive" => colored::Color::Green,
                    "degraded" => colored::Color::Yellow,
                    _ => colored::Color::BrightRed,
                };
                let access_color = |a: &str| match a {
                    "free" => colored::Color::Green,
                    "freemium" => colored::Color::Cyan,
                    "paid" => colored::Color::Yellow,
                    _ => colored::Color::BrightBlack,
                };
                let ks = spiderfootplus_core::Keystore::open().ok();
                ui::columns(&format!(
                    "  {:<22} {:<9} {:<9} {:<8} {}",
                    "PROVIDER", "STATUS", "ACCESS", "FREE", "CATEGORY"
                ));
                // Pad to the column width on the plain text, then colour, so ANSI
                // escape bytes never throw the alignment off and long names are
                // truncated instead of shoving the row right.
                let fit = |s: &str, w: usize| -> String {
                    let n = s.chars().count();
                    if n > w {
                        let mut t: String = s.chars().take(w - 1).collect();
                        t.push('…');
                        t
                    } else {
                        format!("{s:<w$}")
                    }
                };
                for p in &ps {
                    let free = match p.free_trial.as_str() {
                        "yes" => fit("yes", 8).green(),
                        "limited" => fit("limited", 8).yellow(),
                        _ => fit("no", 8).bright_black(),
                    };
                    let keyed = ks.as_ref().map(|k| k.contains(&p.id)).unwrap_or(false);
                    let marker = if keyed { "●".green() } else { " ".normal() };
                    println!(
                        "{} {} {} {} {} {}",
                        marker,
                        fit(&p.name, 22).cyan(),
                        fit(&p.status, 9).color(status_color(&p.status)),
                        fit(&p.access, 9).color(access_color(&p.access)),
                        free,
                        p.category.bright_black(),
                    );
                }
                let keyed = ks
                    .as_ref()
                    .map(|k| ps.iter().filter(|p| k.contains(&p.id)).count())
                    .unwrap_or(0);
                ui::count(ps.len(), "providers");
                if keyed > 0 {
                    eprintln!("{}", format!("● {keyed} with a key configured").green());
                }
                eprintln!(
                    "{}",
                    format!(
                        "register updated {}",
                        spiderfootplus_core::providers::updated()
                    )
                    .bright_black()
                );
            }
        }
        Cmd::Modules {
            use_case,
            needs_key,
            json,
        } => {
            use colored::Colorize;
            if json {
                ui::plain_mode();
            }
            let remote_metas;
            let reg;
            let mut metas: Vec<&spiderfootplus_core::ModuleMeta> = if let Some(srv) = &cli.server {
                remote_metas = client::Remote::new(srv, cli.token.clone())?
                    .modules()
                    .await?;
                remote_metas.iter().collect()
            } else {
                reg = build_registry(&cfg, cli.legacy.as_ref());
                reg.metas()
            };
            if let Some(uc) = use_case.and_then(use_case_filter) {
                metas.retain(|m| m.use_cases.contains(&uc));
            }
            if needs_key {
                metas.retain(|m| m.needs_api_key());
            }
            metas.sort_by(|a, b| a.name.cmp(&b.name));
            if json {
                println!("{}", serde_json::to_string_pretty(&metas)?);
            } else {
                let ks = spiderfootplus_core::Keystore::open().ok();
                for m in &metas {
                    let short = m.name.strip_prefix("sfp_").unwrap_or(&m.name);
                    let has_key = ks.as_ref().map(|k| k.contains(short)).unwrap_or(false);
                    let key = if m.needs_api_key() {
                        if has_key {
                            "[key●]".green().to_string()
                        } else {
                            "[key ]".yellow().to_string()
                        }
                    } else {
                        "      ".to_string()
                    };
                    let legacy = if m.flags.iter().any(|f| f == "legacy") {
                        "[py]".bright_black().to_string()
                    } else {
                        "    ".to_string()
                    };
                    println!("{:<28} {legacy} {key} {}", m.name.cyan(), m.summary);
                    if needs_key {
                        if let Some(src) = m.source.as_deref().filter(|s| !s.is_empty()) {
                            println!("{:<28}             {}", "", src.bright_black());
                        }
                    }
                }
                ui::count(metas.len(), "modules");
                if metas.iter().any(|m| m.needs_api_key()) {
                    eprintln!(
                        "{}",
                        format!(
                            "[key●] key stored · [key ] can use a key: {} keys set <module>",
                            ui::invoked_as()
                        )
                        .bright_black()
                    );
                }
            }
        }
        Cmd::Templates { dir, json } => {
            let mut tpls = spiderfootplus_templates::bundled();
            if let Some(d) = dir {
                let (imported, report) = spiderfootplus_templates::import::import_dir(&d);
                eprintln!(
                    "imported {} from {}, skipped {}",
                    report.imported,
                    d.display(),
                    report.skipped.len()
                );
                tpls.extend(imported);
            }
            if json {
                let rows: Vec<_> = tpls
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "id": t.id,
                            "severity": format!("{:?}", t.info.severity).to_lowercase(),
                            "name": t.info.name,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            use colored::Colorize;
            ui::columns(&format!("{:<32} {:<9} {}", "ID", "SEVERITY", "NAME"));
            for t in &tpls {
                let sev = format!("{:?}", t.info.severity).to_uppercase();
                println!(
                    "{:<32} {:<9} {}",
                    t.id.cyan(),
                    sev.color(ui::sev_color(&sev)),
                    t.info.name
                );
            }
            ui::count(tpls.len(), "templates");
        }
        Cmd::Rules { json } => {
            use colored::Colorize;
            let rules = spiderfootplus_core::correlation::bundled_rules();
            if json {
                let rows: Vec<_> = rules
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "risk": r.meta.risk,
                            "name": r.meta.name.split_whitespace().collect::<Vec<_>>().join(" "),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            ui::columns(&format!("{:<40} {:<7} {}", "RULE", "RISK", "NAME"));
            for r in &rules {
                println!(
                    "{:<40} {:<7} {}",
                    r.id.cyan(),
                    r.meta.risk.color(ui::sev_color(&r.meta.risk)),
                    r.meta.name.split_whitespace().collect::<Vec<_>>().join(" ")
                );
            }
            ui::count(rules.len(), "rules");
        }
        Cmd::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "spiderfootplus", &mut std::io::stdout());
        }
        Cmd::Scans { json } => {
            use colored::Colorize;
            if json {
                ui::plain_mode();
            }
            let store = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone())
                .await?
                .store;
            let rows = store.list_scans().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for (i, s) in rows.iter().enumerate() {
                    let st = format!("{:?}", s.status).to_uppercase();
                    let tag = match i {
                        0 => "last".to_string(),
                        1..=9 => format!("last~{i}"),
                        _ => String::new(),
                    };
                    println!(
                        "{}  {:<7}  {:<9} {:>6} evt  {:<24} {}",
                        scanref::short(s.id).bold(),
                        tag.bright_black(),
                        st.color(status_color(&st)),
                        s.event_count,
                        s.target.bold(),
                        s.created
                            .format("%Y-%m-%d %H:%M")
                            .to_string()
                            .bright_black()
                    );
                }
                ui::count(rows.len(), "scans");
                if !rows.is_empty() && ui::fancy() {
                    eprintln!(
                        "{}",
                        "refer to a scan by its short id, `last` / `last~1`, or the target name"
                            .bright_black()
                    );
                }
            }
        }
        Cmd::Resume { scan_id, stream } => {
            if let Some(srv) = cli.server.as_deref() {
                let scans = Scans::open(&cfg, Some(srv), cli.token.clone()).await?;
                let sid = scans.resolve(&scan_id).await?;
                let rec = scans
                    .store
                    .get_scan(sid)
                    .await?
                    .with_context(|| format!("no scan {sid}"))?;
                let remote = client::Remote::new(srv, cli.token.clone())?;
                remote.resume_scan(sid).await?;
                let scope = format!("{} modules · resumed", rec.modules.len());
                let shown = RemoteScan {
                    id: sid,
                    target: &rec.target,
                    kind: &rec.target_kind,
                    scope: &scope,
                };
                let all = TypeFilter::new(&[], &[]);
                follow_remote(&remote, shown, "tab", &all, std::time::Instant::now()).await?;
                return Ok(());
            }
            let store = Store::open(&cfg.database).await?;
            let sid = scanref::resolve(&store, &scan_id).await?;
            let rec = store
                .get_scan(sid)
                .await?
                .with_context(|| format!("no scan {sid}"))?;
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let scanner = Scanner::new(cfg, store, reg);
            let kind_str = rec.target_kind.clone();
            let scope_str = format!("{} modules · resumed", rec.modules.len());
            let started = std::time::Instant::now();
            let handle = scanner.resume(sid).await?;
            drive_scan(
                &scanner,
                handle,
                rec.target.clone(),
                kind_str,
                &scope_str,
                "tab",
                &TypeFilter::new(&[], &[]),
                None,
                stream,
                false,
                true,
                started,
            )
            .await?;
        }
        Cmd::Show { scan_id, json } => {
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            let rec = store
                .get_scan(scan_id)
                .await?
                .with_context(|| format!("no scan {scan_id}"))?;
            if json {
                let found = store.correlations(scan_id).await?;
                let conf = confidence::for_scan(&store, scan_id).await.ok();
                let (grade, score) = ui::grade_for(&found);
                let counts: Vec<_> = store
                    .summary(scan_id)
                    .await?
                    .into_iter()
                    .map(|(t, n)| serde_json::json!({"type": t, "count": n}))
                    .collect();
                let v = serde_json::json!({
                    "scan": rec,
                    "grade": grade,
                    "score": score,
                    "confidence": conf.map(|c| format!("{:?}", c.level).to_lowercase()),
                    "types": counts,
                    "findings": found,
                    "modules": store.module_health(scan_id).await?,
                });
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            use colored::Colorize;
            let st = format!("{:?}", rec.status).to_uppercase();
            println!("{}{}", ui::key("target"), rec.target.bold());
            println!("{}{}", ui::key("status"), st.color(status_color(&st)));
            println!("{}{}", ui::key("events"), rec.event_count);
            println!("{}{}", ui::key("modules"), rec.modules.join(", "));
            println!("{}{}", ui::key("created"), rec.created.to_rfc3339());
            ui::summary(&store.summary(scan_id).await?);
            let found = store.correlations(scan_id).await?;
            ui::findings(&found);
            let conf = confidence::for_scan(&store, scan_id).await.ok();
            ui::posture(&found, conf.as_ref());
            ui::modules_health(&store.module_health(scan_id).await?, true);
        }
        Cmd::Diff {
            old_scan,
            new_scan,
            output,
            out,
        } => {
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let (old_scan, new_scan) = scans.pair(&old_scan, new_scan.as_deref()).await?;
            let store = scans.store;
            let d = diff::gather(&store, old_scan, new_scan).await?;
            let md = output.eq_ignore_ascii_case("md") || output.eq_ignore_ascii_case("markdown");
            match out {
                Some(path) => {
                    std::fs::write(&path, d.markdown())?;
                    eprintln!("wrote {}", path.display());
                }
                None if md => println!("{}", d.markdown()),
                None => d.print_text(),
            }
        }
        Cmd::Summarize {
            scan_id,
            model,
            effort,
            out,
            dry_run,
        } => {
            const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
            if !EFFORTS.contains(&effort.as_str()) {
                anyhow::bail!("--effort must be one of: {}", EFFORTS.join(", "));
            }
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let digest = summarize::digest(&scans.store, scan_id).await?;
            if dry_run {
                println!("{}", serde_json::to_string_pretty(&digest)?);
            } else {
                let key = summarize::api_key()?;
                eprintln!("asking {model} for a brief (this can take a minute)...");
                let brief = summarize::brief(&digest, &key, &model, &effort).await?;
                if brief.truncated {
                    eprintln!("note: the brief hit the length limit and may end abruptly");
                }
                eprintln!(
                    "{} \u{b7} {} tokens in, {} out",
                    brief.model, brief.input_tokens, brief.output_tokens
                );
                match out {
                    Some(p) => {
                        std::fs::write(&p, &brief.markdown)?;
                        eprintln!("wrote {}", p.display());
                    }
                    None => println!("{}", brief.markdown),
                }
            }
        }
        Cmd::Report {
            scan_id,
            output,
            json,
            out,
            open,
            brief,
        } => {
            let output = if json { "json".to_string() } else { output };
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            // PDF is the HTML report rendered through a headless browser.
            if output.eq_ignore_ascii_case("pdf") {
                let body = report::html(&store, scan_id).await?;
                let pdf_path = out.unwrap_or_else(|| {
                    PathBuf::from(format!("report-{}.pdf", &scan_id.to_string()[..8]))
                });
                let tmp = std::env::temp_dir()
                    .join(format!("spiderfootplus-report-{}.html", std::process::id()));
                std::fs::write(&tmp, &body)?;
                match find_chromium() {
                    Some(browser) => {
                        let res = render_pdf(&browser, &tmp, &pdf_path);
                        let _ = std::fs::remove_file(&tmp);
                        res?;
                        let abs = std::fs::canonicalize(&pdf_path).unwrap_or_else(|_| {
                            std::env::current_dir()
                                .map(|d| d.join(&pdf_path))
                                .unwrap_or_else(|_| pdf_path.clone())
                        });
                        eprintln!("wrote {}", pdf_path.display());
                        eprintln!("{}", ui::file_link(&abs));
                        if open {
                            if let Err(e) = open_in_browser(&abs) {
                                eprintln!("could not open automatically: {e}");
                            }
                        }
                    }
                    None => {
                        let _ = std::fs::remove_file(&tmp);
                        let html_path = pdf_path.with_extension("html");
                        std::fs::write(&html_path, &body)?;
                        eprintln!("No Chrome, Edge or Chromium found to render a PDF directly.");
                        eprintln!(
                            "Wrote {} instead — open it and choose Print \u{2192} Save as PDF.",
                            html_path.display()
                        );
                        eprintln!(
                            "(Set SPIDERFOOTPLUS_CHROME to a browser's path to produce PDFs directly.)"
                        );
                    }
                }
                return Ok(());
            }
            let html = output.eq_ignore_ascii_case("html");
            // The interactive HTML report fetches every event, so it has its own path.
            if html {
                let body = report::html(&store, scan_id).await?;
                let path = out.unwrap_or_else(|| {
                    PathBuf::from(format!("report-{}.html", &scan_id.to_string()[..8]))
                });
                std::fs::write(&path, body)?;
                let abs = std::fs::canonicalize(&path).unwrap_or_else(|_| {
                    std::env::current_dir()
                        .map(|d| d.join(&path))
                        .unwrap_or(path.clone())
                });
                eprintln!("wrote {}", path.display());
                eprintln!("{}", ui::file_link(&abs));
                if open {
                    if let Err(e) = open_in_browser(&abs) {
                        eprintln!("could not open browser automatically: {e}");
                    }
                }
                return Ok(());
            }
            let rep = report::gather(&store, scan_id).await?;
            let md = output.eq_ignore_ascii_case("md") || output.eq_ignore_ascii_case("markdown");
            let json = output.eq_ignore_ascii_case("json");
            match out {
                Some(path) => {
                    let body = if json { rep.json() } else { rep.markdown() };
                    std::fs::write(&path, body)?;
                    eprintln!("wrote {}", path.display());
                }
                None if json => println!("{}", rep.json()),
                None if md => println!("{}", rep.markdown()),
                None if brief => rep.print_brief(),
                None => rep.print_text(),
            }
        }
        Cmd::Dossier {
            scan_id,
            output,
            out,
        } => {
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            let d = dossier::gather(&store, scan_id).await?;
            let md = output.eq_ignore_ascii_case("md") || output.eq_ignore_ascii_case("markdown");
            match out {
                Some(path) => {
                    std::fs::write(&path, d.markdown())?;
                    eprintln!("wrote {}", path.display());
                }
                None if md => println!("{}", d.markdown()),
                None => d.print_text(),
            }
        }
        Cmd::Events {
            scan_id,
            r#type,
            limit,
            offset,
            json,
        } => {
            use colored::Colorize;
            if json {
                ui::plain_mode();
            }
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            let evs = store
                .events(scan_id, r#type.as_deref(), limit, offset)
                .await?;
            if json {
                for e in &evs {
                    println!("{}", serde_json::to_string(e)?);
                }
            } else {
                for e in &evs {
                    println!(
                        "{:<32} {:<24} {}",
                        e.event_type.green(),
                        e.module.cyan(),
                        e.data.replace('\n', " ")
                    );
                }
                ui::count(evs.len(), "events");
            }
        }
        Cmd::Delete { scan_id, yes } => {
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.resolve(&scan_id).await?;
            let store = &scans.store;
            let rec = store.get_scan(scan_id).await?;
            let detail = rec
                .as_ref()
                .map(|r| format!("{} ({} events)", r.target, r.event_count))
                .unwrap_or_else(|| scan_id.to_string());
            if !yes && !confirm(&format!("delete scan {detail} and all its data?")) {
                eprintln!("cancelled");
                return Ok(());
            }
            match &scans.remote {
                Some(remote) => remote.delete_scan(scan_id).await?,
                None => store.delete_scan(scan_id).await?,
            }
            eprintln!("{} {scan_id}", ui::accent("deleted"));
        }
        Cmd::Correlate { scan_id } => {
            if cli.server.is_some() {
                anyhow::bail!(
                    "correlate saves its findings in the local database, so it runs where \
                     the database is (a server already correlates each scan when it ends)"
                );
            }
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            let found = spiderfootplus_core::correlation::correlate_scan(&store, scan_id).await?;
            store.replace_correlations(scan_id, &found).await?;
            if found.is_empty() {
                eprintln!("no findings");
            } else {
                ui::findings(&found);
            }
        }
        Cmd::Export {
            scan_id,
            output,
            out,
        } => {
            let fmt = spiderfootplus_core::ExportFormat::parse(&output).with_context(|| {
                format!("unknown format {output}; use json, csv, gexf or sarif")
            })?;
            let scans = Scans::open(&cfg, cli.server.as_deref(), cli.token.clone()).await?;
            let scan_id = scans.get(&scan_id).await?;
            let store = scans.store;
            let rendered = store.export(scan_id, fmt).await?;
            match out {
                Some(path) => {
                    std::fs::write(&path, rendered)?;
                    eprintln!("wrote {}", path.display());
                }
                None => println!("{rendered}"),
            }
        }
        Cmd::Try {
            module,
            event_type,
            data,
            target,
        } => {
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let m = reg
                .get(&module)
                .with_context(|| format!("no module named {module}"))?
                .clone();
            let tgt = Target::parse(target.as_deref().unwrap_or(&data)).unwrap_or(Target {
                value: data.clone(),
                kind: spiderfootplus_core::TargetKind::Domain,
            });
            let http = spiderfootplus_core::http::HttpClient::new(&cfg)?;
            let opts = cfg.options_for(&module, &m.meta().default_options());
            let (ctx, mut rx) =
                spiderfootplus_core::ModuleCtx::standalone(tgt.clone(), &module, opts, http);
            if let Err(e) = m.setup(&ctx).await {
                eprintln!("module setup failed: {e:#}");
                std::process::exit(2);
            }
            let root = spiderfootplus_core::Event::root(ctx.scan_id, &tgt.value);
            let ev = spiderfootplus_core::Event::new(
                ctx.scan_id,
                event_type,
                data,
                "spiderfootplus",
                Some(&root),
            );
            let started = std::time::Instant::now();
            if let Err(e) = m.handle(&ev, &ctx).await {
                eprintln!("module error: {e:#}");
            }
            drop(ctx);
            let mut n = 0;
            while let Some(e) = rx.recv().await {
                use colored::Colorize;
                n += 1;
                println!("{:<32} {}", e.event_type.green(), e.data.replace('\n', " "));
            }
            let dur = format!("{:.1?}", started.elapsed());
            let noun = if n == 1 { "event" } else { "events" };
            eprintln!("{} {noun} in {dur}", ui::accent(&n.to_string()));
        }
        Cmd::Scan {
            targets,
            as_kind,
            targets_file,
            profile,
            modules,
            use_case,
            set,
            output,
            json,
            types,
            exclude,
            skip,
            only,
            out,
            name,
            stream,
            jobs,
            strict,
            push,
            fail_on,
        } => {
            let output = if json { "json".to_string() } else { output };
            if push && cli.server.is_some() {
                anyhow::bail!(
                    "--push uploads a local scan; with --server, push from the server's UI"
                );
            }
            if output == "json" || output == "csv" {
                ui::plain_mode();
            }
            let raw_targets = collect_targets(&targets, targets_file.as_deref())?;
            if raw_targets.is_empty() {
                anyhow::bail!("no targets given");
            }
            // Check every target before printing anything or starting a scan.
            for t in &raw_targets {
                classify_target(t, as_kind)?;
            }
            let multi = raw_targets.len() > 1;
            let show = TypeFilter::new(&types, &exclude);

            // Remote mode: hand each target to the server and stream it.
            if let Some(srv) = &cli.server {
                let remote = client::Remote::new(srv, cli.token.clone())?;
                let prof = profile.as_deref().map(profiles::find).transpose()?;
                let modules = if modules.is_empty() {
                    prof.as_ref().map(|p| p.modules.clone()).unwrap_or_default()
                } else {
                    modules
                };
                let uc = uc_name(
                    use_case
                        .or_else(|| {
                            prof.as_ref()
                                .and_then(|p| p.use_case.as_deref())
                                .map(uc_from_name)
                        })
                        .unwrap_or(UseCaseArg::Footprint),
                );
                if !set.is_empty() || prof.as_ref().is_some_and(|p| !p.options.is_empty()) {
                    eprintln!("note: module options are not sent to a server; it uses its own configuration");
                }
                if !skip.is_empty() || !only.is_empty() {
                    anyhow::bail!("--skip and --only work on local scans only; drop --server");
                }
                if fail_on.is_some() {
                    anyhow::bail!("--fail-on works on local scans only; drop --server");
                }
                for (i, t) in raw_targets.iter().enumerate() {
                    let target = classify_target(t, as_kind)?;
                    let started = std::time::Instant::now();
                    // `username:jsmith`, so the server reads it as the same kind.
                    let id = remote.start_scan(&target.spec(), &modules, uc).await?;
                    let scope = if modules.is_empty() {
                        format!("{uc} set")
                    } else {
                        format!("{} modules · {uc}", modules.len())
                    };
                    let kind_str = format!("{:?}", target.kind).to_lowercase();
                    let shown = RemoteScan {
                        id,
                        target: &target.value,
                        kind: &kind_str,
                        scope: &scope,
                    };
                    follow_remote(&remote, shown, &output, &show, started).await?;
                    if multi && i + 1 < raw_targets.len() {
                        eprintln!();
                    }
                }
                return Ok(());
            }

            // Local mode: one registry + store + scanner, reused for every target.
            apply_scope(&mut cfg, &skip, &only)?;
            if !cfg.scope.is_empty() {
                // Fail before the first scan if --skip covers any target.
                for t in &raw_targets {
                    if let Ok(target) = classify_target(t, as_kind) {
                        cfg.scope.compile(&target.value)?;
                    }
                }
            }
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let mut plan = plan_scan(&reg, &mut cfg, profile.as_deref(), modules, use_case, &set)?;
            // OPSEC: raw-TCP modules open direct connections to the target that
            // bypass any proxy and expose the operator's IP. --strict drops them.
            let rawtcp: Vec<String> = plan
                .wanted
                .iter()
                .filter(|m| {
                    reg.get(m)
                        .is_some_and(|d| d.meta().flags.iter().any(|f| f == "rawtcp"))
                })
                .cloned()
                .collect();
            if strict {
                plan.wanted.retain(|m| !rawtcp.contains(m));
            }
            print_opsec(cfg.proxy.as_deref(), &rawtcp, strict);
            let (wanted, resolve_deps, scope) = (plan.wanted, plan.resolve_deps, plan.scope);
            let store = Store::open(&cfg.database).await?;
            let scanner = Scanner::new(cfg, store, reg);

            // Concurrent multi-target path: scan several at once with a compact
            // one-line result each. Only for the default terminal output; JSON,
            // CSV and --stream stay sequential so their streams aren't interleaved.
            let concurrent = jobs > 1 && multi && output == "tab" && !stream;
            if concurrent {
                use colored::Colorize;
                use std::sync::Arc;
                if push {
                    eprintln!(
                        "note: --push runs with -j 1; push these afterwards with `{} cloud push <target>`",
                        ui::invoked_as()
                    );
                }
                if fail_on.is_some() {
                    eprintln!("note: --fail-on runs with -j 1; this run will not fail on findings");
                }
                let scanner = Arc::new(scanner);
                let sem = Arc::new(tokio::sync::Semaphore::new(jobs));
                eprintln!(
                    "{} targets · {} at a time",
                    ui::accent(&raw_targets.len().to_string()),
                    ui::accent(&jobs.to_string())
                );
                let mut set = tokio::task::JoinSet::new();
                for t in &raw_targets {
                    let target = classify_target(t, as_kind)?;
                    let out_path = out.as_ref().map(|p| per_target_path(p, &target.value));
                    let scanner = scanner.clone();
                    let sem = sem.clone();
                    let wanted = wanted.clone();
                    set.spawn(async move {
                        let _permit = sem.acquire_owned().await;
                        scan_quiet(
                            &scanner,
                            target,
                            wanted,
                            resolve_deps,
                            None,
                            out_path.as_deref(),
                        )
                        .await
                    });
                }
                let (mut ok, mut failed) = (0u32, 0u32);
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok(Ok(line)) => {
                            ok += 1;
                            println!("  {} {line}", "✓".green());
                        }
                        Ok(Err(e)) => {
                            failed += 1;
                            println!("  {} {e}", "✗".red());
                        }
                        Err(e) => {
                            failed += 1;
                            println!("  {} task error: {e}", "✗".red());
                        }
                    }
                }
                eprintln!(
                    "\n{} done · {} ok · {} failed",
                    ui::accent(&raw_targets.len().to_string()),
                    ok,
                    failed
                );
            } else {
                if multi {
                    eprintln!(
                        "{} targets queued",
                        ui::accent(&raw_targets.len().to_string())
                    );
                }
                let mut failed_gate: Vec<String> = Vec::new();
                let mut not_pushed: Vec<String> = Vec::new();
                for (i, t) in raw_targets.iter().enumerate() {
                    let target = classify_target(t, as_kind)?;
                    let target_value = target.value.clone();
                    let scan_name = if multi { None } else { name.clone() };
                    let out_path = match (&out, multi) {
                        (Some(p), true) => Some(per_target_path(p, &target.value)),
                        (Some(p), false) => Some(p.clone()),
                        (None, _) => None,
                    };
                    let id = run_local_scan(
                        &scanner,
                        target,
                        wanted.clone(),
                        resolve_deps,
                        &scope,
                        scan_name,
                        &output,
                        &show,
                        out_path.as_deref(),
                        stream,
                        multi,
                        true,
                    )
                    .await?;
                    if push && !cloud_push(&scanner.store, id).await {
                        not_pushed.push(target_value);
                    }
                    if let Some(min) = &fail_on {
                        let found = scanner.store.correlations(id).await?;
                        if let Some(worst) = gate_breach(&found, min) {
                            failed_gate.push(format!(
                                "{} ({worst})",
                                scanner
                                    .store
                                    .get_scan(id)
                                    .await?
                                    .map(|r| r.target)
                                    .unwrap_or_default()
                            ));
                        }
                    }
                    if multi && i + 1 < raw_targets.len() {
                        eprintln!("\n{}", ui::rule());
                    }
                }
                // The scans are stored; only the upload failed. Exit non-zero so
                // scripts notice, and say how to retry.
                let push_failed = (!not_pushed.is_empty()).then(|| {
                    format!(
                        "{} not uploaded to your account (the scan is stored locally); retry with `{} cloud push {}`",
                        if not_pushed.len() == 1 { "the scan was".to_string() } else { format!("{} scans were", not_pushed.len()) },
                        ui::invoked_as(),
                        not_pushed.join(" ")
                    )
                });
                if !failed_gate.is_empty() {
                    if let Some(why) = &push_failed {
                        eprintln!("{why}");
                    }
                    eprintln!(
                        "\nfindings at or above --fail-on {}: {}",
                        fail_on.as_deref().unwrap_or("").to_lowercase(),
                        failed_gate.join(", ")
                    );
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                    std::process::exit(EXIT_FINDINGS);
                }
                if let Some(why) = push_failed {
                    anyhow::bail!(why);
                }
            }
        }
        Cmd::Profiles { action } => match action.unwrap_or(ProfilesAction::List { json: false }) {
            ProfilesAction::List { json } => {
                let all = profiles::all()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&all)?);
                    return Ok(());
                }
                let w = all.iter().map(|p| p.name.len()).max().unwrap_or(8);
                for p in &all {
                    let n = if p.modules.is_empty() {
                        "use case".to_string()
                    } else {
                        format!("{} modules", p.modules.len())
                    };
                    let tag = if p.builtin { "" } else { " (saved)" };
                    println!(
                        "{:<w$}  {:<11} {}{tag}",
                        ui::accent(&p.name),
                        n,
                        p.about,
                        w = w + ui::accent("").len()
                    );
                }
                eprintln!(
                    "\nuse: {} scan <target> -p <profile>   ·   custom profiles: {}",
                    ui::invoked_as(),
                    profiles::store_path()?.display()
                );
            }
            ProfilesAction::Show { name } => {
                let p = profiles::find(&name)?;
                let reg = build_registry(&cfg, cli.legacy.as_ref());
                println!("{}  {}", ui::accent(&p.name), p.about);
                let mods = if p.modules.is_empty() {
                    let uc = uc_from_name(p.use_case.as_deref().unwrap_or("footprint"));
                    println!("{}{} (use case)", ui::key("modules"), uc_name(uc));
                    modules_for(&reg, uc)
                } else {
                    p.modules.clone()
                };
                for m in &mods {
                    let about = reg
                        .get(m)
                        .map(|x| x.meta().summary.clone())
                        .unwrap_or_default();
                    println!("  {m:<18} {about}");
                }
                for (m, kv) in &p.options {
                    for (k, v) in kv {
                        println!("{}{m}.{k}={v}", ui::key("option"));
                    }
                }
            }
            ProfilesAction::Save {
                name,
                from,
                modules,
                set,
                about,
            } => {
                let base = from.as_deref().map(profiles::find).transpose()?;
                let reg = build_registry(&cfg, cli.legacy.as_ref());
                let mut p = profiles::Profile {
                    name: name.clone(),
                    ..base.clone().unwrap_or_default()
                };
                p.builtin = false;
                if !modules.is_empty() {
                    p.modules = modules;
                    p.use_case = None;
                }
                for s in &set {
                    let (m, k, v) = profiles::parse_set(s)?;
                    p.options.entry(m).or_default().insert(k, v);
                }
                p.about = about.unwrap_or_else(|| match &base {
                    Some(b) => format!("based on {}", b.name),
                    None => String::new(),
                });
                if p.modules.is_empty() && p.use_case.is_none() {
                    anyhow::bail!("give modules with -m, or start from a profile with --from");
                }
                profiles::validate(&reg, &p.modules, &p.options)?;
                let path = profiles::save(p)?;
                eprintln!("saved profile {} to {}", ui::accent(&name), path.display());
            }
            ProfilesAction::Rm { name } => {
                if profiles::remove(&name)? {
                    eprintln!("removed profile {name}");
                } else {
                    anyhow::bail!("no saved profile named {name:?}");
                }
            }
        },
        Cmd::Watch {
            target,
            as_kind,
            profile,
            modules,
            set,
            every,
            once,
            webhook,
            webhook_secret,
            alert_on,
            skip,
            only,
            push,
        } => {
            if cli.server.is_some() {
                anyhow::bail!("watch runs locally; drop --server");
            }
            let interval = if once {
                None
            } else {
                Some(watch::parse_interval(every.as_deref().unwrap_or("1d"))?)
            };
            let target = classify_target(&target, as_kind)?;
            apply_scope(&mut cfg, &skip, &only)?;
            cfg.scope.compile(&target.value)?;
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let plan = plan_scan(&reg, &mut cfg, profile.as_deref(), modules, None, &set)?;
            let store = Store::open(&cfg.database).await?;
            let scanner = Scanner::new(cfg, store, reg);
            if let Some(iv) = interval {
                eprintln!(
                    "watching {} · {} · every {} · Ctrl+C to stop",
                    ui::accent(&target.value),
                    plan.scope,
                    watch::human(iv)
                );
            }
            let show = TypeFilter::new(&[], &[]);
            loop {
                let id = run_local_scan(
                    &scanner,
                    target.clone(),
                    plan.wanted.clone(),
                    plan.resolve_deps,
                    &plan.scope,
                    None,
                    "tab",
                    &show,
                    None,
                    false,
                    false,
                    false,
                )
                .await?;
                let finished =
                    scanner.store.get_scan(id).await?.is_some_and(|r| {
                        matches!(r.status, spiderfootplus_core::ScanStatus::Finished)
                    });
                if !finished {
                    eprintln!("scan did not finish; watch stopped");
                    break;
                }
                if push {
                    // A failed upload is reported but doesn't stop the watch.
                    cloud_push(&scanner.store, id).await;
                }
                let alerts = Alerts {
                    url: webhook.as_deref(),
                    secret: webhook_secret.as_deref(),
                    on: alert_on,
                };
                let changed = report_changes(&scanner.store, id, &target.value, &alerts).await?;
                let Some(iv) = interval else {
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                    std::process::exit(if changed { watch::EXIT_CHANGED } else { 0 });
                };
                let next = chrono::Local::now()
                    + chrono::Duration::from_std(iv).unwrap_or(chrono::Duration::days(1));
                let when = if iv.as_secs() >= 86_400 {
                    next.format("%a %d %b %H:%M").to_string()
                } else {
                    next.format("%H:%M").to_string()
                };
                eprintln!(
                    "\n{} next scan {when} (in {}) · Ctrl+C to stop",
                    ui::accent("◷"),
                    watch::human(iv)
                );
                tokio::select! {
                    _ = tokio::time::sleep(iv) => {}
                    _ = tokio::signal::ctrl_c() => {
                        eprintln!("watch stopped");
                        break;
                    }
                }
                eprintln!("\n{}", ui::rule());
            }
        }
        Cmd::Serve {
            bind,
            no_auth,
            token,
            new_token,
        } => {
            if no_auth && !is_loopback(&bind) {
                anyhow::bail!(
                    "--no-auth would let anyone who can reach {bind} run scans and read \
                     results, so it is only allowed on 127.0.0.1, ::1 or localhost. Keep the \
                     token, or make read-only tokens for others on the Settings page"
                );
            }
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let store = Store::open(&cfg.database).await?;
            let database = cfg.database.display().to_string();
            let scanner = Arc::new(Scanner::new(cfg, store, reg));
            use colored::Colorize;
            let url = format!("http://{}", bind.replace("0.0.0.0", "127.0.0.1"));
            eprintln!("{} {}", ui::accent("web ui"), url.bold());
            eprintln!("{}{database}", ui::key("database"));
            let token = if no_auth {
                tracing::warn!("API authentication disabled");
                None
            } else {
                let (t, how) = match token {
                    Some(t) => (t, "from --token or SPIDERFOOTPLUS_API_TOKEN".to_string()),
                    None => serve_token(new_token),
                };
                // The token rides in the URL fragment, which the browser never
                // sends to the server; the UI stores it and drops it from the URL.
                eprintln!(
                    "{} {}",
                    ui::accent("sign in"),
                    format!("{url}/#token={t}").bold()
                );
                eprintln!("{}  {t}  ({how})", ui::key("api token"));
                eprintln!("   API clients send it as: Authorization: Bearer <token>");
                Some(Arc::new(t))
            };
            spiderfootplus_api::serve(
                spiderfootplus_api::AppState::new(scanner, token, Some(url)),
                &bind,
            )
            .await?;
        }
        Cmd::Mcp { action: None } => {
            mcp::serve(cfg, cli.legacy.clone()).await?;
        }
        Cmd::Mcp {
            action: Some(McpAction::Config { client }),
        } => {
            print!("{}", mcp::client_config(client.as_deref())?);
        }
        Cmd::Feedback { kind, print } => {
            let version = format!("spiderfootplus {}", env!("CARGO_PKG_VERSION"));
            let platform = format!(
                "{} ({})",
                sysinfo::System::long_os_version()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| std::env::consts::OS.to_string()),
                std::env::consts::ARCH
            );
            let link = feedback_url(kind, &version, &platform);
            if !ui::quiet() {
                eprintln!(
                    "{}",
                    match kind {
                        FeedbackKind::Bug => format!(
                            "A bug report form on GitHub, with {version} and {platform} filled in. \
                             Leave out private targets and keys. Nothing is sent until you submit it."
                        ),
                        FeedbackKind::Idea =>
                            "A feature request form on GitHub. Nothing is sent until you submit it."
                                .to_string(),
                        FeedbackKind::Question =>
                            "Questions and ideas to talk over go to GitHub Discussions.".to_string(),
                        FeedbackKind::Security =>
                            "Security issues are reported privately, never in a public issue \
                             (see SECURITY.md). Only the maintainers see the report."
                                .to_string(),
                    }
                );
            }
            println!("{link}");
            if !print && open_in_browser(&link).is_err() {
                eprintln!("(open the address above yourself)");
            }
        }
        Cmd::Doctor => {
            let spec = sysspec::detect();
            let advice = sysspec::advise(&spec);
            sysspec::print_report(&spec, &advice);
        }
        Cmd::Health {
            modules,
            json,
            timeout,
            jobs,
        } => {
            let reg = build_registry(&cfg, cli.legacy.as_ref());
            let report = health::run(
                &reg,
                &cfg,
                &modules,
                std::time::Duration::from_secs(timeout),
                jobs,
            )
            .await?;
            // A full check is kept, so `serve`'s Health page shows when the
            // sources were last checked, from here or from the web UI.
            if modules.is_empty() {
                if let Ok(store) = Store::open(&cfg.database).await {
                    if let Ok(v) = serde_json::to_value(&report) {
                        let _ = store.save_health(chrono::Utc::now(), &v).await;
                    }
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                health::print(&report);
            }
            if report.failed() > 0 {
                std::process::exit(4);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    fn finding(risk: &str) -> spiderfootplus_core::Correlation {
        spiderfootplus_core::Correlation {
            id: uuid::Uuid::nil(),
            scan_id: uuid::Uuid::nil(),
            rule_id: "r".into(),
            rule_name: "r".into(),
            risk: risk.into(),
            title: "t".into(),
            event_ids: vec![],
        }
    }

    #[test]
    fn fail_on_threshold() {
        let found = [finding("LOW"), finding("HIGH")];
        assert_eq!(gate_breach(&found, "HIGH").as_deref(), Some("high"));
        assert_eq!(gate_breach(&found, "MEDIUM").as_deref(), Some("high"));
        assert_eq!(gate_breach(&found, "CRITICAL"), None);
        assert_eq!(gate_breach(&[], "INFO"), None);
        assert_eq!(parse_severity("High").as_deref(), Ok("HIGH"));
        assert!(parse_severity("loud").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_old_short_flags_get_a_note_only_where_they_are_going_away() {
        assert_eq!(deprecated_shorts(&args("report last -b")).len(), 1);
        assert_eq!(deprecated_shorts(&args("-v report last -vb")).len(), 1);
        assert_eq!(deprecated_shorts(&args("providers -f")).len(), 1);
        assert!(deprecated_shorts(&args("report last --brief")).is_empty());
        assert!(deprecated_shorts(&args("serve -b 0.0.0.0:5001")).is_empty());
        assert!(deprecated_shorts(&args("scan -f targets.txt")).is_empty());
        // -o takes a value, so "-ob" is not -b.
        assert!(deprecated_shorts(&args("report last -ob")).is_empty());
        assert!(deprecated_shorts(&args("report last -- -b")).is_empty());
    }

    #[test]
    fn only_a_closed_pipe_ends_quietly() {
        assert!(is_broken_pipe(
            "failed printing to stdout: The pipe is being closed. (os error 232)"
        ));
        assert!(is_broken_pipe(
            "failed printing to stdout: Broken pipe (os error 32)"
        ));
        assert!(!is_broken_pipe(
            "failed printing to stdout: No space left on device (os error 28)"
        ));
        assert!(is_broken_pipe(
            "failed to write completion file: Os { code: 109, kind: BrokenPipe, message: \"The pipe has been ended.\" }"
        ));
        assert!(!is_broken_pipe("index out of bounds"));
    }

    #[test]
    fn no_auth_is_for_this_machine_only() {
        assert!(is_loopback("127.0.0.1:5001"));
        assert!(is_loopback("localhost:5001"));
        assert!(is_loopback("[::1]:5001"));
        assert!(!is_loopback("0.0.0.0:5001"));
        assert!(!is_loopback("192.168.1.10:5001"));
        assert!(!is_loopback("[::]:5001"));
    }

    #[test]
    fn feedback_fills_in_the_bug_form() {
        let url = feedback_url(
            FeedbackKind::Bug,
            "spiderfootplus 1.2.3",
            "Ubuntu 24.04 (x86_64)",
        );
        assert!(url.starts_with(
            "https://github.com/spiderfootplus/spiderfootplus/issues/new?template=bug_report.yml&"
        ));
        assert!(url.contains("version=spiderfootplus+1.2.3"));
        assert!(url.contains("os=Ubuntu+24.04+%28x86_64%29"));
        // The form must still have fields with these ids, and the templates exist.
        let form = include_str!("../../../.github/ISSUE_TEMPLATE/bug_report.yml");
        assert!(form.contains("id: version") && form.contains("id: os"));
        assert!(
            include_str!("../../../.github/ISSUE_TEMPLATE/feature_request.yml")
                .contains("name: Feature request")
        );
        assert!(feedback_url(FeedbackKind::Security, "", "").ends_with("/security/advisories/new"));
    }

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
