//! The command line: every command, option and help text. What a command
//! does is in `main.rs`.

use crate::{parse_alert_on, parse_kind, parse_max_time, parse_severity, summarize, FeedbackKind};
use clap::{Parser, Subcommand, ValueEnum};
use spiderfootplus_core::TargetKind;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "spiderfootplus",
    version,
    about = "Spiderfootplus: OSINT automation that finishes its scans",
    after_help = "Docs: https://spiderfootplus.com/docs
Found a bug or have an idea? spiderfootplus feedback"
)]
pub(crate) struct Cli {
    /// Config file (YAML). Env vars SPIDERFOOTPLUS_* override it.
    #[arg(
        short,
        long,
        global = true,
        env = "SPIDERFOOTPLUS_CONFIG",
        help_heading = "Global options"
    )]
    pub(crate) config: Option<PathBuf>,
    /// Directory of legacy Python modules (sfp_*.py). Needs the `legacy` build.
    #[arg(long, global = true, env = "SPIDERFOOTPLUS_LEGACY_MODULES", help_heading = "Global options",
          hide = !cfg!(feature = "legacy"))]
    pub(crate) legacy: Option<PathBuf>,
    /// Increase log detail: -v info, -vv debug, -vvv trace (default: warnings only).
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help_heading = "Global options")]
    pub(crate) verbose: u8,
    /// Only errors and results: no banner, live panel, summary or hints.
    /// Overrides -v.
    #[arg(short, long, global = true, help_heading = "Global options")]
    pub(crate) quiet: bool,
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
    pub(crate) server: Option<String>,
    /// API token for --server
    #[arg(
        long,
        global = true,
        env = "SPIDERFOOTPLUS_TOKEN",
        help_heading = "Global options"
    )]
    pub(crate) token: Option<String>,
    /// Route outbound web traffic through this proxy to hide your IP from
    /// targets, e.g. socks5://127.0.0.1:9050 or http://127.0.0.1:8080.
    /// Overrides the config file and SPIDERFOOTPLUS_PROXY.
    #[arg(long, global = true, help_heading = "Global options")]
    pub(crate) proxy: Option<String>,
    /// Shortcut for --proxy socks5://127.0.0.1:9050 (route through local Tor).
    #[arg(long, global = true, help_heading = "Global options")]
    pub(crate) tor: bool,
    /// Override the User-Agent sent on web requests (OPSEC: blend in or identify).
    #[arg(long, global = true, help_heading = "Global options")]
    pub(crate) user_agent: Option<String>,
    /// With no command, a short welcome with the first commands to run.
    #[command(subcommand)]
    pub(crate) cmd: Option<Cmd>,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum UseCaseArg {
    Passive,
    Footprint,
    Investigate,
    All,
}

#[derive(Subcommand)]
pub(crate) enum CloudAction {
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
pub(crate) enum McpAction {
    /// Print the snippet that adds Spiderfootplus to an MCP client: claude-code,
    /// claude-desktop, cursor, vscode or codex (all of them when omitted).
    Config { client: Option<String> },
}

#[derive(Subcommand)]
pub(crate) enum ImportSource {
    /// Copy the scans of a SpiderFoot database (spiderfoot.db) into this
    /// one, with their events, links and false-positive marks, and work out
    /// findings for them. The file is only read. A scan imported before is
    /// left alone.
    Spiderfoot {
        /// The SpiderFoot database. Default: ~/.spiderfoot/spiderfoot.db
        path: Option<PathBuf>,
        /// Import only this scan: SpiderFoot's scan ID or the scan's name (repeatable).
        #[arg(long = "scan", value_name = "ID|NAME")]
        scans: Vec<String>,
        /// Also copy the API keys saved in SpiderFoot's settings into the
        /// encrypted key store. A module that already has a key here keeps it.
        #[arg(long)]
        keys: bool,
        /// Leave the scans; with --keys, bring only the keys.
        #[arg(long, requires = "keys")]
        no_scans: bool,
        /// Show the scans and the names of the saved keys, and import nothing.
        #[arg(long)]
        list: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum KeysAction {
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
pub(crate) enum ProfilesAction {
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
pub(crate) enum Cmd {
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
        /// Stop each scan after this long (30m, 2h, 1h30m) and keep what it
        /// found; `resume` continues it. Default: no limit.
        #[arg(long, value_name = "DURATION", value_parser = parse_max_time)]
        max_time: Option<std::time::Duration>,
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
    /// Browse scans, findings and events in a full-screen terminal interface.
    #[command(after_help = "Examples:
  spiderfootplus tui                  # the scan list; n starts a scan
  spiderfootplus tui last             # open the newest scan
  spiderfootplus tui example.com      # open the newest scan of a target
  spiderfootplus --server http://10.0.0.5:5001 tui   # read a server's scans

Keys: ? lists them all. Set NO_COLOR for no colours.")]
    Tui {
        /// Open this scan first: `last`, a short id from `scans`, the full
        /// id, or a target you scanned (its newest scan).
        scan_id: Option<String>,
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
    /// Delete old scans and give their disk space back.
    #[command(after_help = "Examples:
  spiderfootplus prune --older-than 90d --dry-run   # what would go
  spiderfootplus prune --older-than 90d             # delete, after asking
  spiderfootplus prune --older-than 30d --keep 3 -y # keep each target's 3 newest

The newest scans of each target are kept whatever their age (--keep, default 1),
so `diff` and `watch` always have a scan to compare with. A scan that has not
ended is never deleted. For a server, `retention_days` in the configuration
does the same on a schedule.")]
    Prune {
        /// Delete scans created longer ago than this: 90d, 12h, 30d12h.
        #[arg(long, value_name = "AGE", value_parser = parse_max_time)]
        older_than: std::time::Duration,
        /// Keep this many of the newest scans of each target, whatever their age.
        #[arg(long, default_value = "1", value_name = "N")]
        keep: usize,
        /// List what would be deleted and delete nothing.
        #[arg(long)]
        dry_run: bool,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
        /// Leave the database file its size; the freed space is reused by
        /// later scans instead of going back to the disk.
        #[arg(long)]
        no_vacuum: bool,
        /// Print what was (or would be) deleted as JSON.
        #[arg(long)]
        json: bool,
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
        /// A directory (or one file) of your own templates, read on top of
        /// the bundled set. Each file left out is listed with the reason.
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
    /// Bring scans and saved API keys in from another tool's database.
    #[command(after_help = "Examples:
  spiderfootplus import spiderfoot --list          # what the file holds; imports nothing
  spiderfootplus import spiderfoot                 # every scan in ~/.spiderfoot/spiderfoot.db
  spiderfootplus import spiderfoot old.db --keys   # scans, and the saved API keys
  spiderfootplus import spiderfoot --scan A1B2C3D4 # one scan, by SpiderFoot's ID or name")]
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// Export a stored scan as json, csv, gexf or sarif.
    #[command(after_help = "Examples:
  spiderfootplus export last --out scan.json
  spiderfootplus export last -o csv > events.csv
  spiderfootplus export last -o gexf --out graph.gexf
  spiderfootplus export last -o sarif --out findings.sarif
  spiderfootplus export last -o xlsx --out scan.xlsx")]
    Export {
        /// Which scan: `last`, a short id from `scans` (e.g. b565f370), the
        /// full id, or a target you scanned (its newest scan).
        scan_id: String,
        /// Output format: json, csv, gexf, sarif (findings, for code
        /// scanning) or xlsx (an Excel workbook; needs --out).
        #[arg(short, long, visible_alias = "format", default_value = "json", ignore_case = true,
              value_parser = ["json", "csv", "gexf", "sarif", "xlsx"])]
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
  spiderfootplus serve -b 0.0.0.0 --public-url https://scans.example.com   # behind a proxy
  spiderfootplus scans --server http://127.0.0.1:5001   # then read its scans from here")]
    Serve {
        /// Address to listen on [default: 127.0.0.1:5001]. Without a port
        /// (`-b 0.0.0.0`) the port is the PORT environment variable, which
        /// hosting platforms set, else 5001.
        #[arg(short, long, env = "SPIDERFOOTPLUS_BIND", value_name = "ADDR")]
        bind: Option<String>,
        /// The address people open the web UI at, when it is not the one the
        /// server listens on (behind a reverse proxy, on a hosting platform).
        /// It goes in the sign-in link and in the links alerts carry.
        #[arg(long, env = "SPIDERFOOTPLUS_PUBLIC_URL", value_name = "URL")]
        public_url: Option<String>,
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
