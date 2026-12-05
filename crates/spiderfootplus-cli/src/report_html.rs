//! The HTML report (`spiderfootplus report <scan> -o html`).
//!
//! Laid out the way assessment firms lay out their deliverables: a cover
//! sheet, document control and contents, numbered sections (introduction,
//! scope, identified vulnerabilities, miscellaneous issues, assets,
//! conclusions) and appendices. Findings carry engagement-coded IDs
//! (`OSI-03-001`: target code, scan number, sequence), a field table, the
//! evidence, steps to reproduce, a recommendation and references. On screen
//! it reads as paper pages; printed, it paginates with running headers.
//!
//! The file is self-contained and its Content-Security-Policy forbids any
//! network request.

use crate::confidence::{Confidence, Level};
use crate::report::{risk_rank, Report};
use crate::ui;
use spiderfootplus_core::{Correlation, Event};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

const FONT_500: &str = include_str!("../assets/fonts/display-500.woff2.b64");
const FONT_600: &str = include_str!("../assets/fonts/display-600.woff2.b64");

/// What the report needs to know about a correlation rule.
pub struct RuleInfo {
    pub name: String,
    pub description: String,
}

/// Identifies this assessment: a short code for the target and the number of
/// this scan among the target's scans, e.g. OSI-03.
pub struct Engagement {
    pub code: String,
    pub number: usize,
}

impl Engagement {
    pub fn reference(&self) -> String {
        format!("{}-{:02}", self.code, self.number)
    }

    /// Three letters from the target: osintverse.com → OSI.
    pub fn code_for(target: &str) -> String {
        let t = target.trim().to_lowercase();
        let t = t.strip_prefix("www.").unwrap_or(&t);
        let label = t.split('.').next().unwrap_or(t);
        let mut code: String = label
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .take(3)
            .collect::<String>()
            .to_uppercase();
        if code.len() < 3 {
            code = "TGT".into();
        }
        code
    }
}

/// One issue in the report: every correlation produced by the same rule.
struct Issue<'a> {
    id: String,
    rule_id: &'a str,
    name: String,
    risk: String,
    items: Vec<&'a Correlation>,
}

#[derive(Default)]
struct Host {
    ips: BTreeSet<String>,
    http: Option<String>,
    server: Option<String>,
    title: Option<String>,
    tls_issuer: Option<String>,
    tls_expiry: Option<String>,
    tls_warning: Option<String>,
    header_gaps: BTreeSet<String>,
    unresolved: bool,
}

/// Everything the asset inventory and the conclusions need, collected once.
#[derive(Default)]
struct Assets {
    hosts: BTreeMap<String, Host>,
    ports: BTreeMap<String, BTreeSet<(u32, String)>>,
    ips: BTreeSet<String>,
    registrar: Option<String>,
    dns_providers: BTreeSet<String>,
    mail_providers: BTreeSet<String>,
    dmarc: Option<String>,
    spf_missing: bool,
    emails: BTreeSet<String>,
    /// Software label ("nginx 1.18.0") -> hosts it was seen on.
    software: BTreeMap<String, BTreeSet<String>>,
    /// Software label -> support verdict text, for versions out of support.
    unsupported: BTreeMap<String, String>,
    /// Address -> CDN whose edge network it belongs to ("Cloudflare").
    cdn: BTreeMap<String, String>,
    /// Address -> registered network owner (from the registries).
    owners: BTreeMap<String, spiderfootplus_modules::ip_owner::Owner>,
}

impl Assets {
    fn web_hosts(&self) -> usize {
        self.hosts.values().filter(|h| h.http.is_some()).count()
    }
}

/// Section numbers, assigned as the document is laid out so that empty
/// finding sections drop out and every cross-reference stays right.
struct Nums {
    scope: usize,
    vulns: Option<usize>,
    misc: Option<usize>,
    none: Option<usize>,
    assets: usize,
    concl: usize,
}

impl Nums {
    fn new(has_vulns: bool, has_misc: bool) -> Self {
        let mut n = 3;
        let mut take = |on: bool| {
            on.then(|| {
                n += 1;
                n - 1
            })
        };
        let vulns = take(has_vulns);
        let misc = take(has_misc);
        let none = take(!has_vulns && !has_misc);
        Nums {
            scope: 2,
            vulns,
            misc,
            none,
            assets: n,
            concl: n + 1,
        }
    }
}

/// The Spiderfootplus mark: a corner web with one node on it. Drawn with
/// currentColor so it takes the surrounding text colour in either theme.
const MARK: &str =
    "<path d=\"M29 55 L26.32 45 L19 37.68 L9 35\"/><path d=\"M49 55 L43.64 35 L29 20.36 L9 15\"/>\
<line x1=\"9\" y1=\"55\" x2=\"55\" y2=\"55\"/><line x1=\"9\" y1=\"55\" x2=\"48.84\" y2=\"32\"/>\
<line x1=\"9\" y1=\"55\" x2=\"32\" y2=\"15.16\"/><line x1=\"9\" y1=\"55\" x2=\"9\" y2=\"9\"/>\
<circle cx=\"29\" cy=\"20.36\" r=\"6\" fill=\"currentColor\" stroke=\"none\"/>";

fn mark_svg(class: &str) -> String {
    format!(
        "<svg class=\"{class}\" viewBox=\"0 0 64 64\" fill=\"none\" stroke=\"currentColor\" \
         stroke-width=\"3.8\" stroke-linejoin=\"round\" stroke-linecap=\"round\" aria-hidden=\"true\">{MARK}</svg>"
    )
}

/// The mark as a data-URI favicon that follows the browser's light/dark setting.
fn favicon() -> String {
    let svg = format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='none' stroke='currentColor' \
         stroke-width='4.4' stroke-linejoin='round' stroke-linecap='round'>\
         <style>svg{{color:#16191d}}@media (prefers-color-scheme:dark){{svg{{color:#e3e7ec}}}}</style>{}</svg>",
        MARK.replace('"', "'")
    );
    let enc = svg
        .replace('%', "%25")
        .replace('#', "%23")
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace('{', "%7B")
        .replace('}', "%7D");
    format!("data:image/svg+xml,{enc}")
}

/// Running counters for listings and footnotes, numbered through the document.
#[derive(Default)]
struct Numbering {
    listing: usize,
    footnotes: Vec<(String, String)>,
}

pub fn render(
    rep: &Report,
    events: &[Event],
    rules: &HashMap<String, RuleInfo>,
    scan_id: Uuid,
    eng: &Engagement,
) -> String {
    let by_id: HashMap<Uuid, &Event> = events.iter().map(|e| (e.id, e)).collect();
    let (grade, score) = ui::grade_for(&rep.findings);
    let reference = eng.reference();
    let issues = group_issues(&rep.findings, rules, &reference);
    let assets = collect_assets(events, &by_id, &rep.target);
    let issued_long = chrono::Utc::now().format("%-d %B %Y").to_string();
    let issued_short = chrono::Utc::now().format("%-d %b %Y").to_string();
    let short_id = &scan_id.to_string()[..8];
    let conf = rep.confidence.clone();

    let vulns: Vec<&Issue> = issues.iter().filter(|i| risk_rank(&i.risk) <= 2).collect();
    let misc: Vec<&Issue> = issues.iter().filter(|i| risk_rank(&i.risk) > 2).collect();
    let nums = Nums::new(!vulns.is_empty(), !misc.is_empty());
    let mut num = Numbering::default();

    let page = |inner: &str, id: &str| {
        format!(
            "<section class=\"page\" id=\"{id}\">\
               <div class=\"run run-top\"><span>External attack surface assessment</span>\
                 <span>{target}</span></div>\
               <div class=\"page-body\">{inner}</div>\
               <div class=\"run run-bottom\"><span>{reference}</span>\
                 <span class=\"run-tlp\">TLP:AMBER</span><span>Spiderfootplus · {issued_short}</span></div>\
             </section>",
            target = esc(&rep.target),
        )
    };
    let sect = |id: &str, inner: String| format!("<div class=\"sect\" id=\"{id}\">{inner}</div>");

    let mut doc = String::with_capacity(256 * 1024);

    // ---- cover ------------------------------------------------------------
    doc.push_str(&format!(
        "<section class=\"page cover\" id=\"cover\"><div class=\"cover-in\">\
           <div class=\"cover-top\"><span class=\"brand\">{mark}<span class=\"wordmark\">Spiderfootplus</span></span>\
             <span class=\"tlp\">TLP:AMBER</span></div>\
           <div class=\"cover-title\">\
             <p class=\"cover-kicker\">Security assessment report</p>\
             <h1>External attack surface assessment</h1>\
             <p class=\"cover-target\">{target}</p>\
           </div>\
           <table class=\"cover-meta\"><tbody>\
             <tr><th>Report reference</th><td>{reference}</td></tr>\
             <tr><th>Date of issue</th><td>{issued_long}</td></tr>\
             <tr><th>Assessment window</th><td>{window}</td></tr>\
             <tr><th>Version</th><td>1.0</td></tr>\
             <tr><th>Prepared by</th><td>Spiderfootplus {ver}, automated assessment</td></tr>\
             <tr><th>Scan</th><td class=\"mono\">{short_id}</td></tr>\
           </tbody></table>\
           <p class=\"cover-notice\">This report describes security weaknesses in systems \
             operated for {target}. It is marked TLP:AMBER: share it only with people in the \
             recipient organisation who need it to act on the findings.</p>\
         </div></section>",
        mark = mark_svg("cover-mark"),
        target = esc(&rep.target),
        window = esc(&window(rep)),
        ver = spiderfootplus_core::VERSION,
    ));

    // ---- document control & contents --------------------------------------
    let mut toc = String::new();
    let toc_row = |n: &str, title: &str, href: &str, right: &str, lvl: u8| {
        // A dotted leader only where it leads to something (a count or severity).
        let tail = if right.is_empty() {
            String::new()
        } else {
            format!("<span class=\"leader\"></span><span class=\"tr\">{right}</span>")
        };
        format!(
            "<li class=\"l{lvl}\"><a href=\"#{href}\"><span class=\"tn\">{n}</span>\
               <span class=\"tt\">{title}</span>{tail}</a></li>"
        )
    };
    toc.push_str(&toc_row("1", "Introduction", "s1", "", 1));
    toc.push_str(&toc_row("1.1", "Summary of results", "s1-1", "", 2));
    toc.push_str(&toc_row(
        &nums.scope.to_string(),
        "Scope and methodology",
        "s2",
        "",
        1,
    ));
    for (n, title, id, list) in [
        (nums.vulns, "Identified vulnerabilities", "s-vulns", &vulns),
        (nums.misc, "Miscellaneous issues", "s-misc", &misc),
    ] {
        if let Some(n) = n {
            toc.push_str(&toc_row(
                &n.to_string(),
                title,
                id,
                &list.len().to_string(),
                1,
            ));
            for is in list.iter() {
                toc.push_str(&toc_row(
                    &is.id,
                    &esc(&is.name),
                    &is.id,
                    sev_name(&is.risk),
                    3,
                ));
            }
        }
    }
    if let Some(n) = nums.none {
        toc.push_str(&toc_row(
            &n.to_string(),
            "Findings",
            "s-findings",
            "none",
            1,
        ));
    }
    toc.push_str(&toc_row(
        &nums.assets.to_string(),
        "Assets",
        "s-assets",
        "",
        1,
    ));
    toc.push_str(&toc_row(
        &nums.concl.to_string(),
        "Conclusions",
        "s-concl",
        "",
        1,
    ));
    toc.push_str(&toc_row(
        "A",
        "Severity and rating definitions",
        "appa",
        "",
        1,
    ));
    toc.push_str(&toc_row(
        "B",
        "Evidence",
        "evidence",
        &rep.total_events.to_string(),
        1,
    ));
    doc.push_str(&page(
        &format!(
            "<h2 class=\"plain\">Document control</h2>\
             <table class=\"grid\"><thead><tr><th>Version</th><th>Date</th><th>Author</th>\
               <th>Change</th></tr></thead><tbody><tr><td>1.0</td><td>{issued_short}</td>\
               <td>Spiderfootplus {ver}</td><td>Automated assessment, scan <span class=\"mono\">{short_id}</span></td></tr>\
             </tbody></table>\
             <h2 class=\"plain\" id=\"contents\">Contents</h2><ol class=\"toc\">{toc}</ol>",
            ver = spiderfootplus_core::VERSION,
        ),
        "control",
    ));

    // ---- introduction and scope share a sheet --------------------------------
    doc.push_str(&page(
        &(sect(
            "s1",
            introduction(
                rep,
                &issues,
                &vulns,
                &misc,
                grade,
                score,
                conf.as_ref(),
                &issued_long,
                &nums,
            ),
        ) + &sect("s2", scope(rep, conf.as_ref(), &nums))),
        "p-intro",
    ));

    // ---- findings: only the sections that have something in them ---------------
    let findings_section =
        |n: usize, title: &str, intro: &str, list: &[&Issue], num: &mut Numbering| {
            let mut o = format!("<h2><span class=\"sn\">{n}</span>{title}</h2><p>{intro}</p>");
            for is in list {
                o.push_str(&finding(is, rules, &by_id, &assets, num));
            }
            o
        };
    let mut findings_sheet = String::new();
    if let Some(n) = nums.vulns {
        findings_sheet.push_str(&sect(
            "s-vulns",
            findings_section(
                n,
                "Identified vulnerabilities",
                "Findings rated Critical, High or Medium, ordered by severity. Each is numbered with \
                 the report reference and a sequence number so it can be cited in tickets and in a \
                 later re-test.",
                &vulns,
                &mut num,
            ),
        ));
    }
    if let Some(n) = nums.misc {
        findings_sheet.push_str(&sect(
            "s-misc",
            findings_section(
                n,
                "Miscellaneous issues",
                "Low-severity and informational findings. They are not directly exploitable on \
                 their own but point to hardening work or to things worth confirming.",
                &misc,
                &mut num,
            ),
        ));
    }
    if !findings_sheet.is_empty() {
        doc.push_str(&page(&findings_sheet, "p-findings"));
    }

    // ---- assets and conclusions (and the empty-findings note) share a sheet ------
    let mut closing = String::new();
    if let Some(n) = nums.none {
        closing.push_str(&sect(
            "s-findings",
            format!(
                "<h2><span class=\"sn\">{n}</span>Findings</h2>\
                 <p>None of the correlation rules matched the data this scan collected, so there \
                 are no findings to report. That is not proof the target is secure: see section \
                 {}.3 for what an automated external scan cannot see.</p>",
                nums.scope
            ),
        ));
    }
    closing.push_str(&sect(
        "s-assets",
        assets_section(&assets, &rep.target, nums.assets),
    ));
    closing.push_str(&sect(
        "s-concl",
        conclusions(rep, &issues, &assets, grade, conf.as_ref(), &nums),
    ));
    doc.push_str(&page(&closing, "p-closing"));

    // ---- appendices ---------------------------------------------------------------
    doc.push_str(&page(
        &(sect("appa", appendix_ratings())
            + &evidence_appendix(events)
            + "<p class=\"end-mark\">End of report</p>"),
        "p-appendix",
    ));

    let viewer = format!(
        "<header class=\"viewer\" aria-label=\"Report viewer\">\
           <span class=\"v-title\">{vmark}<b>{reference}</b><span class=\"v-sep\">·</span>{target}\
             <span class=\"v-grade g-{gk}\">Rating {grade}</span>{vconf}</span>\
           <nav class=\"v-nav\"><a href=\"#contents\">Contents</a><a href=\"#s1\">Summary</a>\
             <a href=\"#{ffirst}\">Findings</a><a href=\"#s-assets\">Assets</a><a href=\"#evidence\">Evidence</a></nav>\
           <span class=\"v-tools\"><button type=\"button\" id=\"theme\">Dark</button>\
             <button type=\"button\" id=\"print\">Print / PDF</button></span>\
         </header>",
        target = esc(&rep.target),
        vmark = mark_svg("v-mark"),
        ffirst = if nums.vulns.is_some() {
            "s-vulns"
        } else if nums.misc.is_some() {
            "s-misc"
        } else {
            "s-findings"
        },
        gk = grade_key(grade),
        vconf = conf
            .as_ref()
            .filter(|c| c.level != Level::High)
            .map(|c| format!("<span class=\"v-conf\">{} confidence</span>", c.level.word()))
            .unwrap_or_default(),
    );

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:; img-src data:\">\
         <link rel=\"icon\" href=\"{icon}\">\
         <title>{reference} · {title}</title><style>{fonts}{CSS}{print}</style></head>\
         <body>{viewer}<main class=\"desk\">{doc}</main>{JS}</body></html>",
        title = esc(&rep.target),
        icon = favicon(),
        fonts = font_faces(),
        print = print_css(&rep.target, &reference),
    )
}

// ---- sections -----------------------------------------------------------------

/// The at-a-glance executive band that opens the report: a grade dial, the
/// severity split as one labelled bar, and the attack-surface totals as stat
/// tiles. Everything an owner or client needs in one look, before the prose.
fn executive_summary(
    rep: &Report,
    issues: &[Issue],
    grade: char,
    score: f64,
    conf: Option<&Confidence>,
) -> String {
    let gk = grade_key(grade);

    // Grade dial: a donut whose arc fills to the score. r=52 → circ≈326.7.
    let circ = 2.0 * std::f64::consts::PI * 52.0;
    let dash = circ * (score.clamp(0.0, 100.0) / 100.0);
    let gauge = format!(
        "<svg class=\"gauge\" viewBox=\"0 0 120 120\" role=\"img\" \
           aria-label=\"grade {grade}, {score:.0} of 100\">\
           <circle class=\"g-track\" cx=\"60\" cy=\"60\" r=\"52\"/>\
           <circle class=\"g-arc g-{gk}\" cx=\"60\" cy=\"60\" r=\"52\" \
             stroke-dasharray=\"{dash:.1} {circ:.1}\" transform=\"rotate(-90 60 60)\"/>\
           <text class=\"g-ltr g-{gk}\" x=\"60\" y=\"60\">{grade}</text>\
           <text class=\"g-sub\" x=\"60\" y=\"82\">{score:.0}/100</text>\
         </svg>"
    );

    // Severity split: issues per severity → one stacked, labelled bar. Counts
    // sit in the legend, so severity is never carried by colour alone.
    let mut sev: BTreeMap<u8, usize> = BTreeMap::new();
    for is in issues {
        *sev.entry(risk_rank(&is.risk)).or_default() += 1;
    }
    let total = issues.len().max(1);
    let mut segs = String::new();
    let mut legend = String::new();
    let any = !issues.is_empty();
    if any {
        for (rank, key, name) in [
            (0u8, "crit", "Critical"),
            (1, "high", "High"),
            (2, "med", "Medium"),
            (3, "low", "Low"),
            (4, "info", "Informational"),
        ] {
            let n = sev.get(&rank).copied().unwrap_or(0);
            if n == 0 {
                continue;
            }
            let w = n as f64 / total as f64 * 100.0;
            segs.push_str(&format!(
                "<span class=\"seg sv-{key}\" style=\"width:{w:.2}%\"></span>"
            ));
            legend.push_str(&format!(
                "<span class=\"lg\"><i class=\"sw sv-{key}\"></i>{n}&nbsp;{name}</span>"
            ));
        }
    } else {
        segs.push_str("<span class=\"seg seg-none\" style=\"width:100%\"></span>");
        legend.push_str("<span class=\"lg\">No issues found</span>");
    }

    // Attack-surface totals as stat tiles.
    let ips = count(rep, "IP_ADDRESS") + count(rep, "IPV6_ADDRESS");
    let mut tiles = String::new();
    for (label, n) in [
        ("Hostnames", count(rep, "INTERNET_NAME")),
        ("IP addresses", ips),
        ("Open ports", count(rep, "TCP_PORT_OPEN")),
        ("Certificates", count(rep, "SSL_CERTIFICATE_ISSUED")),
        ("URLs", count(rep, "LINKED_URL_INTERNAL")),
        ("Technologies", count(rep, "SOFTWARE_USED")),
    ] {
        tiles.push_str(&format!(
            "<div class=\"stat\"><div class=\"stat-n\">{n}</div>\
               <div class=\"stat-l\">{label}</div></div>"
        ));
    }

    let (conf_w, conf_word) = conf
        .map(|c| (c.level.word(), cap_first(c.level.word())))
        .unwrap_or(("high", "High".to_string()));

    // A one-line, plain-English verdict for the very top: the single sentence a
    // busy reader should take away before any chart or table.
    let verdict = {
        let crit = sev.get(&0).copied().unwrap_or(0);
        let high = sev.get(&1).copied().unwrap_or(0);
        let n = issues.len();
        if n == 0 {
            "This scan found no security issues in what was reachable from the \
             outside — a clean result for the checks that ran."
                .to_string()
        } else {
            let sev_phrase = if crit > 0 {
                format!(
                    "{crit} {} urgent attention",
                    if crit == 1 { "needs" } else { "need" }
                )
            } else if high > 0 {
                format!("{high} rated high, nothing critical")
            } else {
                "nothing critical or high".to_string()
            };
            let top = &issues[0];
            let inst = if top.items.len() > 1 {
                format!(", seen {} times", top.items.len())
            } else {
                String::new()
            };
            format!(
                "{n} {iw} found — {sev_phrase}. The most pressing finding: {name}{inst}.",
                iw = plural(n as u64, "issue", "issues"),
                name = top.name.trim_end_matches('.'),
            )
        }
    };

    format!(
        "<div class=\"exec\">\
           <p class=\"exec-verdict\">{verdict}</p>\
           <div class=\"exec-top\">\
             <div class=\"exec-grade\">{gauge}\
               <div class=\"exec-gmeta\"><b>{word}</b>\
                 <span class=\"conf conf-{conf_w}\">{conf_word} confidence</span></div>\
             </div>\
             <div class=\"exec-sev\">\
               <div class=\"exec-sev-h\">{n} {iw} found</div>\
               <div class=\"sevbar\">{segs}</div>\
               <div class=\"sevlegend\">{legend}</div>\
             </div>\
           </div>\
           <div class=\"exec-stats\">{tiles}</div>\
         </div>",
        word = grade_word(grade),
        n = issues.len(),
        iw = plural(issues.len() as u64, "issue", "issues"),
    )
}

#[allow(clippy::too_many_arguments)]
fn introduction(
    rep: &Report,
    issues: &[Issue],
    vulns: &[&Issue],
    misc: &[&Issue],
    grade: char,
    score: f64,
    conf: Option<&Confidence>,
    issued: &str,
    nums: &Nums,
) -> String {
    let hosts = count(rep, "INTERNET_NAME");
    let ips = count(rep, "IP_ADDRESS") + count(rep, "IPV6_ADDRESS");
    let mut o = String::from("<h2><span class=\"sn\">1</span>Introduction</h2>");
    o.push_str(&executive_summary(rep, issues, grade, score, conf));
    o.push_str(&format!(
        "<p>This report documents an automated external attack-surface assessment of \
         <b>{target}</b>, carried out with Spiderfootplus and issued on {issued}. The assessment \
         looked only at what anyone on the internet can see: DNS records, certificates, web \
         servers and their responses, open ports and published files. It did not log in, test \
         application logic or attempt to exploit anything it found.</p>\
         <p>The scan collected {ev} events and mapped {hosts} {hn} and {ips} IP {an}. Section {sc} \
         describes the scope and its limits{where_}.</p>",
        sc = nums.scope,
        where_ = match (nums.vulns, nums.misc) {
            (Some(a), Some(b)) => format!(
                "; sections {a} and {b} describe each finding with its evidence, how to reproduce it and how to fix it"
            ),
            (Some(a), None) | (None, Some(a)) => format!(
                "; section {a} describes each finding with its evidence, how to reproduce it and how to fix it"
            ),
            _ => String::new(),
        },
        target = esc(&rep.target),
        ev = rep.total_events,
        hn = plural(hosts as u64, "hostname", "hostnames"),
        an = plural(ips as u64, "address", "addresses"),
    ));

    o.push_str("<h3 id=\"s1-1\"><span class=\"sn\">1.1</span>Summary of results</h3>");
    if let Some(top) = issues.first() {
        let lead = if top.items.len() == 1 {
            format!(" on {}", esc(asset_of(top.items[0])))
        } else {
            format!(" across {} assets", top.items.len())
        };
        o.push_str(&format!(
            "<p>The assessment identified {n} {iw} ({wh}). \
             The most serious is <a class=\"fid\" href=\"#{id}\">{id}</a>, {name}{lead}, rated {sev}.</p>",
            n = issues.len(),
            iw = plural(issues.len() as u64, "issue", "issues"),
            wh = {
                let mut parts = Vec::new();
                if let Some(x) = nums.vulns {
                    parts.push(format!("{} in section {x}", vulns.len()));
                }
                if let Some(x) = nums.misc {
                    parts.push(format!("{} in section {x}", misc.len()));
                }
                parts.join(", ")
            },
            id = top.id,
            name = esc(&lower_first(&top.name)),
            sev = sev_name(&top.risk),
        ));
    } else {
        o.push_str(&format!(
            "<p>The assessment did not identify any issues. See section {}.3 for what an automated \
             external scan cannot see.</p>",
            nums.scope
        ));
    }

    // Results table: counts by severity, with the instances each issue covers.
    let mut by: BTreeMap<u8, (usize, usize)> = BTreeMap::new();
    for is in issues {
        let e = by.entry(risk_rank(&is.risk)).or_insert((0, 0));
        e.0 += 1;
        e.1 += is.items.len();
    }
    let mut rows = String::new();
    for (rank, key, name) in [
        (0u8, "crit", "Critical"),
        (1, "high", "High"),
        (2, "med", "Medium"),
        (3, "low", "Low"),
        (4, "info", "Informational"),
    ] {
        let (n, inst) = by.get(&rank).copied().unwrap_or((0, 0));
        rows.push_str(&format!(
            "<tr{z}><td><i class=\"sw sv-{key}\"></i>{name}</td><td class=\"r num\">{n}</td>\
               <td class=\"r num\">{inst}</td></tr>",
            z = if n == 0 { " class=\"zero\"" } else { "" },
        ));
    }
    let conf_cell = conf
        .map(|c| {
            let reasons = if c.reasons.is_empty() {
                "Every module completed.".to_string()
            } else {
                esc(&c.reasons.join("; ")) + "."
            };
            format!(
                "<tr><th>Confidence</th><td><b class=\"conf conf-{w}\">{W}</b> · {reasons}</td></tr>",
                w = c.level.word(),
                W = cap_first(c.level.word()),
            )
        })
        .unwrap_or_default();
    o.push_str(&format!(
        "<div class=\"results\">\
           <table class=\"grid sev-table\"><thead><tr><th>Severity</th><th class=\"r\">Issues</th>\
             <th class=\"r\">Instances</th></tr></thead><tbody>{rows}\
             <tr class=\"total\"><td>Total</td><td class=\"r num\">{ni}</td><td class=\"r num\">{nf}</td></tr>\
           </tbody></table>\
           <table class=\"grid rating\"><tbody>\
             <tr><th>Overall rating</th><td><span class=\"grade g-{gk}\">{grade}</span>\
               <b>{score:.0}</b> of 100, {word}. {meaning}.</td></tr>\
             {conf_cell}\
           </tbody></table>\
         </div>",
        ni = issues.len(),
        nf = rep.findings.len(),
        gk = grade_key(grade),
        word = grade_word(grade).to_lowercase(),
        meaning = cap_first(grade_meaning(grade)),
    ));
    if let Some(c) = conf.filter(|c| c.level == Level::Low) {
        o.push_str(&format!(
            "<div class=\"notice\"><b>Incomplete scan:</b> {}. Some data is missing, so the rating \
             may understate the exposure. Re-run the scan before relying on this report.</div>",
            esc(&c.reasons.join("; "))
        ));
    }
    o
}

fn scope(rep: &Report, conf: Option<&Confidence>, nums: &Nums) -> String {
    let n = nums.scope;
    // Every module the scan was asked to run, including the ones that came back
    // empty, so a silent module is visible rather than missing from the list.
    let mut modules: Vec<String> = if rep.modules.is_empty() {
        rep.health.iter().map(|h| h.module.clone()).collect()
    } else {
        rep.modules.clone()
    };
    modules.sort();
    modules.dedup();
    let mut rows = String::new();
    for m in &modules {
        let h = rep.health.iter().find(|h| &h.module == m);
        let events = h.map(|h| h.events).unwrap_or(0);
        let (cls, result) = match h {
            Some(h) if h.errors > 0 => ("st-err", "Failed"),
            Some(h) if h.skipped => ("st-skip", "Skipped"),
            _ if events == 0 => ("st-skip", "No results"),
            _ => ("st-ok", "Completed"),
        };
        let what = MODULE_WHAT
            .iter()
            .find(|(k, _)| k == m)
            .map(|(_, w)| cap_first(w))
            .unwrap_or_default();
        rows.push_str(&format!(
            "<tr><td class=\"mono nw\">{}</td><td>{what}</td><td class=\"r num\">{events}</td>\
               <td class=\"nw\"><span class=\"{cls}\">{result}</span></td></tr>",
            esc(m)
        ));
    }
    let mut limits = String::from(
        "<li>The assessment is a snapshot of {when}. Services change, and new exposure can appear the next day.</li>\
         <li>It is automated. Correlation rules can raise false positives and will miss issues that need human judgement or authenticated access.</li>\
         <li>No credentials were used and nothing was exploited, so weaknesses behind a login or in application logic are out of reach.</li>\
         <li>Third-party data sources (certificate logs, web archives, registration data) can be incomplete or rate-limited.</li>",
    )
    .replace("{when}", &esc(&window(rep)));
    if let Some(c) = conf.filter(|c| !c.reasons.is_empty()) {
        limits.push_str(&format!(
            "<li><b>This scan:</b> {}.</li>",
            esc(&c.reasons.join("; "))
        ));
    }
    format!(
        "<h2><span class=\"sn\">{n}</span>Scope and methodology</h2>\
         <h3><span class=\"sn\">{n}.1</span>Scope</h3>\
         <table class=\"grid kv\"><tbody>\
           <tr><th>Target</th><td class=\"mono\">{target}</td></tr>\
           <tr><th>Target type</th><td>{kind}</td></tr>\
           <tr><th>Assessment type</th><td>External, unauthenticated, automated</td></tr>\
           <tr><th>Window</th><td>{window}</td></tr>\
           {scope_rows}\
         </tbody></table>\
         <h3><span class=\"sn\">{n}.2</span>Method</h3>\
         <p>Spiderfootplus starts from the target and follows what each step reveals: names lead to \
         addresses, addresses to open ports, hosts to certificates and web responses. Every \
         observation is stored as a typed event linked to the one it came from, and correlation \
         rules then look for risky patterns across those events. These modules ran:</p>\
         <div class=\"scroll\"><table class=\"grid modules\"><thead><tr><th>Module</th><th>What it does</th>\
           <th class=\"r\">Events</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table></div>\
         <h3><span class=\"sn\">{n}.3</span>Limitations</h3><ul>{limits}</ul>",
        target = esc(&rep.target),
        kind = esc(&rep.kind),
        window = esc(&window(rep)),
        scope_rows = scope_rows(rep),
    )
}

/// Scope rows for `--skip` / `--only` and what was left alone because of them.
fn scope_rows(rep: &Report) -> String {
    let mut o = String::new();
    let list = |v: &[String]| {
        v.iter()
            .map(|s| format!("<span class=\"mono\">{}</span>", esc(s)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !rep.scope.skip.is_empty() {
        o.push_str(&format!(
            "<tr><th>Excluded</th><td>{}</td></tr>",
            list(&rep.scope.skip)
        ));
    }
    if !rep.scope.only.is_empty() {
        o.push_str(&format!(
            "<tr><th>Limited to</th><td>{} <span class=\"muted\">(and the target itself)</span></td></tr>",
            list(&rep.scope.only)
        ));
    }
    let (names, total) = (&rep.not_scanned.0, rep.not_scanned.1);
    if total > 0 {
        let more = total.saturating_sub(names.len());
        o.push_str(&format!(
            "<tr><th>Not scanned</th><td>{total} out of scope: {}{}</td></tr>",
            list(names),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        ));
    }
    o
}

fn finding(
    is: &Issue,
    rules: &HashMap<String, RuleInfo>,
    by_id: &HashMap<Uuid, &Event>,
    assets: &Assets,
    num: &mut Numbering,
) -> String {
    let desc = rules
        .get(is.rule_id)
        .map(|r| {
            r.description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "No description is available for this rule.".into());
    let affected = if is.items.len() == 1 {
        format!("<span class=\"mono\">{}</span>", esc(asset_of(is.items[0])))
    } else {
        format!("{} assets", is.items.len())
    };
    let mut o = format!(
        "<article class=\"finding\" id=\"{id}\">\
           <h3 class=\"f-title\"><span class=\"f-id\">{id}</span> {name} <span class=\"f-sev\">({sev})</span></h3>\
           <table class=\"grid fields\"><tbody><tr>\
             <th>Severity</th><td>{chip}</td><th>Status</th><td>Open</td></tr><tr>\
             <th>Category</th><td>{cat}</td><th>Affected</th><td>{affected}</td></tr>\
           </tbody></table>\
           <h4>Description</h4><p>{desc}{scale}</p>",
        id = is.id,
        name = esc(&is.name),
        sev = sev_name(&is.risk),
        chip = sev_chip(&is.risk),
        cat = category_of(is.rule_id),
        desc = esc(&desc),
        scale = if is.rule_id == "weak_security_headers" && assets.web_hosts() > 0 {
            format!(
                " It affects {} of the {} web hosts that answered.",
                is.items.len(),
                assets.web_hosts()
            )
        } else {
            String::new()
        },
    );

    // Evidence.
    let header_case = is.items.iter().all(|c| {
        c.event_ids.iter().all(|id| {
            by_id.get(id).is_some_and(|e| {
                e.event_type == "SECURITY_HEADER_MISSING" && {
                    let t = header_abbrev(&e.data);
                    let t = t.trim_end_matches(" weak");
                    HEADERS.iter().any(|(tok, _)| *tok == t)
                }
            })
        })
    }) && is.items.iter().any(|c| !c.event_ids.is_empty());
    o.push_str("<h4>Evidence</h4>");
    if header_case {
        o.push_str(&header_matrix(is, by_id));
    } else {
        let mut lines = Vec::new();
        let mut modules = BTreeSet::new();
        for c in &is.items {
            let asset = asset_of(c);
            for id in &c.event_ids {
                if let Some(e) = by_id.get(id) {
                    modules.insert(e.module.as_str());
                    let d = clip(&e.data, 200);
                    if d.contains(asset) {
                        lines.push(d);
                    } else {
                        lines.push(format!("{asset}  {d}"));
                    }
                }
            }
        }
        if lines.is_empty() {
            o.push_str(
                "<p class=\"none\">The supporting events were not stored for this scan.</p>",
            );
        } else {
            let more = lines.len().saturating_sub(16);
            lines.truncate(16);
            if more > 0 {
                lines.push(format!("[… {more} more in appendix B]"));
            }
            num.listing += 1;
            o.push_str(&format!(
                "<figure class=\"listing\"><pre>{}</pre><figcaption>Listing {}: evidence recorded by {}</figcaption></figure>",
                esc(&lines.join("\n")),
                num.listing,
                esc(&modules.into_iter().collect::<Vec<_>>().join(", ")),
            ));
        }
    }

    // Steps to reproduce.
    if let Some(cmds) = reproduce(is, by_id) {
        num.listing += 1;
        o.push_str(&format!(
            "<h4>Steps to reproduce</h4><p>Run the following from any machine with internet access{}:</p>\
             <figure class=\"listing cmd\"><pre>{}</pre><figcaption>Listing {}: commands to confirm {}</figcaption></figure>",
            if is.items.len() > 1 { ", for each affected asset" } else { "" },
            esc(&cmds),
            num.listing,
            is.id,
        ));
    }

    // Recommendation and references.
    o.push_str(&format!(
        "<h4>Recommendation</h4><p>{}</p>",
        esc(remediation(is.rule_id))
    ));
    let refs = references(is.rule_id);
    if !refs.is_empty() {
        o.push_str("<ol class=\"refs\">");
        for (title, url) in refs {
            num.footnotes.push((title.to_string(), url.to_string()));
            o.push_str(&format!(
                "<li value=\"{}\">{} <a href=\"{url}\" rel=\"noreferrer\">{url}</a></li>",
                num.footnotes.len(),
                esc(title)
            ));
        }
        o.push_str("</ol>");
    }
    o.push_str("</article>");
    o
}

/// Shell commands an analyst would use to confirm a finding by hand.
fn reproduce(is: &Issue, by_id: &HashMap<Uuid, &Event>) -> Option<String> {
    let first = is.items.first().map(|c| asset_of(c)).unwrap_or("");
    let host = host_of_url(first).unwrap_or_else(|| first.to_string());
    let url_in_evidence = || {
        is.items.iter().find_map(|c| {
            c.event_ids.iter().find_map(|id| {
                by_id.get(id).and_then(|e| {
                    e.data
                        .split_whitespace()
                        .find(|w| w.starts_with("http://") || w.starts_with("https://"))
                        .map(|w| w.trim_end_matches([',', '.', ')']).to_string())
                })
            })
        })
    };
    let s = match is.rule_id {
        "email_spoofing_risk" => format!(
            "# SPF: expect a single record starting with v=spf1 and ending in -all\n\
             dig +short TXT {host}\n\
             # DMARC: expect p=quarantine or p=reject\n\
             dig +short TXT _dmarc.{host}"
        ),
        "weak_security_headers" => format!(
            "curl -sI https://{host}/\n\
             # look for: strict-transport-security, content-security-policy,\n\
             #           x-content-type-options, x-frame-options,\n\
             #           referrer-policy, permissions-policy"
        ),
        "cert_expiring_soon" | "cert_expired" => format!(
            "echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null \\\n  | openssl x509 -noout -enddate"
        ),
        "admin_path_exposed" => format!(
            "curl -s -o /dev/null -w \"%{{http_code}}\\n\" {first}\n\
             # 200 without a login prompt means the path is reachable"
        ),
        "root_path_needs_auth" => format!("curl -sI https://{host}/"),
        "software_end_of_life" => format!(
            "# server and runtime versions are in the response headers\n\
             curl -s -D - -o /dev/null {first} | grep -Ei '^(server|x-powered-by):'\n\
             # CMS and library versions are in the generator tag and script URLs\n\
             curl -s {first} | grep -Eio 'name=\"generator\"[^>]*'\n\
             curl -s {first} | grep -Eo \"src=[\\\"'][^\\\"']*[0-9]+\\.[0-9]+[^\\\"' >]*\""
        ),
        "vulnerability_critical"
        | "vulnerability_high"
        | "vulnerability_medium"
        | "vulnerability_low"
        | "vulnerability_info" => {
            format!("curl -s {}", url_in_evidence()?)
        }
        _ => return None,
    };
    Some(s)
}

fn references(rule: &str) -> Vec<(&'static str, &'static str)> {
    match rule {
        "email_spoofing_risk" => vec![
            ("RFC 7208, Sender Policy Framework (SPF).", "https://www.rfc-editor.org/rfc/rfc7208"),
            ("RFC 7489, Domain-based Message Authentication, Reporting, and Conformance (DMARC).", "https://www.rfc-editor.org/rfc/rfc7489"),
        ],
        "weak_security_headers" => vec![
            ("OWASP Secure Headers Project.", "https://owasp.org/www-project-secure-headers/"),
            ("MDN, Strict-Transport-Security.", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"),
            ("MDN, Content Security Policy.", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"),
        ],
        "cert_expiring_soon" | "cert_expired" => vec![(
            "RFC 8555, Automatic Certificate Management Environment (ACME).",
            "https://www.rfc-editor.org/rfc/rfc8555",
        )],
        "software_end_of_life" => vec![(
            "OWASP Top 10 (2021), A06 Vulnerable and Outdated Components.",
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
        )],
        "admin_path_exposed" => vec![(
            "OWASP Web Security Testing Guide, Enumerate Infrastructure and Application Admin Interfaces.",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
        )],
        _ => vec![],
    }
}

fn category_of(rule: &str) -> &'static str {
    match rule {
        "email_spoofing_risk" => "Email security",
        "weak_security_headers" => "Web server configuration",
        "cert_expiring_soon" | "cert_expired" => "Transport security",
        "admin_path_exposed" | "root_path_needs_auth" | "dev_or_test_system" => "Exposed interface",
        "many_open_ports" | "database_exposed" | "remote_desktop_exposed" | "open_port_version" => {
            "Network exposure"
        }
        "dns_zone_transfer_possible" | "stale_host" | "internal_host" => "DNS",
        "vulnerability_critical"
        | "vulnerability_high"
        | "vulnerability_medium"
        | "vulnerability_low"
        | "vulnerability_info" => "Exposed file or service",
        "software_end_of_life" => "Outdated software",
        "email_in_whois" | "human_name_in_whois" | "email_in_multiple_breaches" => {
            "Information disclosure"
        }
        "cloud_bucket_open" | "cloud_bucket_open_related" => "Cloud storage",
        _ => "Other",
    }
}

/// The canonical order of the headers checked, as (token, full name).
const HEADERS: [(&str, &str); 6] = [
    ("HSTS", "Strict-Transport-Security"),
    ("CSP", "Content-Security-Policy"),
    ("XCTO", "X-Content-Type-Options"),
    ("XFO", "X-Frame-Options"),
    ("RP", "Referrer-Policy"),
    ("PP", "Permissions-Policy"),
];

fn header_matrix(is: &Issue, by_id: &HashMap<Uuid, &Event>) -> String {
    let mut head = String::from("<th>Host</th>");
    for (tok, full) in HEADERS {
        head.push_str(&format!("<th class=\"c\" title=\"{full}\">{tok}</th>"));
    }
    head.push_str("<th class=\"r\">Missing</th>");
    let mut body = String::new();
    for c in &is.items {
        let toks: BTreeSet<String> = c
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id))
            .map(|e| header_abbrev(&e.data))
            .collect();
        let mut cells = String::new();
        let mut n = 0;
        for (tok, full) in HEADERS {
            let (cls, label) = if toks.contains(tok) {
                n += 1;
                ("miss", "missing")
            } else if toks.contains(&format!("{tok} weak")) {
                n += 1;
                ("weak", "weak")
            } else {
                ("ok", "set")
            };
            cells.push_str(&format!(
                "<td class=\"c\"><span class=\"mx {cls}\" title=\"{full}: {label}\">{}</span></td>",
                if cls == "weak" { "weak" } else { "" }
            ));
        }
        body.push_str(&format!(
            "<tr><td class=\"mono\">{}</td>{cells}<td class=\"r num\">{n} of 6</td></tr>",
            esc(asset_of(c))
        ));
    }
    format!(
        "<div class=\"scroll\"><table class=\"grid matrix\"><thead><tr>{head}</tr></thead>\
           <tbody>{body}</tbody></table></div>\
         <p class=\"caption\">Table: response headers per host. <span class=\"mx miss\"></span> missing, \
           <span class=\"mx ok\"></span> present, weak = present but below the recommended value. \
           HSTS Strict-Transport-Security, CSP Content-Security-Policy, XCTO X-Content-Type-Options, \
           XFO X-Frame-Options, RP Referrer-Policy, PP Permissions-Policy.</p>"
    )
}

fn collect_assets(events: &[Event], by_id: &HashMap<Uuid, &Event>, _target: &str) -> Assets {
    let mut a = Assets::default();
    for e in events {
        let d = e.data.trim();
        match e.event_type.as_str() {
            "INTERNET_NAME" => {
                a.hosts.entry(d.to_lowercase()).or_default();
            }
            "INTERNET_NAME_UNRESOLVED" => {
                a.hosts.entry(d.to_lowercase()).or_default().unresolved = true;
            }
            "IP_ADDRESS" | "IPV6_ADDRESS" => {
                a.ips.insert(d.to_string());
                // Label CDN edge addresses straight from the published ranges,
                // so every one is marked (and older scans too).
                if let Some(p) = d
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .and_then(spiderfootplus_modules::cdn::edge_provider)
                {
                    a.cdn.insert(d.to_string(), p.to_string());
                }
                if let Some(h) = host_for(e, by_id) {
                    a.hosts.entry(h).or_default().ips.insert(d.to_string());
                }
            }
            "SOFTWARE_USED" => {
                let host = host_for(e, by_id).unwrap_or_default();
                a.software.entry(d.to_string()).or_default().insert(host);
            }
            "NETBLOCK_WHOIS" => {
                if let Some(ip) = e.source_id.and_then(|s| by_id.get(&s)) {
                    if matches!(ip.event_type.as_str(), "IP_ADDRESS" | "IPV6_ADDRESS") {
                        a.owners.insert(
                            ip.data.trim().to_string(),
                            spiderfootplus_modules::ip_owner::Owner::from_summary(d),
                        );
                    }
                }
            }
            "SOFTWARE_END_OF_LIFE" => {
                if let Some((label, verdict)) = d.split_once(": ") {
                    a.unsupported.insert(label.to_string(), verdict.to_string());
                }
            }
            "HTTP_CODE" => attr(&mut a.hosts, e, by_id, |h| {
                h.http.get_or_insert_with(|| d.to_string());
            }),
            "WEBSERVER_BANNER" => attr(&mut a.hosts, e, by_id, |h| {
                h.server.get_or_insert_with(|| d.to_string());
            }),
            "WEBSERVER_TECHNOLOGY" => {
                if let Some(t) = d.strip_prefix("title:") {
                    let t = t.trim().to_string();
                    attr(&mut a.hosts, e, by_id, |h| {
                        h.title.get_or_insert(t);
                    });
                }
            }
            "SSL_CERTIFICATE_ISSUER" => {
                let short = issuer_short(d);
                attr(&mut a.hosts, e, by_id, |h| {
                    h.tls_issuer.get_or_insert(short);
                });
            }
            "SSL_CERTIFICATE_RAW" => {
                if let Some(exp) = d
                    .split("not_after:")
                    .nth(1)
                    .map(|s| s.trim().chars().take(10).collect::<String>())
                {
                    attr(&mut a.hosts, e, by_id, |h| {
                        h.tls_expiry.get_or_insert(exp);
                    });
                }
            }
            "SSL_CERTIFICATE_EXPIRING" | "SSL_CERTIFICATE_EXPIRED" => {
                let w = if e.event_type.ends_with("EXPIRED") {
                    "expired".to_string()
                } else {
                    d.split(" expires in ")
                        .nth(1)
                        .and_then(|s| s.split(" (").next())
                        .map(|s| format!("expires in {s}"))
                        .unwrap_or_else(|| "expiring soon".into())
                };
                attr(&mut a.hosts, e, by_id, |h| h.tls_warning = Some(w));
            }
            "SECURITY_HEADER_MISSING" => {
                if d.starts_with("No SPF") {
                    a.spf_missing = true;
                } else if !d.starts_with("DMARC") {
                    let tok = header_abbrev(d);
                    attr(&mut a.hosts, e, by_id, |h| {
                        h.header_gaps.insert(tok);
                    });
                }
            }
            "TCP_PORT_OPEN" => {
                if let Some((ip, port, svc)) = parse_port(d) {
                    a.ips.insert(ip.clone());
                    a.ports.entry(ip).or_default().insert((port, svc));
                }
            }
            "DOMAIN_REGISTRAR" => a.registrar = Some(d.to_string()),
            "PROVIDER_DNS" => {
                a.dns_providers.insert(d.to_string());
            }
            "PROVIDER_MAIL" => {
                a.mail_providers.insert(d.to_string());
            }
            "DNS_DMARC" => a.dmarc = Some(d.to_string()),
            "EMAILADDR" => {
                a.emails.insert(d.to_lowercase());
            }
            _ => {}
        }
    }
    a
}

fn assets_section(a: &Assets, target: &str, n: usize) -> String {
    let target = target.trim().to_lowercase();
    let mut o = format!(
        "<h2><span class=\"sn\">{n}</span>Assets</h2>\
         <p>What the scan found, rolled up per host. Each value is traced back through the \
         chain of events that produced it, so an address or a certificate is listed against the \
         host it belongs to.</p>",
    );

    let mut prof = String::new();
    let mut row = |k: &str, v: String| {
        if !v.is_empty() {
            prof.push_str(&format!("<tr><th>{k}</th><td>{v}</td></tr>"));
        }
    };
    row(
        "Registrar",
        a.registrar.as_deref().map(esc).unwrap_or_default(),
    );
    row("DNS hosting", esc(&join_set(&a.dns_providers)));
    row("Mail exchange", esc(&join_set(&a.mail_providers)));
    row(
        "SPF",
        if a.spf_missing {
            "<span class=\"bad\">No SPF record published</span>".into()
        } else {
            String::new()
        },
    );
    row(
        "DMARC",
        a.dmarc
            .as_deref()
            .map(|d| {
                format!(
                    "<span class=\"mono\">{}</span>{}",
                    esc(&clip(d, 110)),
                    if d.contains("p=none") {
                        "<div class=\"bad\">p=none is monitor-only and does not stop forged mail</div>"
                    } else {
                        ""
                    }
                )
            })
            .unwrap_or_default(),
    );
    row(
        "Contacts found",
        esc(&a.emails.iter().cloned().collect::<Vec<_>>().join(", ")),
    );
    // Subsections are numbered as they appear, so a scan with no domain
    // data or no addresses doesn't leave gaps.
    let mut sub = 0;
    let mut next = || {
        sub += 1;
        format!("{n}.{sub}")
    };
    if !prof.is_empty() {
        o.push_str(&format!(
            "<h3><span class=\"sn\">{}</span>Domain</h3><table class=\"grid kv\"><tbody>{prof}</tbody></table>",
            next()
        ));
    }

    if !a.hosts.is_empty() {
        let mut list: Vec<(&String, &Host)> = a.hosts.iter().collect();
        list.sort_by(|x, y| {
            (x.1.unresolved, **x.0 != target, x.0).cmp(&(y.1.unresolved, **y.0 != target, y.0))
        });
        o.push_str(&format!(
            "<h3><span class=\"sn\">{}</span>Hosts <span class=\"count\">{}</span></h3>\
             <div class=\"scroll\"><table class=\"grid hosts\"><thead><tr><th>Host</th><th>Addresses</th>\
             <th>HTTP</th><th>Server</th><th>Certificate</th><th>Headers missing</th></tr></thead><tbody>",
            next(),
            list.len()
        ));
        for (name, h) in list {
            let dash = "<span class=\"muted\">—</span>";
            let title = h
                .title
                .as_deref()
                .map(|t| format!("<div class=\"sub\">{}</div>", esc(&clip(t, 60))))
                .unwrap_or_default();
            let addrs = if h.unresolved && h.ips.is_empty() {
                "<span class=\"muted\">does not resolve</span>".to_string()
            } else if h.ips.is_empty() {
                dash.to_string()
            } else {
                h.ips
                    .iter()
                    .map(|i| format!("<div class=\"mono\">{}</div>", esc(i)))
                    .collect()
            };
            let http = h
                .http
                .as_deref()
                .map(|c| format!("<span class=\"num\">{}</span>", esc(c)))
                .unwrap_or_else(|| dash.to_string());
            let server = h
                .server
                .as_deref()
                .map(|s| format!("<span class=\"mono\">{}</span>", esc(&clip(s, 32))))
                .unwrap_or_else(|| dash.to_string());
            let tls = match (&h.tls_issuer, &h.tls_expiry) {
                (None, None) => dash.to_string(),
                (i, x) => format!(
                    "{}{}{}",
                    i.as_deref().map(esc).unwrap_or_default(),
                    x.as_deref()
                        .map(|x| format!("<div class=\"sub num\">valid to {}</div>", esc(x)))
                        .unwrap_or_default(),
                    h.tls_warning
                        .as_deref()
                        .map(|w| format!("<div class=\"bad\">{}</div>", esc(w)))
                        .unwrap_or_default()
                ),
            };
            let gaps = if h.http.is_none() && h.header_gaps.is_empty() {
                dash.to_string()
            } else {
                let missing: Vec<&str> = HEADERS
                    .iter()
                    .filter(|(t, _)| {
                        h.header_gaps.contains(*t) || h.header_gaps.contains(&format!("{t} weak"))
                    })
                    .map(|(t, _)| *t)
                    .collect();
                if missing.is_empty() {
                    "<span class=\"muted\">none</span>".to_string()
                } else {
                    format!(
                        "<span class=\"num\">{}</span> <span class=\"sub mono\">{}</span>",
                        missing.len(),
                        missing.join(" ")
                    )
                }
            };
            o.push_str(&format!(
                "<tr{dim}><td><div class=\"mono strong nw\">{n}</div>{title}</td><td>{addrs}</td>\
                   <td>{http}</td><td>{server}</td><td>{tls}</td><td>{gaps}</td></tr>",
                dim = if h.unresolved && h.ips.is_empty() {
                    " class=\"dim\""
                } else {
                    ""
                },
                n = esc(name),
            ));
        }
        o.push_str("</tbody></table></div>");
    }

    if !a.ips.is_empty() {
        let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, h) in &a.hosts {
            for ip in &h.ips {
                rev.entry(ip.as_str()).or_default().push(n.as_str());
            }
        }
        let mut ips: Vec<&String> = a.ips.iter().collect();
        ips.sort_by_key(|ip| {
            ip.parse::<std::net::IpAddr>()
                .map(|x| match x {
                    std::net::IpAddr::V4(v) => (0u8, u128::from(u32::from(v))),
                    std::net::IpAddr::V6(v) => (1u8, u128::from(v)),
                })
                .unwrap_or((2, 0))
        });
        o.push_str(&format!(
            "<h3><span class=\"sn\">{}</span>Network <span class=\"count\">{}</span></h3>\
             <div class=\"scroll\"><table class=\"grid net\"><thead><tr><th>Address</th>\
             <th>Open ports</th><th>Network owner</th><th>Hostnames</th></tr></thead><tbody>",
            next(),
            ips.len()
        ));
        for ip in ips {
            let p = a
                .ports
                .get(ip)
                .map(|set| {
                    set.iter()
                        .map(|(port, svc)| {
                            if svc.is_empty() {
                                format!("<span class=\"port\">{port}</span>")
                            } else {
                                format!("<span class=\"port\">{port}/{}</span>", esc(svc))
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_else(|| match a.cdn.get(ip.as_str()) {
                    Some(_) => "<span class=\"muted\">not scanned</span>".into(),
                    None => "<span class=\"muted\">none found</span>".into(),
                });
            let p = match a.cdn.get(ip.as_str()) {
                Some(cdn) => format!(
                    "{p}<div class=\"sub\">{} CDN edge, shared by many sites</div>",
                    esc(cdn)
                ),
                None => p,
            };
            let names = rev
                .get(ip.as_str())
                .map(|v| {
                    v.iter()
                        .map(|n| format!("<span class=\"nw\">{}</span>", esc(n)))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_else(|| "<span class=\"muted\">—</span>".into());
            let owner = match a.owners.get(ip.as_str()) {
                Some(w) => {
                    let head = match (&w.org, &w.country) {
                        (Some(o), Some(c)) => {
                            format!("{} <span class=\"muted\">· {}</span>", esc(o), esc(c))
                        }
                        (Some(o), None) => esc(o),
                        (None, Some(c)) => esc(c),
                        (None, None) => String::new(),
                    };
                    let sub: Vec<String> = w
                        .network
                        .iter()
                        .cloned()
                        .chain(w.ranges.first().cloned())
                        .collect();
                    format!(
                        "{head}<div class=\"sub mono\">{}</div>",
                        esc(&sub.join(" · "))
                    )
                }
                None => "<span class=\"muted\">—</span>".into(),
            };
            o.push_str(&format!(
                "<tr><td class=\"mono nw\">{}</td><td class=\"mono\">{p}</td><td>{owner}</td><td class=\"mono\">{names}</td></tr>",
                esc(ip)
            ));
        }
        o.push_str("</tbody></table></div>");
    }

    if !a.software.is_empty() {
        o.push_str(&software_table(a, &next()));
    }
    o
}

/// Split "nginx 1.18.0" into ("nginx", Some("1.18.0")); a trailing token
/// that starts with a digit is the version.
fn split_label(label: &str) -> (&str, Option<&str>) {
    match label.rsplit_once(' ') {
        Some((name, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => (name, Some(v)),
        _ => (label, None),
    }
}

/// (supported?, category, name, version, hosts, support verdict)
type SoftRow<'a> = (
    bool,
    &'a str,
    &'a str,
    Option<&'a str>,
    &'a BTreeSet<String>,
    Option<&'a String>,
);

/// Software inventory: one row per product and version, unsupported first,
/// then by category.
fn software_table(a: &Assets, num: &str) -> String {
    let mut rows: Vec<SoftRow> = a
        .software
        .iter()
        .map(|(label, hosts)| {
            let (name, ver) = split_label(label);
            let cat = spiderfootplus_modules::tech_detect::category_of(name).unwrap_or("Other");
            let eol = a.unsupported.get(label);
            (eol.is_none(), cat, name, ver, hosts, eol)
        })
        .collect();
    rows.sort();
    let mut o = format!(
        "<h3><span class=\"sn\">{num}</span>Software <span class=\"count\">{}</span></h3>\
         <p>Identified from response headers, cookies, page markup and script URLs. Versions \
         are what the hosts disclose; support status is checked against each project's \
         published release policy on the day of the scan.</p>\
         <div class=\"scroll\"><table class=\"grid soft\"><thead><tr><th>Software</th>\
         <th>Version</th><th>Category</th><th>Support</th><th>Hosts</th></tr></thead><tbody>",
        rows.len()
    );
    let dash = "<span class=\"muted\">—</span>";
    for (_, cat, name, ver, hosts, eol) in rows {
        let support = match (eol, ver) {
            (Some(v), _) => match v.split_once(" branch unsupported since ") {
                Some((branch, date)) => format!(
                    "<span class=\"bad nw\">ended {}</span><div class=\"sub\">{} branch</div>",
                    esc(date),
                    esc(branch)
                ),
                None => format!(
                    "<span class=\"bad\">ended</span><div class=\"sub\">{}</div>",
                    esc(v.trim_end_matches(" no longer supported"))
                ),
            },
            (None, Some(_)) => "<span class=\"muted\">supported</span>".to_string(),
            (None, None) => dash.to_string(),
        };
        let hosts: Vec<&str> = hosts
            .iter()
            .map(String::as_str)
            .filter(|h| !h.is_empty())
            .collect();
        let shown = hosts
            .iter()
            .take(4)
            .map(|h| format!("<span class=\"nw\">{}</span>", esc(h)))
            .collect::<Vec<_>>();
        let more = if hosts.len() > 4 {
            format!(" <span class=\"muted\">+{} more</span>", hosts.len() - 4)
        } else {
            String::new()
        };
        o.push_str(&format!(
            "<tr><td class=\"strong\">{}</td><td class=\"mono\">{}</td><td>{}</td>\
               <td>{support}</td><td class=\"mono\">{}{more}</td></tr>",
            esc(name),
            ver.map(esc).unwrap_or_else(|| dash.to_string()),
            esc(cat),
            shown.join(", "),
        ));
    }
    o.push_str("</tbody></table></div>");
    o
}

fn conclusions(
    rep: &Report,
    issues: &[Issue],
    a: &Assets,
    grade: char,
    conf: Option<&Confidence>,
    nums: &Nums,
) -> String {
    let target = esc(&rep.target);
    let mut ps: Vec<String> = Vec::new();
    if issues.is_empty() {
        ps.push(format!(
            "The automated checks found no issues on <b>{target}</b>. That is a good sign, but \
             it covers only what an external, unauthenticated scan can see (section {}.3).",
            nums.scope
        ));
    } else {
        let top = &issues[0];
        ps.push(format!(
            "<b>{target}</b> is rated {grade} overall, with {n} {iw}. The one to deal with first \
             is <a class=\"fid\" href=\"#{id}\">{id}</a> ({sev}).",
            n = issues.len(),
            iw = plural(issues.len() as u64, "issue", "issues"),
            id = top.id,
            sev = sev_name(&top.risk).to_lowercase(),
        ));
        for is in issues {
            let s = match is.rule_id {
                "email_spoofing_risk" => Some(format!(
                    "Email is the most direct risk. {state}, so receiving mail servers have no \
                     instruction to reject messages that forge the domain, which makes phishing \
                     in its name easy. Publishing SPF and moving DMARC to p=quarantine is a small \
                     DNS change with a large effect.",
                    state = match (a.spf_missing, a.dmarc.as_deref().is_some_and(|d| d.contains("p=none"))) {
                        (true, true) => "The domain publishes no SPF record and its DMARC policy is p=none",
                        (true, false) => "The domain publishes no SPF record",
                        (false, true) => "The domain's DMARC policy is p=none",
                        _ => "The domain's mail authentication is incomplete",
                    }
                )),
                "weak_security_headers" => Some(format!(
                    "{n} of {w} web hosts are missing recommended HTTP response headers. These are \
                     normally set in one place (the CDN, load balancer or web-server configuration), \
                     so a single change can close most of them at once.",
                    n = is.items.len(),
                    w = a.web_hosts().max(is.items.len()),
                )),
                "cert_expiring_soon" => Some(format!(
                    "A certificate on {} is close to expiry. Renewal is usually automated; this \
                     one either is not, or the automation is failing.",
                    esc(asset_of(is.items[0]))
                )),
                "software_end_of_life" => Some(format!(
                    "Some of the software in use is past the end of its support window ({}). \
                     Flaws found in it from now on will not be fixed upstream, so these \
                     upgrades should be planned rather than left to the next incident.",
                    esc(&a.unsupported.keys().take(4).cloned().collect::<Vec<_>>().join(", "))
                )),
                "admin_path_exposed" => Some(
                    "An administrative path is linked publicly. It may well be protected, but \
                     that should be confirmed rather than assumed."
                        .to_string(),
                ),
                _ => None,
            };
            if let Some(s) = s {
                ps.push(s);
            }
        }
    }
    if let Some(c) = conf.filter(|c| c.level != Level::High) {
        ps.push(format!(
            "Confidence in this result is {}: {}. Re-run the scan before treating the report as complete.",
            c.level.word(),
            esc(&c.reasons.join("; "))
        ));
    }
    ps.push(match nums.vulns.or(nums.misc) {
        Some(x) => format!(
            "Fix the issues in section {x} first, then scan again and compare the two runs with \
             <span class=\"mono\">spiderfootplus diff {target}</span> to confirm what changed."
        ),
        None => format!(
            "Scan again after significant changes and compare runs with \
             <span class=\"mono\">spiderfootplus diff {target}</span>."
        ),
    });
    let body: String = ps.iter().map(|p| format!("<p>{p}</p>")).collect();
    format!(
        "<h2><span class=\"sn\">{}</span>Conclusions</h2>{body}",
        nums.concl
    )
}

fn appendix_ratings() -> String {
    String::from(
        "<h2><span class=\"sn\">A</span>Severity and rating definitions</h2>\
         <h3>Finding severity</h3>\
         <table class=\"grid defs\"><thead><tr><th>Severity</th><th>Meaning</th></tr></thead><tbody>\
           <tr><td><i class=\"sw sv-crit\"></i>Critical</td><td>Exposure that can be exploited now, with severe impact, such as an open database or a known-exploited vulnerability.</td></tr>\
           <tr><td><i class=\"sw sv-high\"></i>High</td><td>A weakness an attacker can readily use against the organisation or its users, such as forgeable email.</td></tr>\
           <tr><td><i class=\"sw sv-med\"></i>Medium</td><td>A weakness that makes attacks easier or more damaging and should be scheduled for a fix.</td></tr>\
           <tr><td><i class=\"sw sv-low\"></i>Low</td><td>A hardening gap with limited impact on its own.</td></tr>\
           <tr><td><i class=\"sw sv-info\"></i>Informational</td><td>Worth knowing; not a weakness by itself.</td></tr>\
         </tbody></table>\
         <h3>Overall rating</h3>\
         <p>The rating starts at 100 and subtracts 25 per critical, 15 per high, 6 per medium, \
         2 per low and 0.5 per informational finding. Further findings from the same check \
         (the same gap on another host) subtract half as much, and one check subtracts at most \
         three times its weight, so a large estate is not penalised just for being large.</p>\
         <table class=\"grid defs\"><thead><tr><th>Rating</th><th>Score</th><th>Meaning</th></tr></thead><tbody>\
           <tr><td>A</td><td class=\"num\">90–100</td><td>Few or no weaknesses found.</td></tr>\
           <tr><td>B</td><td class=\"num\">75–89</td><td>Minor weaknesses to fix in normal maintenance.</td></tr>\
           <tr><td>C</td><td class=\"num\">60–74</td><td>Several weaknesses to schedule for remediation.</td></tr>\
           <tr><td>D</td><td class=\"num\">40–59</td><td>Significant weaknesses that need prompt attention.</td></tr>\
           <tr><td>F</td><td class=\"num\">0–39</td><td>Serious or widespread weaknesses that need attention now.</td></tr>\
         </tbody></table>\
         <h3>Confidence</h3>\
         <table class=\"grid defs\"><thead><tr><th>Level</th><th>Meaning</th></tr></thead><tbody>\
           <tr><td>High</td><td>Every module completed and enough data was collected.</td></tr>\
           <tr><td>Medium</td><td>The scan completed but saw little; the target may be small or partly unreachable.</td></tr>\
           <tr><td>Low</td><td>A module failed or the scan stopped early; findings and rating may be incomplete.</td></tr>\
         </tbody></table>",
    )
}

/// One line per module, used in the method section.
const MODULE_WHAT: [(&str, &str); 15] = [
    ("dns_resolve", "resolves names to addresses and back."),
    (
        "dns_records",
        "reads MX, NS, TXT, SPF, DMARC and CAA records.",
    ),
    (
        "crtsh",
        "searches certificate-transparency logs for hostnames.",
    ),
    (
        "certspotter",
        "searches a second certificate-transparency source for hostnames.",
    ),
    ("dns_brute", "tries common subdomain names."),
    ("whois", "reads registration data over RDAP."),
    (
        "http_probe",
        "requests each web host and records status, server and title.",
    ),
    (
        "security_headers",
        "checks HTTP response headers against current recommendations.",
    ),
    (
        "tls_cert",
        "reads each TLS certificate: issuer, names and expiry.",
    ),
    ("well_known", "reads robots.txt, sitemaps and security.txt."),
    (
        "archive_urls",
        "collects historic URLs from a public web archive.",
    ),
    ("port_scan", "checks common TCP ports on each address."),
    (
        "ip_owner",
        "looks up who owns each address's network, and its country, in the internet registries.",
    ),
    (
        "tech_detect",
        "identifies server software, frameworks and libraries, and checks each version's support status.",
    ),
    (
        "template_scan",
        "probes for exposed files and panels using bundled checks.",
    ),
];

fn window(rep: &Report) -> String {
    match &rep.duration {
        Some(d) => format!("{}, duration {d}", fmt_time(&rep.created)),
        None => fmt_time(&rep.created),
    }
}

fn sev_name(r: &str) -> &'static str {
    match sev_key(r) {
        "crit" => "Critical",
        "high" => "High",
        "med" => "Medium",
        "low" => "Low",
        _ => "Info",
    }
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        // Keep acronyms ("TLS certificate…") as they are.
        Some(_) if c.clone().next().is_some_and(|n| n.is_uppercase()) => s.to_string(),
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn cap_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Paged-media rules: running header and footer with page numbers when the
/// report is printed or saved as PDF.
fn print_css(target: &str, reference: &str) -> String {
    let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "@page{{size:A4;margin:22mm 18mm 20mm;\
         @top-left{{content:\"External attack surface assessment · {t}\";font:9pt sans-serif;color:#555}}\
         @top-right{{content:\"TLP:AMBER\";font:bold 9pt sans-serif;color:#000}}\
         @bottom-left{{content:\"{r} · Spiderfootplus\";font:9pt sans-serif;color:#555}}\
         @bottom-right{{content:\"Page \" counter(page) \" of \" counter(pages);font:9pt sans-serif;color:#555}}}}\
         @page :first{{@top-left{{content:none}}@top-right{{content:none}}@bottom-left{{content:none}}@bottom-right{{content:none}}}}",
        t = q(target),
        r = q(reference),
    )
}

// ---- appendix B, grouping & lookups -------------------------------------------

fn evidence_appendix(events: &[Event]) -> String {
    let types = spiderfootplus_core::EventTypes::global();
    // category order -> type -> events
    let mut cats: BTreeMap<(u8, &str), BTreeMap<&str, Vec<&Event>>> = BTreeMap::new();
    let mut total = 0usize;
    let mut ntypes = 0usize;
    for e in events {
        if e.event_type == "ROOT" {
            continue;
        }
        total += 1;
        let slot = cats
            .entry(category(&e.event_type))
            .or_default()
            .entry(e.event_type.as_str())
            .or_default();
        if slot.is_empty() {
            ntypes += 1;
        }
        slot.push(e);
    }

    let mut out = format!(
        "<section class=\"sect\" id=\"evidence\"><h2><span class=\"sn\">B</span>Evidence \
           <span class=\"count\">{total} events · {ntypes} types</span></h2>\
         <p class=\"lede\">Every event the scan collected, grouped by what it describes. Open a group \
           to read it, or filter across all of them.</p>\
         <div class=\"tools\"><label for=\"q\" class=\"vh\">Filter events</label>\
           <input id=\"q\" type=\"search\" placeholder=\"Filter events, e.g. 443 or hub.\" autocomplete=\"off\" spellcheck=\"false\">\
           <span id=\"qn\" class=\"muted\" aria-live=\"polite\"></span>\
           <button type=\"button\" id=\"openall\">Expand all</button></div>"
    );
    for ((_, cat), group) in cats {
        let n: usize = group.values().map(|v| v.len()).sum();
        out.push_str(&format!(
            "<div class=\"cat\"><h3 class=\"cat-h\">{cat}<span class=\"num\">{n}</span></h3>"
        ));
        let mut order: Vec<(&str, Vec<&Event>)> = group.into_iter().collect();
        order.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
        for (ty, rows) in order {
            let label = types
                .get(ty)
                .map(|t| t.description.clone())
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| ty.to_string());
            out.push_str(&format!(
                "<details class=\"grp\"><summary><span class=\"glabel\">{}</span>\
                   <span class=\"mono gtype\">{}</span><span class=\"num gc\">{}</span></summary>\
                 <div class=\"scroll\"><table class=\"rtable\"><tbody>",
                esc(&label),
                esc(ty),
                rows.len()
            ));
            for e in rows {
                out.push_str(&format!(
                    "<tr><td class=\"mono mod\">{}</td><td class=\"mono\">{}</td></tr>",
                    esc(&e.module),
                    esc(&e.data)
                ));
            }
            out.push_str("</tbody></table></div></details>");
        }
        out.push_str("</div>");
    }
    out.push_str("</section>");
    out
}

/// Which part of the appendix an event type belongs to, in reading order.
fn category(t: &str) -> (u8, &'static str) {
    let weak = t.starts_with("VULNERABILITY")
        || t.starts_with("MALICIOUS")
        || t.starts_with("BLACKLISTED")
        || matches!(
            t,
            "SECURITY_HEADER_MISSING"
                | "SSL_CERTIFICATE_EXPIRING"
                | "SSL_CERTIFICATE_EXPIRED"
                | "SSL_CERTIFICATE_MISMATCH"
        );
    if weak {
        (0, "Weaknesses")
    } else if t.starts_with("INTERNET_NAME")
        || t.starts_with("IP_")
        || t.starts_with("IPV6")
        || t.starts_with("TCP_")
        || t.starts_with("UDP_")
        || t.starts_with("NETBLOCK")
        || t.starts_with("BGP")
        || t.starts_with("AFFILIATE")
        || t.starts_with("CO_HOSTED")
        || t == "DOMAIN_NAME"
    {
        (1, "Hosts and network")
    } else if t.starts_with("SSL_") {
        (2, "Certificates")
    } else if t.ends_with("_HISTORIC") {
        (5, "Archived URLs")
    } else if t.starts_with("HTTP_")
        || t.starts_with("WEB")
        || t.starts_with("LINKED_URL")
        || t.starts_with("TARGET_WEB")
        || t.starts_with("URL_")
        || t == "SECURITY_POLICY"
    {
        (3, "Web")
    } else if t.starts_with("DNS_")
        || t.starts_with("PROVIDER_")
        || t.starts_with("DOMAIN_")
        || t.starts_with("RAW_")
    {
        (4, "DNS and registration")
    } else if matches!(
        t,
        "EMAILADDR"
            | "HUMAN_NAME"
            | "PHONE_NUMBER"
            | "USERNAME"
            | "SOCIAL_MEDIA"
            | "ACCOUNT_EXTERNAL_OWNED"
    ) {
        (6, "People and contacts")
    } else {
        (7, "Other")
    }
}

// ---- grouping & lookups -------------------------------------------------------

fn group_issues<'a>(
    findings: &'a [Correlation],
    rules: &HashMap<String, RuleInfo>,
    prefix: &str,
) -> Vec<Issue<'a>> {
    let mut map: BTreeMap<&str, Issue<'a>> = BTreeMap::new();
    for f in findings {
        let e = map.entry(f.rule_id.as_str()).or_insert_with(|| Issue {
            id: String::new(),
            rule_id: f.rule_id.as_str(),
            name: rules
                .get(&f.rule_id)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| f.title.split(": ").next().unwrap_or(&f.title).to_string()),
            risk: f.risk.clone(),
            items: Vec::new(),
        });
        if risk_rank(&f.risk) < risk_rank(&e.risk) {
            e.risk = f.risk.clone();
        }
        e.items.push(f);
    }
    let mut v: Vec<Issue> = map.into_values().collect();
    v.sort_by(|a, b| {
        risk_rank(&a.risk)
            .cmp(&risk_rank(&b.risk))
            .then(b.items.len().cmp(&a.items.len()))
            .then(a.name.cmp(&b.name))
    });
    for (i, is) in v.iter_mut().enumerate() {
        is.id = format!("{prefix}-{:03}", i + 1);
        is.items.sort_by(|a, b| asset_of(a).cmp(asset_of(b)));
    }
    v
}

/// The host an event belongs to, found by walking its lineage up to the nearest
/// hostname or internal URL.
fn host_for(e: &Event, by_id: &HashMap<Uuid, &Event>) -> Option<String> {
    let mut cur = Some(e);
    let mut depth = 0;
    while let Some(c) = cur {
        match c.event_type.as_str() {
            "INTERNET_NAME" | "DOMAIN_NAME" | "INTERNET_NAME_UNRESOLVED" => {
                return Some(c.data.trim().to_lowercase())
            }
            "LINKED_URL_INTERNAL" => {
                if let Some(h) = host_of_url(&c.data) {
                    return Some(h);
                }
            }
            _ => {}
        }
        depth += 1;
        if depth > 16 {
            break;
        }
        cur = c.source_id.and_then(|s| by_id.get(&s).copied());
    }
    None
}

fn attr(
    hosts: &mut BTreeMap<String, Host>,
    e: &Event,
    by_id: &HashMap<Uuid, &Event>,
    f: impl FnOnce(&mut Host),
) {
    if let Some(h) = host_for(e, by_id) {
        f(hosts.entry(h).or_default());
    }
}

fn host_of_url(u: &str) -> Option<String> {
    let rest = u.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map(|x| x.1).unwrap_or(host);
    let host = host.split(':').next()?.trim();
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// "69.46.46.110:443 (https)" → (ip, 443, "https").
fn parse_port(d: &str) -> Option<(String, u32, String)> {
    let (addr, rest) = match d.split_once(' ') {
        Some((a, r)) => (a, r),
        None => (d, ""),
    };
    let (ip, port) = addr.rsplit_once(':')?;
    let port: u32 = port.parse().ok()?;
    let svc = rest
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .to_string();
    Some((ip.trim_matches(['[', ']']).to_string(), port, svc))
}

fn issuer_short(d: &str) -> String {
    let field = |k: &str| {
        d.split(',')
            .map(str::trim)
            .find_map(|p| p.strip_prefix(k))
            .map(str::to_string)
    };
    match (field("O="), field("CN=")) {
        (Some(o), Some(cn)) if cn.contains(o.as_str()) => cn,
        (Some(o), Some(cn)) => format!("{o} ({cn})"),
        (Some(o), None) => o,
        (None, Some(cn)) => cn,
        _ => clip(d, 40),
    }
}

fn header_abbrev(d: &str) -> String {
    let name = d.split_whitespace().next().unwrap_or(d);
    let tok = match name {
        "Strict-Transport-Security" => "HSTS",
        "Content-Security-Policy" => "CSP",
        "X-Content-Type-Options" => "XCTO",
        "X-Frame-Options" => "XFO",
        "Referrer-Policy" => "RP",
        "Permissions-Policy" => "PP",
        other => other,
    };
    if d.contains("too low") {
        format!("{tok} weak")
    } else {
        tok.to_string()
    }
}

fn asset_of(c: &Correlation) -> &str {
    let rest = c
        .title
        .split_once(": ")
        .map(|(_, a)| a.trim())
        .unwrap_or(c.title.as_str());
    rest.split_whitespace().next().unwrap_or(rest)
}

fn remediation(rule: &str) -> &'static str {
    match rule {
        "email_spoofing_risk" => "Publish an SPF record that ends in -all (use ~all while testing) and a DMARC policy of p=quarantine, moving to p=reject once the aggregate reports are clean. Sign outgoing mail with DKIM on every service that sends as this domain.",
        "weak_security_headers" => "Set the missing headers at the edge or web server: Strict-Transport-Security with a max-age of at least 15552000, a Content-Security-Policy, X-Content-Type-Options: nosniff, frame-ancestors (or X-Frame-Options: DENY), Referrer-Policy and Permissions-Policy.",
        "cert_expiring_soon" => "Renew the certificate now, then confirm that automated renewal works so it cannot lapse again.",
        "cert_expired" => "Replace the certificate immediately, since clients are already failing to connect. Fix the renewal process that let it lapse.",
        "software_end_of_life" => "Move each listed product to a release branch that still receives security fixes. Where the host runs operating-system packages, first check with the package manager whether the distribution still ships security updates for that version: if it does, the risk is lower, and the version banner should simply be hidden so it stops advertising an old release. Add the software inventory to a patching schedule so branches are replaced before their end date.",
        "admin_path_exposed" => "Confirm the path requires authentication from the internet. Restrict it by IP or single sign-on, or remove it from public routing and sitemaps.",
        "root_path_needs_auth" => "Expected for a private service. Confirm the host needs to be internet-facing at all; if not, move it behind a VPN or an identity-aware proxy.",
        "many_open_ports" => "Close every port that is not needed and restrict the rest to known sources at the firewall or security group.",
        "database_exposed" => "Remove public access to the database port. Bind it to private interfaces and require authentication.",
        "remote_desktop_exposed" => "Do not expose remote administration to the internet. Put it behind a VPN or a bastion host with multi-factor authentication.",
        "dns_zone_transfer_possible" => "Restrict zone transfers (AXFR) to your secondary name servers only.",
        "cloud_bucket_open" | "cloud_bucket_open_related" => "Block public access on the bucket, review its policy and ACLs, and rotate any secrets it held.",
        "vulnerability_critical"
        | "vulnerability_high"
        | "vulnerability_medium"
        | "vulnerability_low"
        | "vulnerability_info" => "Remove the exposed file, repository or page from the web root, or restrict the path to trusted addresses at the web server or edge. If it held credentials or keys, rotate them and check the access logs for earlier downloads. Where the check concerns a software version, upgrade to a fixed release.",
        "dev_or_test_system" => "Take development and test systems off the public internet or put them behind authentication.",
        "stale_host" => "Remove DNS records for hosts that no longer serve anything, to rule out subdomain takeover.",
        "http_errors" => "Review the failing endpoints. Persistent server errors can leak stack traces and often mark unmaintained services.",
        "open_port_version" => "Hide version banners where possible and confirm the advertised versions are patched.",
        "internal_host" => "Do not publish internal hostnames or private addresses in public DNS.",
        "email_in_whois" | "human_name_in_whois" => "Enable WHOIS privacy at the registrar or list a role address instead of a person.",
        "email_in_multiple_breaches" => "Reset the account's password, enforce multi-factor authentication and check for password reuse.",
        _ => "Review the evidence below and decide whether this exposure is intended.",
    }
}

// ---- small helpers ------------------------------------------------------------

fn count(rep: &Report, t: &str) -> i64 {
    *rep.counts.get(t).unwrap_or(&0)
}

fn sev_key(r: &str) -> &'static str {
    match r.to_ascii_uppercase().as_str() {
        "CRITICAL" => "crit",
        "HIGH" => "high",
        "MEDIUM" => "med",
        "LOW" => "low",
        _ => "info",
    }
}

fn sev_chip(r: &str) -> String {
    let name = match sev_key(r) {
        "crit" => "Critical",
        "high" => "High",
        "med" => "Medium",
        "low" => "Low",
        _ => "Info",
    };
    format!(
        "<span class=\"chip\"><i class=\"sw sv-{}\"></i>{name}</span>",
        sev_key(r)
    )
}

fn grade_key(g: char) -> &'static str {
    match g {
        'A' | 'B' => "good",
        'C' => "med",
        'D' => "high",
        _ => "crit",
    }
}

fn grade_word(g: char) -> &'static str {
    match g {
        'A' => "Strong",
        'B' => "Good",
        'C' => "Fair",
        'D' => "Weak",
        _ => "Poor",
    }
}

fn grade_meaning(g: char) -> &'static str {
    match g {
        'A' => "few or no exploitable weaknesses were found",
        'B' => "minor weaknesses that are worth fixing in normal maintenance",
        'C' => "several weaknesses that should be scheduled for remediation",
        'D' => "significant weaknesses that need prompt attention",
        _ => "serious or widespread weaknesses that need attention now",
    }
}

fn fmt_time(rfc3339: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|d| {
            d.with_timezone(&chrono::Utc)
                .format("%d %b %Y, %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|_| rfc3339.to_string())
}

fn plural<'a>(n: u64, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 {
        one
    } else {
        many
    }
}

fn join_set(s: &BTreeSet<String>) -> String {
    s.iter().cloned().collect::<Vec<_>>().join(", ")
}

fn clip(s: &str, max: usize) -> String {
    let flat = s.replace(['\n', '\r'], " ");
    if flat.chars().count() <= max {
        flat
    } else {
        let mut o: String = flat.chars().take(max.saturating_sub(1)).collect();
        o.push('…');
        o
    }
}

pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn font_faces() -> String {
    format!(
        "@font-face{{font-family:\"bs-display\";font-weight:500;font-style:normal;font-display:swap;\
         src:url(data:font/woff2;base64,{}) format(\"woff2\")}}\
         @font-face{{font-family:\"bs-display\";font-weight:600;font-style:normal;font-display:swap;\
         src:url(data:font/woff2;base64,{}) format(\"woff2\")}}",
        FONT_500.trim(),
        FONT_600.trim()
    )
}

// ---- style & behaviour --------------------------------------------------------

/// The stylesheet, written into every report.
const CSS: &str = include_str!("../assets/report.css");

/// The script, written into every report: theme, print, search, expand.
const JS: &str = concat!("<script>", include_str!("../assets/report.js"), "</script>");

#[cfg(test)]
mod tests;
