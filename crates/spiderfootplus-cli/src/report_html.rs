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

const CSS: &str = r#"
/* Layout: a report viewer. Paper pages on a grey desk, as a PDF reads;
   serif body, plain gridded tables, colour only where severity is meant. */
:root{
 --desk:#d3d7dc;--page:#ffffff;--ink:#16191d;--ink2:#3b4149;--muted:#69717c;
 --rule:#c4cad1;--rule2:#e1e5e9;--fill:#eef0f3;--code:#f5f6f8;--focus:#16191d;
 --chrome:#2a2e34;--chrome-ink:#e9ecef;--chrome-muted:#9aa2ac;
 --crit:#8a1f7a;--high:#b3261e;--med:#cc9200;--low:#2a62c9;--info:#707c8c;--good:#2e7d4f;
 --bad-ink:#a8231c;--tlp-bg:#000000;--tlp-fg:#ffc000;--shadow:rgba(20,25,30,.18);
 --serif:"Charter","Bitstream Charter","Sitka Text","Cambria","Georgia",serif;
 --display:"bs-display","Bahnschrift","DIN Alternate","Arial Narrow",sans-serif;
 --sans:"Segoe UI Variable Text","Segoe UI",-apple-system,"SF Pro Text",system-ui,sans-serif;
 --mono:"Cascadia Mono","SF Mono",ui-monospace,Consolas,"Liberation Mono",monospace;
 color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
 --desk:#0a0c0f;--page:#15191f;--ink:#e3e7ec;--ink2:#bcc4ce;--muted:#8a94a1;
 --rule:#2e3540;--rule2:#222831;--fill:#1d222a;--code:#10141a;--focus:#e3e7ec;
 --chrome:#14171c;--chrome-ink:#e3e7ec;--chrome-muted:#8a94a1;
 --crit:#b357ad;--high:#ba3630;--med:#bf881e;--low:#3874cc;--info:#8b95a0;--good:#3f9a62;
 --bad-ink:#f0857a;--shadow:rgba(0,0,0,.6);color-scheme:dark}}
:root[data-theme="dark"]{
 --desk:#0a0c0f;--page:#15191f;--ink:#e3e7ec;--ink2:#bcc4ce;--muted:#8a94a1;
 --rule:#2e3540;--rule2:#222831;--fill:#1d222a;--code:#10141a;--focus:#e3e7ec;
 --chrome:#14171c;--chrome-ink:#e3e7ec;--chrome-muted:#8a94a1;
 --crit:#b357ad;--high:#ba3630;--med:#bf881e;--low:#3874cc;--info:#8b95a0;--good:#3f9a62;
 --bad-ink:#f0857a;--shadow:rgba(0,0,0,.6);color-scheme:dark}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:60px}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
body{margin:0;background:var(--desk);color:var(--ink);font:15.5px/1.62 var(--serif);-webkit-font-smoothing:antialiased}
a{color:inherit;text-decoration:underline;text-decoration-color:var(--rule);text-underline-offset:2px}
a:hover{text-decoration-color:var(--ink)}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.mono{font-family:var(--mono);font-size:.86em}
.num{font-variant-numeric:tabular-nums}
.muted{color:var(--muted)}
.strong{font-weight:600}
.bad{color:var(--bad-ink)}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}

/* viewer chrome */
.viewer{position:sticky;top:env(safe-area-inset-top,0px);z-index:5;display:flex;align-items:center;gap:22px;flex-wrap:wrap;
 background:var(--chrome);color:var(--chrome-ink);font:13px/1.2 var(--sans);
 padding-block:9px;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px))}
.v-title{display:flex;align-items:center;gap:8px;min-width:0;white-space:nowrap;overflow:hidden}
.v-mark{width:18px;height:18px;flex:none;margin-right:2px}
.v-sep{color:var(--chrome-muted)}
.v-grade,.v-conf{font-size:11.5px;padding:3px 6px;border:1px solid var(--chrome-muted);color:var(--chrome-ink);margin-left:6px}
.v-conf{border-style:dashed;color:var(--chrome-muted)}
.viewer .v-grade{color:var(--chrome-ink)}
.v-nav{display:flex;gap:16px}
.v-nav a{color:var(--chrome-muted);text-decoration:none}
.v-nav a:hover{color:var(--chrome-ink)}
.v-tools{margin-left:auto;display:flex;gap:6px}
.v-tools button{font:12.5px/1 var(--sans);color:var(--chrome-ink);background:transparent;border:1px solid var(--chrome-muted);padding:6px 10px;cursor:pointer}
.v-tools button:hover{border-color:var(--chrome-ink)}

/* desk & pages */
.desk{padding-block:34px 60px;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px));
 display:flex;flex-direction:column;align-items:center;gap:28px}
.page{width:100%;max-width:840px;background:var(--page);box-shadow:0 1px 3px var(--shadow),0 8px 24px -12px var(--shadow);
 display:flex;flex-direction:column}
.page-body{padding:34px 76px 46px;min-width:0}
.run{display:flex;justify-content:space-between;gap:16px;font:11.5px/1.3 var(--sans);color:var(--muted);padding:22px 76px 0}
.run-top{border-bottom:0}
.run-top span:last-child{font-family:var(--mono);font-size:11px}
.run-bottom{padding:12px 76px 22px;margin-top:auto;border-top:1px solid var(--rule2);margin-left:76px;margin-right:76px;padding-left:0;padding-right:0}
.run-tlp{font-weight:700;color:var(--ink)}

/* cover */
.cover{min-height:min(1180px,135vw)}
.cover-in{flex:1;display:flex;flex-direction:column;padding:64px 76px 56px}
.cover-top{display:flex;justify-content:space-between;align-items:center}
.brand{display:inline-flex;align-items:center;gap:11px}
.cover-mark{width:34px;height:34px;flex:none}
.wordmark{font:600 19px/1 var(--display);letter-spacing:.01em}
.tlp{font:700 11.5px/1 var(--sans);letter-spacing:.06em;background:var(--tlp-bg);color:var(--tlp-fg);padding:5px 8px;outline:1px solid var(--rule)}
.cover-title{margin-top:auto;padding-block:40px 56px}
.cover-kicker{font:600 12px/1 var(--sans);letter-spacing:.18em;text-transform:uppercase;color:var(--muted);margin:0 0 18px}
.cover h1{font:600 50px/1.04 var(--display);margin:0;max-width:12ch;text-wrap:balance;letter-spacing:-.01em}
.cover-target{font:500 21px/1.3 var(--mono);margin:22px 0 0;word-break:break-all}
.cover-meta{border-collapse:collapse;width:100%;font:13.5px/1.4 var(--sans);border-top:2px solid var(--ink)}
.cover-meta th,.cover-meta td{text-align:left;padding:8px 0;border-bottom:1px solid var(--rule2);vertical-align:top}
.cover-meta th{width:40%;font-weight:500;color:var(--muted)}
.cover-notice{font:12.5px/1.55 var(--sans);color:var(--muted);margin:26px 0 0;max-width:64ch}

/* headings */
h2{font:600 27px/1.15 var(--display);margin:6px 0 18px;text-wrap:balance;letter-spacing:-.005em}
h2.plain{font-size:21px;margin-top:4px}
h2.plain~h2.plain{margin-top:38px}
h3{font:600 18.5px/1.25 var(--display);margin:30px 0 10px;text-wrap:balance}
h4{font:600 15px/1.3 var(--display);margin:22px 0 6px;letter-spacing:.01em}
.sn{display:inline-block;min-width:1.45em;color:var(--muted);font-weight:500}
h3 .sn{min-width:2.2em}
.count{color:var(--muted);font-weight:500;font-size:.8em;margin-left:6px}
p{margin:0 0 12px;max-width:68ch}
ul{margin:0 0 12px;padding-left:20px;max-width:68ch}
li{margin-bottom:5px}
.none{color:var(--muted);font-style:italic}
.sect+.sect{margin-top:52px;padding-top:30px;border-top:1px solid var(--rule2)}
.grid.modules td:nth-child(2){color:var(--ink2)}

/* tables */
.scroll{overflow-x:auto;margin:6px 0 14px}
table.grid{width:100%;border-collapse:collapse;font:13.5px/1.45 var(--sans);margin:6px 0 14px}
.scroll table.grid{margin:0}
.grid th,.grid td{border:1px solid var(--rule);padding:7px 10px;text-align:left;vertical-align:top}
.grid td{overflow-wrap:anywhere}
.nw{white-space:nowrap}
.grid thead th{background:var(--fill);font-weight:600}
.grid.kv th,.grid.fields th{background:var(--fill);font-weight:600;width:24%}
.grid.fields{table-layout:fixed}
.grid.fields th{width:15%}
.grid.fields td{width:35%}
.grid .r{text-align:right}
.grid .c{text-align:center}
.grid tr.zero td{color:var(--muted)}
.grid tr.total td{font-weight:600;background:var(--fill)}
.grid .sub{font-size:12px;color:var(--muted);margin-top:2px}
.grid tr.dim td{color:var(--muted)}
.sw{display:inline-block;width:9px;height:9px;margin-right:8px;vertical-align:0;border-radius:1px}
.sv-crit{background:var(--crit)}.sv-high{background:var(--high)}.sv-med{background:var(--med)}.sv-low{background:var(--low)}.sv-info{background:var(--info)}
.chip{white-space:nowrap}

/* contents */
.toc{list-style:none;margin:0;padding:0;font:14px/1.4 var(--sans);max-width:none}
.toc li{margin:0}
.toc a{display:flex;align-items:baseline;gap:8px;padding:5px 0;text-decoration:none}
.toc a:hover .tt{text-decoration:underline}
.toc .tn{flex:none;min-width:2.4em;color:var(--muted)}
.toc .leader{flex:1;border-bottom:1px dotted var(--rule);transform:translateY(-4px);min-width:16px}
.toc .tr{flex:none;color:var(--muted);font-variant-numeric:tabular-nums}
.toc .l1{font-weight:600;margin-top:8px}
.toc .l1 .tn{color:var(--ink)}
.toc .l2{padding-left:2.4em}
.toc .l3{padding-left:2.4em;font-size:13px}
.toc .l3 .tn{min-width:7.6em;font-family:var(--mono);font-size:12px;color:var(--ink2)}

/* executive summary */
.exec{margin:2px 0 26px}
.exec-verdict{font:500 17px/1.5 var(--sans);color:var(--ink);margin:0 0 16px;padding:14px 18px;border-left:3px solid var(--focus);background:var(--fill)}
.exec-top{display:grid;grid-template-columns:auto 1fr;gap:30px;align-items:center;border:1px solid var(--rule);background:var(--fill);padding:20px 24px}
.exec-grade{display:flex;flex-direction:column;align-items:center;gap:8px;min-width:150px}
.gauge{width:118px;height:118px}
.g-track{fill:none;stroke:var(--rule);stroke-width:9}
.g-arc{fill:none;stroke-width:9;stroke-linecap:round}
.g-arc.g-good{stroke:var(--good)}.g-arc.g-med{stroke:var(--med)}.g-arc.g-high{stroke:var(--high)}.g-arc.g-crit{stroke:var(--crit)}
.g-ltr{font:600 42px/1 var(--display);text-anchor:middle;dominant-baseline:central}
.g-ltr.g-good{fill:var(--good)}.g-ltr.g-med{fill:var(--med)}.g-ltr.g-high{fill:var(--high)}.g-ltr.g-crit{fill:var(--crit)}
.g-sub{font:600 13px var(--mono);text-anchor:middle;fill:var(--muted)}
.exec-gmeta{display:flex;flex-direction:column;align-items:center;gap:3px;text-align:center}
.exec-gmeta b{font:600 15px var(--sans)}
.exec-sev{min-width:0}
.exec-sev-h{font:600 15px var(--sans);margin-bottom:11px}
.sevbar{display:flex;gap:2px;height:22px;border-radius:4px;overflow:hidden;background:var(--page)}
.seg{height:100%}
.seg:first-child{border-radius:4px 0 0 4px}.seg:last-child{border-radius:0 4px 4px 0}
.seg-none{background:var(--good);border-radius:4px}
.sevlegend{display:flex;flex-wrap:wrap;gap:8px 16px;margin-top:11px;font:13px var(--sans);color:var(--ink2)}
.sevlegend .lg{display:inline-flex;align-items:center;white-space:nowrap}
.exec-stats{display:grid;grid-template-columns:repeat(6,1fr);gap:1px;margin-top:14px;background:var(--rule);border:1px solid var(--rule)}
.stat{background:var(--page);padding:15px 10px;text-align:center}
.stat-n{font:600 26px/1 var(--display);color:var(--ink);font-variant-numeric:tabular-nums}
.stat-l{font:12px var(--sans);color:var(--muted);margin-top:5px}

/* results */
.results{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);gap:20px;align-items:start;margin:14px 0}
.results table.grid{margin:0}
.grade{display:inline-grid;place-items:center;width:30px;height:30px;font:600 20px/1 var(--display);border:2px solid currentColor;margin-right:9px;vertical-align:middle}
.g-good{color:var(--good)}.g-med{color:var(--med)}.g-high{color:var(--high)}.g-crit{color:var(--crit)}
.conf{font-weight:600}
.conf::before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:1px;background:var(--good)}
.conf-medium::before{background:var(--med)}
.conf-low::before{background:var(--high)}
.notice{font:14px/1.55 var(--sans);border:1px solid var(--bad-ink);background:var(--fill);padding:11px 14px;margin:14px 0;max-width:none}
.notice b{color:var(--bad-ink)}

/* findings */
.finding{margin-top:34px;padding-top:24px;border-top:1px solid var(--rule)}
.finding:first-of-type{border-top:0;padding-top:4px}
.f-title{margin-top:0}
.f-id{font-family:var(--mono);font-size:.82em;font-weight:700;margin-right:4px}
.fid{white-space:nowrap}
.f-sev{font-weight:500;color:var(--ink2)}
.listing{margin:8px 0 14px}
.listing pre{margin:0;padding:12px 14px;background:var(--code);border:1px solid var(--rule2);font:12.5px/1.6 var(--mono);
 overflow-x:auto;white-space:pre}
.listing figcaption,.caption{font:12.5px/1.5 var(--sans);color:var(--muted);margin-top:6px;font-style:italic;max-width:none}
.refs{font:12.5px/1.5 var(--sans);color:var(--muted);margin:10px 0 0;padding-left:22px;max-width:none}
.refs li{margin-bottom:3px;word-break:break-word}
.refs a{color:var(--muted)}
.matrix td.c,.matrix th.c{width:52px;padding-left:4px;padding-right:4px}
.mx{display:inline-block;font:600 11px/1 var(--sans);text-transform:uppercase}
.mx.miss,.mx.ok{width:12px;height:12px;vertical-align:-1px;border:1px solid var(--ink2)}
.mx.miss{background:var(--ink2)}
.mx.ok{border-color:var(--muted)}
.mx.weak{color:var(--bad-ink)}
.caption .mx{margin:0 2px}
.port{white-space:nowrap}
.methods{list-style:none;padding:0}
.methods li{padding-left:0}
.methods .mono{display:inline-block;min-width:13ch;font-weight:600}

/* appendix B: evidence */
.tools{display:flex;align-items:center;gap:10px;margin:4px 0 8px;flex-wrap:wrap;font:13px var(--sans)}
#q{flex:1;min-width:200px;font:14px/1.2 var(--sans);color:var(--ink);background:var(--page);border:1px solid var(--rule);padding:8px 10px}
#q:focus{border-color:var(--ink);outline:none}
.tools button{font:13px/1 var(--sans);color:var(--ink);background:var(--page);border:1px solid var(--rule);padding:8px 11px;cursor:pointer}
.tools button:hover{border-color:var(--ink)}
.cat{margin-top:20px}
.cat-h{font:600 14px/1.3 var(--display);margin:0;padding:6px 0;border-bottom:1px solid var(--ink);display:flex;gap:10px}
.cat-h .num{color:var(--muted);font-weight:500}
details.grp{border-bottom:1px solid var(--rule2);font-family:var(--sans)}
details.grp summary{cursor:pointer;list-style:none;display:flex;align-items:baseline;gap:10px;padding:7px 0;font-size:14px}
details.grp summary::-webkit-details-marker{display:none}
details.grp summary::before{content:"+";width:12px;color:var(--muted);font-family:var(--mono)}
details.grp[open] summary::before{content:"−"}
.glabel{color:var(--ink)}
.gtype{color:var(--muted);font-size:11.5px}
.gc{margin-left:auto;color:var(--ink2);font-variant-numeric:tabular-nums}
.rtable{width:100%;border-collapse:collapse;margin:0 0 10px}
.rtable td{font-size:12px;padding:4px 10px 4px 0;border-top:1px solid var(--rule2);word-break:break-word;vertical-align:top}
.rtable td.mod{color:var(--muted);white-space:nowrap;width:1%;padding-right:18px}
tr.hide,details.hide{display:none}
.st-ok{color:var(--good)}.st-err{color:var(--bad-ink)}.st-skip{color:var(--muted)}
.end-mark{text-align:center;font:600 12px/1 var(--sans);letter-spacing:.2em;text-transform:uppercase;color:var(--muted);margin-top:40px;max-width:none}

@media (max-width:720px){
 body{font-size:15px}
 .desk{padding:0;gap:10px}
 .page{box-shadow:none}
 .page-body{padding:22px max(16px,env(safe-area-inset-left,0px)) 28px}
 .run{padding:14px max(16px,env(safe-area-inset-left,0px)) 0}
 .run-bottom{margin:0 max(16px,env(safe-area-inset-left,0px));padding:10px 0 16px}
 .run-top span:first-child,.run-bottom span:last-child{display:none}
 .cover{min-height:auto}
 .cover-in{padding:32px max(16px,env(safe-area-inset-left,0px)) 30px}
 .cover h1{font-size:36px}
 .cover-title{padding-block:56px 36px}
 .v-nav{display:none}
 .results{grid-template-columns:1fr}
 .exec-top{grid-template-columns:1fr;gap:18px;justify-items:center}
 .exec-sev{width:100%}
 .exec-stats{grid-template-columns:repeat(3,1fr)}
 .grid.fields tr{display:grid;grid-template-columns:minmax(80px,auto) 1fr}
 .grid.fields th,.grid.fields td{width:auto}
 .toc .l3 .tn{min-width:0}
 .toc .l3 a{flex-wrap:wrap}
 .gtype{display:none}
 .matrix{min-width:560px}
 .modules{min-width:520px}
 h2{font-size:23px}
}
@media print{
 :root,:root[data-theme="dark"]{--desk:#fff;--page:#fff;--ink:#000;--ink2:#222;--muted:#555;--rule:#999;--rule2:#ccc;--fill:#eee;--code:#f4f4f4;
  --crit:#8a1f7a;--high:#b3261e;--med:#cc9200;--low:#2a62c9;--info:#707c8c;--good:#2e7d4f;--bad-ink:#a8231c;color-scheme:light}
 body{font-size:10.5pt;background:#fff}
 .viewer,.tools,.run{display:none}
 .desk{padding:0;gap:0;display:block}
 .page{box-shadow:none;max-width:none;break-before:page}
 .page:first-child{break-before:auto}
 .page-body,.cover-in{padding:0}
 .cover{min-height:250mm}
 .finding,.listing,tr,.results,.exec-top,.exec-stats{break-inside:avoid}
 h2,h3,h4{break-after:avoid}
 a{text-decoration:none}
}
"#;

const JS: &str = r#"<script>
(function(){
 var root=document.documentElement, tb=document.getElementById('theme');
 function current(){return root.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')}
 function label(){tb.textContent=current()==='dark'?'Light':'Dark'}
 try{var saved=localStorage.getItem('bs-report-theme');if(saved)root.setAttribute('data-theme',saved)}catch(e){}
 label();
 tb.addEventListener('click',function(){var t=current()==='dark'?'light':'dark';root.setAttribute('data-theme',t);
  try{localStorage.setItem('bs-report-theme',t)}catch(e){};label()});
 matchMedia('(prefers-color-scheme: dark)').addEventListener('change',label);
 document.getElementById('print').addEventListener('click',function(){window.print()});

 var groups=[].slice.call(document.querySelectorAll('details.grp'));
 var ob=document.getElementById('openall');
 if(ob){ob.addEventListener('click',function(){var open=ob.textContent==='Expand all';
  groups.forEach(function(d){if(!d.classList.contains('hide'))d.open=open});ob.textContent=open?'Collapse all':'Expand all'})}
 var q=document.getElementById('q'), qn=document.getElementById('qn');
 if(q){q.addEventListener('input',function(){
  var t=q.value.trim().toLowerCase(), hits=0;
  groups.forEach(function(d){var any=0;
   [].forEach.call(d.querySelectorAll('tr'),function(r){var m=!t||r.textContent.toLowerCase().indexOf(t)>-1;
    r.classList.toggle('hide',!m);if(m)any++});
   d.classList.toggle('hide',!!t&&!any);if(t){d.open=any>0;hits+=any}});
  qn.textContent=t?hits+(hits===1?' match':' matches'):'';
 })}
 addEventListener('beforeprint',function(){groups.forEach(function(d){d.dataset.was=d.open?'1':'';d.open=true})});
 addEventListener('afterprint',function(){groups.forEach(function(d){d.open=!!d.dataset.was})});
})();
</script>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidence::{Confidence, Level};
    use spiderfootplus_core::ModuleHealth;

    fn ev(id: u128, ty: &str, data: &str, module: &str, src: Option<u128>) -> Event {
        Event {
            id: Uuid::from_u128(id),
            scan_id: Uuid::nil(),
            event_type: ty.into(),
            data: data.into(),
            module: module.into(),
            source_id: src.map(Uuid::from_u128),
            confidence: 100,
            visibility: 100,
            risk: 0,
            generated: chrono::Utc::now(),
            hash: String::new(),
            on_target: true,
        }
    }

    pub(crate) fn fixture() -> (Report, Vec<Event>, HashMap<String, RuleInfo>) {
        let events = vec![
            ev(1, "ROOT", "example.com", "spiderfootplus", None),
            ev(2, "INTERNET_NAME", "example.com", "spiderfootplus", Some(1)),
            ev(3, "IP_ADDRESS", "192.0.2.10", "dns_resolve", Some(2)),
            ev(
                4,
                "LINKED_URL_INTERNAL",
                "https://example.com/",
                "http_probe",
                Some(2),
            ),
            ev(5, "HTTP_CODE", "200", "http_probe", Some(4)),
            ev(6, "WEBSERVER_BANNER", "nginx", "http_probe", Some(4)),
            ev(
                7,
                "SECURITY_HEADER_MISSING",
                "Content-Security-Policy missing",
                "security_headers",
                Some(4),
            ),
            ev(
                8,
                "SECURITY_HEADER_MISSING",
                "X-Frame-Options missing <b>",
                "security_headers",
                Some(4),
            ),
            ev(
                9,
                "TCP_PORT_OPEN",
                "192.0.2.10:443 (https)",
                "port_scan",
                Some(3),
            ),
            ev(
                10,
                "SSL_CERTIFICATE_ISSUER",
                "C=US, O=Let's Encrypt, CN=R3",
                "tls_cert",
                Some(2),
            ),
            ev(
                11,
                "INTERNET_NAME_UNRESOLVED",
                "old.example.com",
                "dns_resolve",
                Some(2),
            ),
        ];
        let findings = vec![Correlation {
            id: Uuid::nil(),
            scan_id: Uuid::nil(),
            rule_id: "weak_security_headers".into(),
            rule_name: "hdrs".into(),
            risk: "MEDIUM".into(),
            title: "Multiple security headers missing: example.com/<script>alert(1)</script>"
                .into(),
            event_ids: vec![Uuid::from_u128(7), Uuid::from_u128(8)],
        }];
        let mut counts = BTreeMap::new();
        counts.insert("INTERNET_NAME".to_string(), 1);
        counts.insert("IP_ADDRESS".to_string(), 1);
        counts.insert("TCP_PORT_OPEN".to_string(), 1);
        let rep = Report {
            target: "example.com".into(),
            kind: "domain".into(),
            status: "FINISHED".into(),
            created: "2026-10-17T06:04:49Z".into(),
            duration: Some("1m 2s".into()),
            total_events: events.len() as i64,
            counts,
            findings,
            health: vec![ModuleHealth {
                module: "http_probe".into(),
                events: 3,
                errors: 1,
                skipped: false,
                ..Default::default()
            }],
            hostnames: vec![],
            open_ports: vec![],
            emails: vec![],
            software: vec![],
            networks: vec![],
            modules: vec!["http_probe".into(), "crtsh".into(), "whois".into()],
            confidence: Some(Confidence {
                level: Level::Low,
                reasons: vec!["http_probe failed (timeout)".into()],
            }),
            scope: spiderfootplus_core::Scope {
                skip: vec!["hub.example.com".into()],
                only: vec![],
            },
            not_scanned: (
                vec!["hub.example.com".into(), "a.hub.example.com".into()],
                2,
            ),
        };
        let mut rules = HashMap::new();
        rules.insert(
            "weak_security_headers".to_string(),
            RuleInfo {
                name: "Multiple security headers missing".into(),
                description: "A web host is missing several headers. More text.".into(),
            },
        );
        (rep, events, rules)
    }

    #[test]
    fn renders_a_complete_escaped_document() {
        let (rep, events, rules) = fixture();
        let html = render(
            &rep,
            &events,
            &rules,
            Uuid::nil(),
            &Engagement {
                code: "EXA".into(),
                number: 1,
            },
        );
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.ends_with("</html>"));
        assert!(html.contains("Content-Security-Policy"));
        // Scope rows: what was excluded and what was left alone.
        assert!(
            html.contains("<th>Excluded</th><td><span class=\"mono\">hub.example.com</span></td>")
        );
        assert!(html.contains("<th>Not scanned</th><td>2 out of scope: "));
        assert!(!html.contains("<th>Limited to</th>"));
        // Grouped issue with an ID, its evidence and a recommendation.
        assert!(html.contains("id=\"EXA-01-001\""));
        assert!(html.contains("Content-Security-Policy missing"));
        assert!(html.contains("<h4>Recommendation</h4>"));
        assert!(html.contains("Steps to reproduce"));
        assert!(html.contains("curl -sI https://example.com/"));
        // Everything user-controlled is escaped.
        assert!(html.contains("example.com/&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)"));
        assert!(html.contains("X-Frame-Options missing &lt;b&gt;"));
        assert!(!html.contains("<script>\""));
        // A failed module is called out in the summary.
        assert!(html.contains("Incomplete scan:"));
    }

    #[test]
    fn rolls_assets_up_per_host_from_lineage() {
        let (_, events, _) = fixture();
        let by_id: HashMap<Uuid, &Event> = events.iter().map(|e| (e.id, e)).collect();
        let a = collect_assets(&events, &by_id, "example.com");
        let html = assets_section(&a, "example.com", 5);
        // HTTP status and server attach to the host via the URL's lineage.
        assert!(html.contains("<span class=\"num\">200</span>"));
        assert!(html.contains("nginx"));
        // Header names collapse to their standard abbreviations.
        assert!(html.contains("CSP XFO"));
        // Ports attach to the IP, and the IP to its hostname.
        assert!(html.contains("<span class=\"port\">443/https</span>"));
        assert!(html.contains("Let's Encrypt (R3)"));
        assert!(html.contains("does not resolve"));
    }

    #[test]
    fn parses_ports_and_urls() {
        assert_eq!(
            parse_port("69.46.46.110:8443 (https)"),
            Some(("69.46.46.110".into(), 8443, "https".into()))
        );
        assert_eq!(
            host_of_url("https://Hub.Example.com:8443/a?b"),
            Some("hub.example.com".into())
        );
        assert_eq!(
            header_abbrev("Strict-Transport-Security max-age too low (1 < 2)"),
            "HSTS weak"
        );
    }

    /// A scan shaped like a real external footprint (hosts, lineage, ports,
    /// certificates, header gaps, findings) for visual checks of the layout.
    fn realistic() -> (Report, Vec<Event>, HashMap<String, RuleInfo>) {
        let mut evs: Vec<Event> = Vec::new();
        let mut next = 100u128;
        let mut push = |evs: &mut Vec<Event>, ty: &str, data: &str, m: &str, src: Option<u128>| {
            next += 1;
            evs.push(ev(next, ty, data, m, src));
            next
        };
        let root = push(&mut evs, "ROOT", "osintverse.com", "spiderfootplus", None);
        let apex = push(
            &mut evs,
            "INTERNET_NAME",
            "osintverse.com",
            "spiderfootplus",
            Some(root),
        );
        let dom = push(
            &mut evs,
            "DOMAIN_NAME",
            "osintverse.com",
            "dns_resolve",
            Some(apex),
        );
        let mut ids: HashMap<&str, Vec<u128>> = HashMap::new();
        // (host, addresses, (HTTP code, server, page title))
        type HostSpec<'a> = (&'a str, &'a [&'a str], Option<(&'a str, &'a str, &'a str)>);
        let hosts: &[HostSpec] = &[
            (
                "osintverse.com",
                &["69.46.46.110", "69.46.46.116"],
                Some((
                    "200",
                    "railway-hikari",
                    "OSINTverse — OSINT Investigation Platform",
                )),
            ),
            (
                "apiv1.osintverse.com",
                &["104.16.24.120", "104.16.23.120"],
                Some(("404", "railway-hikari", "")),
            ),
            (
                "www.osintverse.com",
                &["104.21.1.199", "172.67.129.226"],
                Some((
                    "200",
                    "railway-hikari",
                    "OSINTverse — OSINT Investigation Platform",
                )),
            ),
            (
                "hub.osintverse.com",
                &["172.66.169.73", "104.20.19.245"],
                Some(("200", "cloudflare", "OSINTverse Hub")),
            ),
            (
                "helpdesk.osintverse.com",
                &["3.173.182.75"],
                Some(("403", "cloudflare", "CNAME Cross-User Banned | Cloudflare")),
            ),
            (
                "elink70c.hub.osintverse.com",
                &["3.173.182.90"],
                Some(("404", "cloudflare", "404 Not Found")),
            ),
            (
                "links.login.osintverse.com",
                &["18.66.41.110", "18.66.41.79"],
                Some(("400", "CloudFront", "")),
            ),
            (
                "links.news.osintverse.com",
                &["18.66.41.72", "18.66.41.53"],
                Some(("400", "CloudFront", "")),
            ),
            (
                "r.osintverse.com",
                &["3.173.182.113", "3.173.182.38"],
                Some(("404", "cloudflare", "")),
            ),
            ("dashboard.osintverse.com", &[], None),
            ("links.notifications.osintverse.com", &[], None),
        ];
        let tls: HashMap<&str, (&str, &str)> = [
            (
                "osintverse.com",
                ("C=US, O=Let's Encrypt, CN=YR2", "2027-01-10T17:32:36+00:00"),
            ),
            (
                "apiv1.osintverse.com",
                ("C=US, O=Let's Encrypt, CN=YE2", "2026-11-16T07:07:03+00:00"),
            ),
            (
                "www.osintverse.com",
                (
                    "C=US, O=Google Trust Services, CN=WE1",
                    "2027-01-11T12:14:00+00:00",
                ),
            ),
            (
                "hub.osintverse.com",
                ("C=US, O=Let's Encrypt, CN=YE2", "2027-01-13T10:37:52+00:00"),
            ),
            (
                "elink70c.hub.osintverse.com",
                ("C=US, O=Let's Encrypt, CN=YE2", "2027-01-13T10:37:52+00:00"),
            ),
            (
                "links.login.osintverse.com",
                (
                    "C=US, O=Amazon, CN=Amazon ECDSA 256 M01",
                    "2027-02-02T00:00:00+00:00",
                ),
            ),
            (
                "links.news.osintverse.com",
                (
                    "C=US, O=Amazon, CN=Amazon ECDSA 256 M01",
                    "2027-02-02T00:00:00+00:00",
                ),
            ),
            (
                "r.osintverse.com",
                (
                    "C=US, O=Google Trust Services, CN=WE1",
                    "2026-12-13T14:10:00+00:00",
                ),
            ),
        ]
        .into_iter()
        .collect();
        let headers = [
            "Strict-Transport-Security missing",
            "Content-Security-Policy missing",
            "X-Content-Type-Options missing",
            "X-Frame-Options missing (and no CSP frame-ancestors)",
            "Referrer-Policy missing",
            "Permissions-Policy missing",
        ];
        let mut admin = 0;
        let mut helpdesk_code = 0;
        let mut expiring = 0;
        for (h, ips, web) in hosts {
            let hid = if *h == "osintverse.com" {
                apex
            } else {
                push(&mut evs, "INTERNET_NAME", h, "crtsh", Some(apex))
            };
            if ips.is_empty() {
                push(
                    &mut evs,
                    "INTERNET_NAME_UNRESOLVED",
                    h,
                    "dns_resolve",
                    Some(hid),
                );
                continue;
            }
            for ip in *ips {
                let ipid = push(&mut evs, "IP_ADDRESS", ip, "dns_resolve", Some(hid));
                let cf = ip.starts_with("104.") || ip.starts_with("172.");
                let ports: &[(&str, &str)] = if cf {
                    &[
                        ("80", "http"),
                        ("443", "https"),
                        ("8080", "http"),
                        ("8443", "https"),
                    ]
                } else {
                    &[("80", "http"), ("443", "https")]
                };
                for (p, s) in ports {
                    push(
                        &mut evs,
                        "TCP_PORT_OPEN",
                        &format!("{ip}:{p} ({s})"),
                        "port_scan",
                        Some(ipid),
                    );
                }
            }
            if let Some((iss, exp)) = tls.get(h) {
                push(
                    &mut evs,
                    "SSL_CERTIFICATE_ISSUED",
                    &format!("CN={h}"),
                    "tls_cert",
                    Some(hid),
                );
                push(
                    &mut evs,
                    "SSL_CERTIFICATE_ISSUER",
                    iss,
                    "tls_cert",
                    Some(hid),
                );
                push(
                    &mut evs,
                    "SSL_CERTIFICATE_RAW",
                    &format!("subject: CN={h} issuer: {iss} not_after: {exp}"),
                    "tls_cert",
                    Some(hid),
                );
                if *h == "apiv1.osintverse.com" {
                    expiring = push(
                        &mut evs,
                        "SSL_CERTIFICATE_EXPIRING",
                        &format!("{h} expires in 30 days ({exp})"),
                        "tls_cert",
                        Some(hid),
                    );
                }
            }
            if let Some((code, server, title)) = web {
                let url = push(
                    &mut evs,
                    "LINKED_URL_INTERNAL",
                    &format!("https://{h}/"),
                    "http_probe",
                    Some(hid),
                );
                let c = push(&mut evs, "HTTP_CODE", code, "http_probe", Some(url));
                if *h == "helpdesk.osintverse.com" {
                    helpdesk_code = c;
                }
                push(
                    &mut evs,
                    "WEBSERVER_BANNER",
                    server,
                    "http_probe",
                    Some(url),
                );
                if !title.is_empty() {
                    push(
                        &mut evs,
                        "WEBSERVER_TECHNOLOGY",
                        &format!("title: {title}"),
                        "http_probe",
                        Some(url),
                    );
                }
                let n = if *h == "helpdesk.osintverse.com" {
                    4
                } else {
                    6
                };
                for hd in headers.iter().take(n) {
                    let id = push(
                        &mut evs,
                        "SECURITY_HEADER_MISSING",
                        hd,
                        "security_headers",
                        Some(url),
                    );
                    ids.entry(h).or_default().push(id);
                }
            }
        }
        for p in [
            "docs",
            "pricing",
            "integrations",
            "use-cases",
            "about",
            "login",
            "dashboard",
            "api",
            "careers",
            "privacy",
            "terms",
            "compare/shodan",
            "resources/books",
            "agents/recipes",
        ] {
            let id = push(
                &mut evs,
                "LINKED_URL_INTERNAL",
                &format!("https://osintverse.com/{p}"),
                "well_known",
                Some(apex),
            );
            let _ = id;
        }
        admin = push(
            &mut evs,
            "LINKED_URL_INTERNAL",
            "https://osintverse.com/admin",
            "well_known",
            Some(apex),
        )
        .max(admin);
        for i in 0..40 {
            push(
                &mut evs,
                "URL_STATIC_HISTORIC",
                &format!("https://osintverse.com/compare/tool-{i}"),
                "archive_urls",
                Some(apex),
            );
        }
        for i in 0..18 {
            push(
                &mut evs,
                "URL_JAVASCRIPT_HISTORIC",
                &format!("https://osintverse.com/_next/static/chunks/0{i:02}x7q.js"),
                "archive_urls",
                Some(apex),
            );
        }
        push(
            &mut evs,
            "WEB_ROBOTS",
            "User-agent: * Allow: / Sitemap: https://osintverse.com/sitemap.xml",
            "well_known",
            Some(apex),
        );
        push(
            &mut evs,
            "SECURITY_POLICY",
            "Contact: mailto:hi@osintverse.com Expires: 2027-10-14T00:00:00.000Z",
            "well_known",
            Some(apex),
        );
        push(
            &mut evs,
            "EMAILADDR",
            "hi@osintverse.com",
            "well_known",
            Some(apex),
        );
        push(
            &mut evs,
            "DNS_MX",
            "1 smtp.google.com.",
            "dns_records",
            Some(dom),
        );
        push(
            &mut evs,
            "PROVIDER_MAIL",
            "smtp.google.com",
            "dns_records",
            Some(dom),
        );
        push(
            &mut evs,
            "PROVIDER_DNS",
            "paris.ns.cloudflare.com",
            "dns_records",
            Some(dom),
        );
        push(
            &mut evs,
            "PROVIDER_DNS",
            "pedro.ns.cloudflare.com",
            "dns_records",
            Some(dom),
        );
        let spf = push(
            &mut evs,
            "SECURITY_HEADER_MISSING",
            "No SPF record",
            "dns_records",
            Some(dom),
        );
        push(&mut evs, "DNS_DMARC", "v=DMARC1; p=none; rua=mailto:76143972000e4c6ab409cb1e582ab311@dmarc-reports.cloudflare.net", "dns_records", Some(dom));
        let dm = push(
            &mut evs,
            "SECURITY_HEADER_MISSING",
            "DMARC policy is p=none (monitor only)",
            "dns_records",
            Some(dom),
        );
        push(
            &mut evs,
            "DOMAIN_REGISTRAR",
            "Cloudflare, Inc.",
            "whois",
            Some(dom),
        );
        let v1 = push(&mut evs, "VULNERABILITY_CVE_LOW", "[swagger-api-docs] API documentation / schema exposed at https://osintverse.com/openapi.json", "template_scan", Some(apex));
        let _ = v1;

        let corr = |rule: &str, risk: &str, title: &str, ev: Vec<u128>| Correlation {
            id: Uuid::nil(),
            scan_id: Uuid::nil(),
            rule_id: rule.into(),
            rule_name: String::new(),
            risk: risk.into(),
            title: title.into(),
            event_ids: ev.into_iter().map(Uuid::from_u128).collect(),
        };
        let mut findings = vec![corr(
            "email_spoofing_risk",
            "HIGH",
            "Email spoofing possible (weak SPF/DMARC): osintverse.com",
            vec![spf, dm],
        )];
        for (h, _, web) in hosts {
            if web.is_some() {
                findings.push(corr(
                    "weak_security_headers",
                    "MEDIUM",
                    &format!("Multiple security headers missing: {h}"),
                    ids.get(h).cloned().unwrap_or_default(),
                ));
            }
        }
        findings.push(corr("cert_expiring_soon", "MEDIUM", "TLS certificate expiring soon: apiv1.osintverse.com expires in 30 days (2026-11-16T07:07:03+00:00)", vec![expiring]));
        findings.push(corr(
            "admin_path_exposed",
            "LOW",
            "Administrative path exposed: https://osintverse.com/admin",
            vec![admin],
        ));
        findings.push(corr(
            "root_path_needs_auth",
            "INFO",
            "Base URL requires authentication: helpdesk.osintverse.com",
            vec![helpdesk_code],
        ));

        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        for e in &evs {
            *counts.entry(e.event_type.clone()).or_insert(0) += 1;
        }
        let mh = |m: &str, n: i64, err: i64| ModuleHealth {
            module: m.into(),
            events: n,
            errors: err,
            skipped: false,
            ..Default::default()
        };
        let rep = Report {
            target: "osintverse.com".into(),
            kind: "domain".into(),
            status: "FINISHED".into(),
            created: "2026-10-17T06:04:49Z".into(),
            duration: Some("3m 4s".into()),
            total_events: evs.len() as i64,
            counts,
            findings,
            health: vec![
                mh("archive_urls", 58, 0),
                mh("crtsh", 11, 0),
                mh("dns_records", 9, 0),
                mh("dns_resolve", 20, 0),
                mh("http_probe", 30, 0),
                mh("port_scan", 56, 0),
                mh("security_headers", 52, 0),
                mh("template_scan", 1, 0),
                mh("tls_cert", 25, 0),
                mh("well_known", 18, 0),
                mh("whois", 0, 1),
            ],
            hostnames: vec![],
            open_ports: vec![],
            emails: vec![],
            software: vec![],
            networks: vec![],
            modules: vec!["http_probe".into(), "crtsh".into(), "whois".into()],
            confidence: Some(Confidence {
                level: Level::Low,
                reasons: vec!["whois failed (RDAP returned HTTP 429)".into()],
            }),
            scope: Default::default(),
            not_scanned: Default::default(),
        };
        let rules = spiderfootplus_core::correlation::bundled_rules()
            .into_iter()
            .map(|r| {
                (
                    r.id.clone(),
                    RuleInfo {
                        name: r.meta.name,
                        description: r.meta.description,
                    },
                )
            })
            .collect();
        (rep, evs, rules)
    }

    // SPIDERFOOTPLUS_DUMP_HTML=/path renders a realistic scan for a visual check.
    #[test]
    fn dump_realistic_html() {
        let (rep, events, rules) = realistic();
        let html = render(
            &rep,
            &events,
            &rules,
            Uuid::from_u128(0x82674a71_f2c2_4354_86be_bb4cc09a8a3d),
            &Engagement {
                code: Engagement::code_for(&rep.target),
                number: 3,
            },
        );
        if let Ok(path) = std::env::var("SPIDERFOOTPLUS_DUMP_HTML") {
            std::fs::write(path, &html).unwrap();
        }
        // Grouping: nine per-host header findings collapse into one issue.
        assert!(html.contains("9 assets"));
        assert!(html.contains("id=\"OSI-03-001\""));
        assert!(html.contains("dig +short TXT _dmarc.osintverse.com"));
        assert!(html.contains("End of report"));
    }

    /// A clean scan collapses: no empty finding sections, numbers close up,
    /// and the whole report fits on five sheets.
    #[test]
    fn clean_scan_report_is_short() {
        let (mut rep, events, rules) = fixture();
        rep.findings.clear();
        rep.target = "shantisaathi.app".into();
        rep.confidence = Some(Confidence {
            level: Level::Medium,
            reasons: vec!["only 18 events were collected, so coverage is thin".into()],
        });
        let html = render(
            &rep,
            &events,
            &rules,
            Uuid::nil(),
            &Engagement {
                code: "SHA".into(),
                number: 2,
            },
        );
        if let Ok(path) = std::env::var("SPIDERFOOTPLUS_DUMP_CLEAN") {
            std::fs::write(path, &html).unwrap();
        }
        assert!(!html.contains("Identified vulnerabilities"));
        assert!(!html.contains("Miscellaneous issues"));
        assert!(html.contains("id=\"s-findings\""));
        // Findings is section 3, so Assets is 4 and Conclusions 5.
        assert!(html.contains("<span class=\"sn\">4</span>Assets"));
        assert!(html.contains("<span class=\"sn\">5</span>Conclusions"));
        assert_eq!(html.matches("<section class=\"page").count(), 5);
        // Modules that ran but found nothing are listed, not hidden.
        assert!(html.contains("No results"));
    }

    #[test]
    fn engagement_codes() {
        assert_eq!(Engagement::code_for("osintverse.com"), "OSI");
        assert_eq!(Engagement::code_for("www.shantisaathi.app"), "SHA");
        assert_eq!(Engagement::code_for("127.0.0.1"), "TGT");
        let e = Engagement {
            code: "OSI".into(),
            number: 3,
        };
        assert_eq!(e.reference(), "OSI-03");
    }
}
