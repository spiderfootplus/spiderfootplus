//! The template format.
//!
//! A template is a YAML file: an `id`, `info` (name, severity, tags), and one
//! or more `requests`. Each request sends HTTP to a set of `paths` relative
//! to the target base URL, then applies `matchers` (and optional
//! `extractors`) to the response. A template "fires" when its matchers pass.
//! Severity maps to VULNERABILITY_CVE_* / VULNERABILITY_GENERAL events.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub info: Info,
    #[serde(default, rename = "http", alias = "requests")]
    pub requests: Vec<Request>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Info {
    pub name: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reference: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    #[default]
    Info,
    Unknown,
}

impl Severity {
    /// Map to the event type carrying the finding.
    pub fn event_type(self) -> &'static str {
        match self {
            Severity::Critical => "VULNERABILITY_CVE_CRITICAL",
            Severity::High => "VULNERABILITY_CVE_HIGH",
            Severity::Medium => "VULNERABILITY_CVE_MEDIUM",
            Severity::Low => "VULNERABILITY_CVE_LOW",
            Severity::Info | Severity::Unknown => "VULNERABILITY_GENERAL",
        }
    }
    pub fn risk(self) -> u8 {
        match self {
            Severity::Critical => 100,
            Severity::High => 85,
            Severity::Medium => 60,
            Severity::Low => 35,
            Severity::Info | Severity::Unknown => 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    #[serde(default = "default_method")]
    pub method: String,
    /// Paths relative to the base URL. `{{BaseURL}}` is also allowed and
    /// replaced with the whole base; a leading `/` is treated as a path.
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    /// How matchers combine: "and" (all) or "or" (any). Default "or".
    #[serde(default = "default_condition", rename = "matchers-condition")]
    pub matchers_condition: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
    /// Stop after the first path that fires.
    #[serde(default, rename = "stop-at-first-match")]
    pub stop_at_first_match: bool,
    #[serde(default, rename = "redirects")]
    pub follow_redirects: bool,
}

fn default_method() -> String {
    "GET".into()
}
fn default_condition() -> String {
    "or".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Matcher {
    #[serde(rename = "type")]
    pub kind: MatcherKind,
    /// Where to match: "body" (default), "header", "status", "all" (raw).
    #[serde(default = "default_part")]
    pub part: String,
    #[serde(default)]
    pub words: Vec<String>,
    #[serde(default)]
    pub regex: Vec<String>,
    #[serde(default)]
    pub status: Vec<u16>,
    /// "and" / "or" across this matcher's own words/regex. Default "or".
    #[serde(default = "default_condition")]
    pub condition: String,
    /// Invert the result.
    #[serde(default)]
    pub negative: bool,
    #[serde(default)]
    pub case_insensitive: bool,
}

fn default_part() -> String {
    "body".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatcherKind {
    Word,
    Regex,
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extractor {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ExtractorKind,
    #[serde(default = "default_part")]
    pub part: String,
    #[serde(default)]
    pub regex: Vec<String>,
    /// Capture group index for regex extractors.
    #[serde(default, rename = "group")]
    pub group: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtractorKind {
    Regex,
}

pub fn parse(yaml: &str) -> Result<Template, String> {
    serde_yaml::from_str(yaml).map_err(|e| e.to_string())
}
