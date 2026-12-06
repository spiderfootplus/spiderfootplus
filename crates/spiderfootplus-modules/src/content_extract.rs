//! Reads the target's own pages for the facts they state about the
//! organisation behind them: phone numbers, company names, wallet addresses,
//! bank account numbers, private addresses left in markup and error messages
//! that leak how the site is built.
//!
//! Every pattern has a check beyond its shape (a checksum, a known prefix, a
//! required context), because a page is full of digit runs and hex strings
//! that only look like these things.
//!
//! Pages come from the scan's page cache, so a page another module already
//! fetched costs no request.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use sha2::{Digest, Sha256};
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

pub struct ContentExtract;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "content_extract",
        summary: "Facts stated on the target's pages: phone numbers, company names, Bitcoin and Ethereum addresses, IBANs, payment-card numbers, private IP addresses and leaked error messages",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["TARGET_WEB_CONTENT", "LINKED_URL_INTERNAL"],
        produced: ["PHONE_NUMBER", "COMPANY_NAME", "BITCOIN_ADDRESS", "ETHEREUM_ADDRESS", "IBAN_NUMBER", "CREDIT_CARD_NUMBER", "INTERNAL_IP_ADDRESS", "ERROR_MESSAGE"],
        options: [
            ("maxfetch", "80", "Stop fetching new pages to inspect after this many (cached pages are free)"),
            ("maxbytes", "1048576", "Only read the first this-many bytes of a page"),
            ("max_per_type", "50", "Most values of one kind to report in a scan")
        ],
        source: "The target's own web pages"
    }
});

/// What one page states. Sets, so a value repeated on a page is one finding.
#[derive(Debug, Default, PartialEq)]
pub struct Found {
    pub phones: BTreeSet<String>,
    pub companies: BTreeSet<String>,
    pub bitcoin: BTreeSet<String>,
    pub ethereum: BTreeSet<String>,
    pub ibans: BTreeSet<String>,
    pub cards: BTreeSet<String>,
    pub internal_ips: BTreeSet<String>,
    pub errors: BTreeSet<String>,
}

static TEL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)href=["']tel:([^"']{6,24})["']"#).unwrap());
static INTL_PHONE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|[\s>:(])(\+[1-9]\d{0,2}[ .\-]?(?:\(?\d{1,4}\)?[ .\-]?){2,5}\d{2,4})\b")
        .unwrap()
});
static COMPANY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b((?:[A-Z][A-Za-z0-9&'\-]{1,24},? ){1,4}(?:Inc\.?|LLC|L\.L\.C\.|Ltd\.?|Limited|GmbH|AG|S\.A\.|SAS|B\.V\.|Pty Ltd|PLC|plc|Corp\.?|Corporation|LLP|S\.r\.l\.|Oy|AB))(?:[\s,.<]|$)",
    )
    .unwrap()
});
static BTC: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b([13][1-9A-HJ-NP-Za-km-z]{25,34})\b").unwrap());
static ETH: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(0x[0-9a-fA-F]{40})\b").unwrap());
static IBAN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)\b").unwrap()
});
static CARD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|[^\d.\-])((?:\d[ \-]?){12,18}\d)(?:[^\d.\-]|$)").unwrap());
static PRIVATE_IP: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|[^\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})(?:[^\d.]|$)")
        .unwrap()
});
static TAGS: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<(script|style)\b.*?</(script|style)>").unwrap());

/// Error text that only a misconfigured server prints, and the stack it names.
const ERRORS: &[(&str, &str)] = &[
    (
        "PHP error",
        r"(?:Fatal error|Warning|Parse error)</b>:\s+.{5,160} on line <b>\d+",
    ),
    (
        "PHP error",
        r"PHP (?:Fatal error|Warning|Parse error):\s+.{5,160} on line \d+",
    ),
    (
        "MySQL error",
        r"You have an error in your SQL syntax[^<]{0,120}",
    ),
    ("MySQL error", r"mysqli?_[a-z_]+\(\)[^<]{0,80}"),
    (
        "PostgreSQL error",
        r"pg_(?:query|exec|connect)\(\)[^<]{0,80}",
    ),
    ("Oracle error", r"ORA-\d{5}:[^<]{0,120}"),
    (
        "SQL Server error",
        r"Unclosed quotation mark after the character string[^<]{0,80}",
    ),
    ("ODBC error", r"\[Microsoft\]\[ODBC[^<]{0,120}"),
    (
        "Java stack trace",
        r"(?:java|javax|org\.springframework)\.[\w.]+(?:Exception|Error)[^<]{0,120}\s+at [\w.$]+\(",
    ),
    ("Python traceback", r"Traceback \(most recent call last\):"),
    (".NET error", r"Server Error in '[^']{0,60}' Application"),
    (
        "Ruby on Rails error",
        r"(?:ActionController|ActiveRecord)::[A-Za-z]+(?:Error|NotFound)",
    ),
    (
        "Django debug page",
        r"You're seeing this error because you have <code>DEBUG = True</code>",
    ),
];
static ERROR_RE: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    ERRORS
        .iter()
        .map(|(name, re)| (*name, Regex::new(re).unwrap()))
        .collect()
});

/// The phone number in international form, digits only after the `+`, when
/// it has a plausible length.
fn normalise_phone(s: &str) -> Option<String> {
    let s = s.trim();
    let d: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    (s.starts_with('+') && (8..=15).contains(&d.len())).then(|| format!("+{d}"))
}

/// Base58Check: the last four bytes are a checksum of the rest.
fn btc_valid(addr: &str) -> bool {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 25];
    for c in addr.bytes() {
        let Some(mut carry) = ALPHABET.iter().position(|a| *a == c) else {
            return false;
        };
        for b in bytes.iter_mut().rev() {
            carry += 58 * usize::from(*b);
            *b = (carry % 256) as u8;
            carry /= 256;
        }
        if carry != 0 {
            return false;
        }
    }
    let check = Sha256::digest(Sha256::digest(&bytes[..21]));
    bytes[21..] == check[..4]
}

/// ISO 13616: move the first four characters to the end, read letters as
/// 10..35, and the number must be 1 modulo 97.
fn iban_valid(iban: &str) -> bool {
    let s: String = iban.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let (head, tail) = s.split_at(4);
    let mut rem: u32 = 0;
    for c in tail.chars().chain(head.chars()) {
        let v = match c {
            '0'..='9' => c as u32 - '0' as u32,
            'A'..='Z' => c as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

/// Luhn checksum, and a prefix and length an issuer actually uses.
fn card_valid(digits: &str) -> bool {
    let n = digits.len();
    let issuer = match digits.as_bytes() {
        [b'4', ..] => n == 13 || n == 16 || n == 19,
        [b'5', b'1'..=b'5', ..] | [b'2', b'2'..=b'7', ..] => n == 16,
        [b'3', b'4' | b'7', ..] => n == 15,
        [b'6', b'0' | b'5', ..] => n == 16,
        [b'3', b'5', ..] => n == 16,
        _ => false,
    };
    if !issuer || digits.bytes().all(|b| b == digits.as_bytes()[0]) {
        return false;
    }
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Everything a page states. `html` is the raw page; scripts and styles are
/// dropped first, since minified code is where the look-alikes live.
pub fn extract(html: &str) -> Found {
    let mut f = Found::default();
    // Server errors are looked for in the whole page: some are printed inside a script.
    for (name, re) in ERROR_RE.iter() {
        if let Some(m) = re.find(html) {
            let text: String = m.as_str().chars().take(200).collect();
            f.errors
                .insert(format!("{name}: {}", text.replace(['\n', '\r'], " ")));
        }
    }
    let text = TAGS.replace_all(html, " ");
    for c in TEL.captures_iter(&text) {
        if let Some(p) = normalise_phone(&c[1]) {
            f.phones.insert(p);
        }
    }
    for c in INTL_PHONE.captures_iter(&text) {
        if let Some(p) = normalise_phone(&c[1]) {
            f.phones.insert(p);
        }
    }
    for c in COMPANY.captures_iter(&text) {
        let name = c[1].trim().trim_end_matches(',').to_string();
        // "Copyright 2024 Acme Inc" style lead-ins are not part of the name.
        let name = name
            .trim_start_matches("Copyright ")
            .trim_start_matches("The ")
            .to_string();
        if name.split_whitespace().count() >= 2 && name.len() <= 80 {
            f.companies.insert(name);
        }
    }
    for c in BTC.captures_iter(&text) {
        if btc_valid(&c[1]) {
            f.bitcoin.insert(c[1].to_string());
        }
    }
    for c in ETH.captures_iter(&text) {
        // An address in mixed case carries a checksum; all one case is how
        // hashes and colours of the same length are written, so require context.
        let a = &c[1];
        let hex = &a[2..];
        let mixed = hex.chars().any(|ch| ch.is_ascii_uppercase())
            && hex.chars().any(|ch| ch.is_ascii_lowercase());
        if mixed {
            f.ethereum.insert(a.to_string());
        }
    }
    for c in IBAN.captures_iter(&text) {
        if iban_valid(&c[1]) {
            f.ibans
                .insert(c[1].chars().filter(|ch| !ch.is_whitespace()).collect());
        }
    }
    for c in CARD.captures_iter(&text) {
        let digits: String = c[1].chars().filter(|ch| ch.is_ascii_digit()).collect();
        if card_valid(&digits) {
            // Never store the full number: first six and last four identify it.
            f.cards.insert(format!(
                "{}******{}",
                &digits[..6],
                &digits[digits.len() - 4..]
            ));
        }
    }
    for c in PRIVATE_IP.captures_iter(&text) {
        if c[1].parse::<std::net::Ipv4Addr>().is_ok() {
            f.internal_ips.insert(c[1].to_string());
        }
    }
    f
}

fn is_page(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return false;
    };
    let p = u.path().to_ascii_lowercase();
    let last = p.rsplit('/').next().unwrap_or("");
    !last.contains('.')
        || [".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".txt"]
            .iter()
            .any(|e| p.ends_with(e))
}

impl ContentExtract {
    async fn report(&self, body: &str, ctx: &ModuleCtx, src: &Event) {
        let found = extract(body);
        let cap = ctx.opt_usize("max_per_type", 50);
        let sets: [(&'static str, &BTreeSet<String>); 8] = [
            ("PHONE_NUMBER", &found.phones),
            ("COMPANY_NAME", &found.companies),
            ("BITCOIN_ADDRESS", &found.bitcoin),
            ("ETHEREUM_ADDRESS", &found.ethereum),
            ("IBAN_NUMBER", &found.ibans),
            ("CREDIT_CARD_NUMBER", &found.cards),
            ("INTERNAL_IP_ADDRESS", &found.internal_ips),
            ("ERROR_MESSAGE", &found.errors),
        ];
        for (ty, values) in sets {
            for v in values {
                if ctx.first_in_capped(ty, v.as_str(), cap) {
                    ctx.emit(ty, v.clone(), src).await;
                }
            }
        }
    }
}

#[async_trait]
impl Module for ContentExtract {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);
        if event.event_type == "TARGET_WEB_CONTENT" {
            let body: String = event.data.chars().take(maxbytes).collect();
            self.report(&body, ctx, event).await;
            return Ok(());
        }
        let url = event.data.trim();
        if !is_page(url)
            || !ctx.url_in_scope(url)
            || !ctx.take_budget("fetch", ctx.opt_usize("maxfetch", 80))
        {
            return Ok(());
        }
        let resp = match ctx.http.get_cached(url).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        // Error pages are read too: that is where error messages are.
        let body: String = resp.body.chars().take(maxbytes).collect();
        self.report(&body, ctx, event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_a_page_states() {
        let html = r#"<html><body>
            <a href="tel:+44 20 7183 8750">Call us</a> or +1 (415) 555-0100.
            <p>&copy; 2026 Acme Widgets Ltd. All rights reserved.</p>
            <p>Donate: 1BoatSLRHtKNngkdXEeobR76b53LETtpyT or
               0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe</p>
            <p>IBAN GB82 WEST 1234 5698 7654 32</p>
            <p>Test card 4111 1111 1111 1111</p>
            <!-- upstream 10.20.30.40 -->
            <b>Warning</b>:  mysqli_connect(): Access denied in /var/www/db.php on line <b>12</b>
        </body></html>"#;
        let f = extract(html);
        assert!(f.phones.contains("+442071838750"));
        assert!(f.phones.contains("+14155550100"));
        assert!(
            f.companies.contains("Acme Widgets Ltd."),
            "{:?}",
            f.companies
        );
        assert!(f.bitcoin.contains("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"));
        assert!(f
            .ethereum
            .contains("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"));
        assert!(f.ibans.contains("GB82WEST12345698765432"));
        assert!(f.cards.contains("411111******1111"));
        assert!(f.internal_ips.contains("10.20.30.40"));
        assert!(f.errors.iter().any(|e| e.starts_with("PHP error")));
    }

    #[test]
    fn look_alikes_are_not_reported() {
        let html = r#"<html><head>
            <script>var h="1BoatSLRHtKNngkdXEeobR76b53LETtpyT", v="10.0.0.1";</script>
            <style>.a{color:#fff}</style></head><body>
            Order 4111 1111 1111 1112, ref 1234567890123456, version 1.10.2.3.
            Hash 0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae and
            1BoatSLRHtKNngkdXEeobR76b53LETtpyU. Phone 020 7183 8750.
            GB82 WEST 1234 5698 7654 33. Public 8.8.8.8, 172.32.0.1.
        </body></html>"#;
        assert_eq!(extract(html), Found::default());
    }

    #[test]
    fn checksums() {
        assert!(btc_valid("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"));
        assert!(btc_valid("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));
        assert!(!btc_valid("1BoatSLRHtKNngkdXEeobR76b53LETtpyU"));
        assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
        assert!(!iban_valid("DE89 3704 0044 0532 0130 01"));
        assert!(card_valid("378282246310005"));
        assert!(!card_valid("0000000000000000"));
        assert!(!card_valid("9111111111111111"));
    }
}
