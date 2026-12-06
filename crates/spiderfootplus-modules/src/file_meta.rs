//! What a document on the target's site says about how it was made. Office
//! files and PDFs carry properties their authors rarely look at: who wrote
//! them, with which software and version, and when. Those name people and
//! internal software that the site itself does not.
//!
//! Read here, without a document library:
//!
//! * PDF: the `/Info` entries and the XMP packet, when they are stored
//!   uncompressed (the usual case for the XMP packet).
//! * Word, Excel and PowerPoint (`.docx`, `.xlsx`, `.pptx`) and OpenDocument
//!   (`.odt`, `.ods`, `.odp`): the property files inside the zip.
//!
//! The older binary Office formats are listed as documents but not read.

use crate::module_meta;
use async_trait::async_trait;
use flate2::read::DeflateDecoder;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::io::Read;

pub struct FileMeta;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "file_meta",
        summary: "Read the properties of PDF and Office documents on the target's site: author, software and version, dates",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["INTERESTING_FILE"],
        produced: ["RAW_FILE_META_DATA", "SOFTWARE_USED", "HUMAN_NAME"],
        options: [
            ("max_files", "40", "Most documents to download in one scan"),
            ("names", "true", "Report a document's author as a person's name when it looks like one")
        ]
    }
});

/// Extensions that mark a link as a document rather than a page.
const DOCUMENTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "csv",
];

/// True when a URL path ends in a document's extension.
pub fn is_document(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or(path);
    last.rsplit_once('.')
        .is_some_and(|(_, ext)| DOCUMENTS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// The properties found in a document, as (name, value).
pub type Properties = Vec<(String, String)>;

fn push(out: &mut Properties, key: &str, value: &str) {
    let v = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if !v.is_empty() && v.len() <= 300 && !out.iter().any(|(k, _)| k == key) {
        out.push((key.to_string(), v));
    }
}

/// A PDF string object starting at `at`: `(text)` with escapes and nested
/// parentheses, or `<hex>`. UTF-16 strings (they start with a byte order
/// mark) are decoded.
fn pdf_string(b: &[u8], at: usize) -> Option<String> {
    let mut raw = Vec::new();
    match *b.get(at)? {
        b'(' => {
            let (mut depth, mut i) = (1, at + 1);
            while depth > 0 {
                let c = *b.get(i)?;
                match c {
                    b'\\' => {
                        i += 1;
                        match *b.get(i)? {
                            b'n' | b'r' | b't' => raw.push(b' '),
                            other => raw.push(other),
                        }
                    }
                    b'(' => {
                        depth += 1;
                        raw.push(c);
                    }
                    b')' => {
                        depth -= 1;
                        if depth > 0 {
                            raw.push(c);
                        }
                    }
                    _ => raw.push(c),
                }
                i += 1;
                if raw.len() > 600 {
                    return None;
                }
            }
        }
        b'<' if b.get(at + 1) != Some(&b'<') => {
            let end = b[at..].iter().take(1300).position(|c| *c == b'>')?;
            let hex: Vec<u8> = b[at + 1..at + end]
                .iter()
                .filter(|c| c.is_ascii_hexdigit())
                .copied()
                .collect();
            for pair in hex.chunks(2) {
                raw.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
            }
        }
        _ => return None,
    }
    Some(if raw.starts_with(&[0xfe, 0xff]) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        raw.iter().map(|c| *c as char).collect()
    })
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// The text of the first `<tag ...>text</tag>` in an XML document; markup
/// nested inside (an `rdf:li` list, say) is dropped.
fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = xml.find(&format!("<{tag}"))?;
    let start = open + xml[open..].find('>')? + 1;
    if xml[open..start].ends_with("/>") {
        return None;
    }
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    static MARKUP: Lazy<Regex> = Lazy::new(|| Regex::new(r"<[^>]*>").unwrap());
    let text = MARKUP.replace_all(&xml[start..end], " ");
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    Some(text.trim().to_string()).filter(|t| !t.is_empty())
}

/// Properties of a PDF.
pub fn pdf(bytes: &[u8]) -> Properties {
    let mut out = Properties::new();
    for key in [
        "Author",
        "Creator",
        "Producer",
        "Title",
        "CreationDate",
        "ModDate",
    ] {
        let name = format!("/{key}");
        let mut from = 0;
        while let Some(at) = find(bytes, name.as_bytes(), from) {
            from = at + name.len();
            let mut i = from;
            while bytes.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
                i += 1;
            }
            if let Some(v) = pdf_string(bytes, i) {
                push(&mut out, key, &v);
                break;
            }
        }
    }
    if let (Some(a), Some(z)) = (
        find(bytes, b"<x:xmpmeta", 0),
        find(bytes, b"</x:xmpmeta>", 0),
    ) {
        if a < z {
            let xmp = String::from_utf8_lossy(&bytes[a..z]);
            for (key, tag) in [
                ("Author", "dc:creator"),
                ("Creator", "xmp:CreatorTool"),
                ("Producer", "pdf:Producer"),
                ("Title", "dc:title"),
                ("CreationDate", "xmp:CreateDate"),
                ("ModDate", "xmp:ModifyDate"),
            ] {
                if let Some(v) = xml_text(&xmp, tag) {
                    push(&mut out, key, &v);
                }
            }
        }
    }
    out
}

/// One file of a zip archive, found by its local header, so a download that
/// was cut short still gives up the files that arrived whole.
fn zip_file(bytes: &[u8], name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(at) = find(bytes, b"PK\x03\x04", from) {
        from = at + 4;
        let h = bytes.get(at..at + 30)?;
        let method = u16::from_le_bytes([h[8], h[9]]);
        let name_len = u16::from_le_bytes([h[26], h[27]]) as usize;
        let extra = u16::from_le_bytes([h[28], h[29]]) as usize;
        if bytes.get(at + 30..at + 30 + name_len)? != name.as_bytes() {
            continue;
        }
        let data = bytes.get(at + 30 + name_len + extra..)?;
        let mut text = Vec::new();
        match method {
            0 => {
                let len = u32::from_le_bytes([h[22], h[23], h[24], h[25]]) as usize;
                text.extend_from_slice(data.get(..len)?);
            }
            8 => {
                // A deflate stream marks its own end. Property files are
                // small; anything larger is not one.
                DeflateDecoder::new(data)
                    .take(1 << 20)
                    .read_to_end(&mut text)
                    .ok()?;
            }
            _ => return None,
        }
        return Some(String::from_utf8_lossy(&text).into_owned());
    }
    None
}

/// Properties of a Word, Excel, PowerPoint or OpenDocument file.
pub fn office(bytes: &[u8]) -> Properties {
    let mut out = Properties::new();
    let files: [(&str, &[(&str, &str)]); 3] = [
        (
            "docProps/core.xml",
            &[
                ("Author", "dc:creator"),
                ("LastModifiedBy", "cp:lastModifiedBy"),
                ("Title", "dc:title"),
                ("CreationDate", "dcterms:created"),
                ("ModDate", "dcterms:modified"),
            ],
        ),
        (
            "docProps/app.xml",
            &[
                ("Application", "Application"),
                ("AppVersion", "AppVersion"),
                ("Company", "Company"),
            ],
        ),
        (
            "meta.xml",
            &[
                ("Author", "meta:initial-creator"),
                ("LastModifiedBy", "dc:creator"),
                ("Title", "dc:title"),
                ("Application", "meta:generator"),
                ("CreationDate", "meta:creation-date"),
                ("ModDate", "dc:date"),
            ],
        ),
    ];
    for (file, tags) in files {
        if let Some(xml) = zip_file(bytes, file) {
            for (key, tag) in tags {
                if let Some(v) = xml_text(&xml, tag) {
                    push(&mut out, key, &v);
                }
            }
        }
    }
    out
}

/// Properties of a document, by what its first bytes say it is.
pub fn properties(bytes: &[u8]) -> Properties {
    if bytes.starts_with(b"%PDF") {
        pdf(bytes)
    } else if bytes.starts_with(b"PK\x03\x04") {
        office(bytes)
    } else {
        Properties::new()
    }
}

/// The software a document was made with: the application with its version
/// when both are known, and a PDF's producer and creator.
pub fn software(p: &Properties) -> Vec<String> {
    let get = |k: &str| p.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let mut out = Vec::new();
    match (get("Application"), get("AppVersion")) {
        (Some(a), Some(v)) if !a.contains(v) => out.push(format!("{a} {v}")),
        (Some(a), _) => out.push(a.to_string()),
        _ => {}
    }
    for k in ["Producer", "Creator"] {
        if let Some(v) = get(k) {
            if !out.iter().any(|o| o == v) {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// An author field that reads as a person: two or three capitalised words.
/// "Administrator", "user" and a company's name are not people.
pub fn person(author: &str) -> Option<String> {
    static NAME: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"^\p{Lu}[\p{L}'-]+(?: \p{Lu}[\p{L}'.-]*){1,2}$").unwrap());
    let a = author.trim();
    let generic = [
        "microsoft",
        "office",
        "adobe",
        "windows",
        "user",
        "admin",
        "owner",
        "author",
        "unknown",
        " inc",
        " ltd",
        " llc",
        " gmbh",
        " corp",
        "team",
        "department",
    ];
    let lower = a.to_lowercase();
    (NAME.is_match(a) && !generic.iter().any(|g| lower.contains(g))).then(|| a.to_string())
}

#[async_trait]
impl Module for FileMeta {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let url = event.data.trim();
        let Ok(parsed) = url::Url::parse(url) else {
            return Ok(());
        };
        let on_target = parsed.host_str().is_some_and(|h| ctx.is_on_target_host(h));
        if !on_target
            || !ctx.url_in_scope(url)
            || !ctx.first_in_capped("file", url, ctx.opt_usize("max_files", 40))
        {
            return Ok(());
        }
        let Ok((200, bytes)) = ctx.http.get_bytes(url).await else {
            return Ok(());
        };
        let props = properties(&bytes);
        if props.is_empty() {
            return Ok(());
        }
        let text: Vec<String> = props.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        let meta = ctx.emit("RAW_FILE_META_DATA", text.join("\n"), event).await;
        for s in software(&props) {
            ctx.emit("SOFTWARE_USED", s, &meta).await;
        }
        if ctx.opt_bool("names") {
            for k in ["Author", "LastModifiedBy"] {
                let who = props.iter().find(|(key, _)| key == k);
                if let Some(name) = who.and_then(|(_, v)| person(v)) {
                    if ctx.first_in("name", name.to_lowercase()) {
                        ctx.emit("HUMAN_NAME", name, &meta).await;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn get<'a>(p: &'a Properties, k: &str) -> Option<&'a str> {
        p.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn knows_a_document_by_its_extension() {
        assert!(is_document("/files/Annual.Report.PDF"));
        assert!(is_document("/a/b.docx"));
        assert!(!is_document("/about"));
        assert!(!is_document("/pdf/"));
        assert!(!is_document("/app.js"));
    }

    #[test]
    fn reads_pdf_info_and_xmp() {
        let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Title (Plan \\(draft\\)) /Author <FEFF004A0061006E006500200044006F0065> \
            /Producer (Acme PDF 9.1) /CreationDate (D:20240102030405Z) /AuthorPos 3 >>\nendobj\n";
        let p = pdf(pdf_bytes);
        assert_eq!(get(&p, "Title"), Some("Plan (draft)"));
        assert_eq!(get(&p, "Author"), Some("Jane Doe"));
        assert_eq!(get(&p, "Producer"), Some("Acme PDF 9.1"));
        assert_eq!(get(&p, "CreationDate"), Some("D:20240102030405Z"));

        let xmp = b"%PDF-1.7\n<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF>\
            <dc:creator><rdf:Seq><rdf:li>Sam &amp; Co</rdf:li></rdf:Seq></dc:creator>\
            <xmp:CreatorTool>Writer 7.2</xmp:CreatorTool><pdf:Producer/></rdf:RDF></x:xmpmeta>";
        let p = pdf(xmp);
        assert_eq!(get(&p, "Author"), Some("Sam & Co"));
        assert_eq!(get(&p, "Creator"), Some("Writer 7.2"));
        assert_eq!(get(&p, "Producer"), None);
        assert!(properties(b"<html>not a document</html>").is_empty());
    }

    /// A zip holding one deflated file, with no central directory: what a
    /// download cut short looks like.
    fn zipped(name: &str, body: &str) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(body.as_bytes()).unwrap();
        let packed = enc.finish().unwrap();
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&[0; 12]);
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&packed);
        z
    }

    #[test]
    fn reads_office_properties_from_the_zip() {
        let mut doc = zipped(
            "docProps/app.xml",
            "<Properties><Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion><Company>Example Ltd</Company></Properties>",
        );
        doc.extend(zipped(
            "docProps/core.xml",
            "<cp:coreProperties><dc:creator>Maria Lopez</dc:creator><cp:lastModifiedBy>svc-build</cp:lastModifiedBy>\
             <dcterms:created xsi:type=\"dcterms:W3CDTF\">2024-05-06T07:08:09Z</dcterms:created></cp:coreProperties>",
        ));
        let p = properties(&doc);
        assert_eq!(get(&p, "Author"), Some("Maria Lopez"));
        assert_eq!(get(&p, "LastModifiedBy"), Some("svc-build"));
        assert_eq!(get(&p, "CreationDate"), Some("2024-05-06T07:08:09Z"));
        assert_eq!(software(&p), vec!["Microsoft Office Word 16.0000"]);
        assert_eq!(person("Maria Lopez").as_deref(), Some("Maria Lopez"));
    }

    #[test]
    fn an_author_is_a_person_only_when_it_reads_as_one() {
        assert_eq!(
            person("Jean-Luc Picard").as_deref(),
            Some("Jean-Luc Picard")
        );
        assert_eq!(person("Mary J. Blige").as_deref(), Some("Mary J. Blige"));
        for not in [
            "Administrator",
            "svc-build",
            "Example Ltd",
            "Microsoft Office User",
            "Marketing Team",
            "jsmith",
        ] {
            assert_eq!(person(not), None, "{not}");
        }
    }
}
