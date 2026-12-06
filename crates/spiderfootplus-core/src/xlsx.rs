//! A scan as an Excel workbook (`.xlsx`): a summary sheet, the findings and
//! the events. Written here, without a spreadsheet library: a workbook is a
//! zip of a few XML files, and `flate2` already does the compression.
//!
//! Every text cell is an inline string, never a formula, so data that starts
//! with `=` or `@` is shown and not run.

use crate::correlation::{grade, Correlation};
use crate::event::Event;
use crate::store::ScanRecord;
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use std::collections::HashMap;
use std::io::Write;

/// The media type of a workbook.
pub const CONTENT_TYPE: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

/// Excel's limit on the text of one cell.
const MAX_CELL: usize = 32_767;
/// Rows of events written to a sheet. Excel's limit is 1,048,576 rows.
const MAX_ROWS: usize = 1_000_000;

enum Cell<'a> {
    Text(&'a str),
    Owned(String),
    Number(i64),
}

/// Text as the content of an XML element. Characters XML does not allow
/// (most control characters, which a banner can hold) become U+FFFD.
fn text(out: &mut String, s: &str) {
    for c in s.chars().take(MAX_CELL) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => {}
            '\t' | '\n' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'.. => {
                out.push(c)
            }
            _ => out.push('\u{fffd}'),
        }
    }
}

struct Sheet {
    xml: String,
    rows: usize,
}

impl Sheet {
    /// A sheet with a bold, frozen header row and these column widths.
    fn new(header: &[(&str, u32)]) -> Self {
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
             <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
             <sheetViews><sheetView workbookViewId=\"0\">\
             <pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/>\
             </sheetView></sheetViews><cols>",
        );
        for (i, (_, width)) in header.iter().enumerate() {
            xml.push_str(&format!(
                "<col min=\"{0}\" max=\"{0}\" width=\"{width}\" customWidth=\"1\"/>",
                i + 1
            ));
        }
        xml.push_str("</cols><sheetData>");
        let mut sheet = Sheet { xml, rows: 0 };
        let cells: Vec<Cell> = header.iter().map(|(name, _)| Cell::Text(name)).collect();
        sheet.push(&cells, true);
        sheet
    }

    fn push(&mut self, cells: &[Cell], bold: bool) {
        self.rows += 1;
        let row = self.rows;
        self.xml.push_str(&format!("<row r=\"{row}\">"));
        for (i, cell) in cells.iter().enumerate() {
            // Sheets here have fewer than 27 columns.
            let col = (b'A' + i as u8) as char;
            let style = if bold { " s=\"1\"" } else { "" };
            match cell {
                Cell::Number(n) => {
                    self.xml
                        .push_str(&format!("<c r=\"{col}{row}\"{style}><v>{n}</v></c>"));
                }
                Cell::Text(_) | Cell::Owned(_) => {
                    let s = match cell {
                        Cell::Text(s) => s,
                        Cell::Owned(s) => s.as_str(),
                        Cell::Number(_) => "",
                    };
                    if s.is_empty() {
                        continue;
                    }
                    self.xml.push_str(&format!(
                        "<c r=\"{col}{row}\" t=\"inlineStr\"{style}><is><t xml:space=\"preserve\">"
                    ));
                    text(&mut self.xml, s);
                    self.xml.push_str("</t></is></c>");
                }
            }
        }
        self.xml.push_str("</row>");
    }

    fn finish(mut self) -> String {
        self.xml.push_str("</sheetData></worksheet>");
        self.xml
    }
}

/// A zip archive, built in memory.
#[derive(Default)]
struct Zip {
    out: Vec<u8>,
    directory: Vec<u8>,
    entries: u16,
}

impl Zip {
    fn add(&mut self, name: &str, data: &[u8]) -> anyhow::Result<()> {
        let mut crc = Crc::new();
        crc.update(data);
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data)?;
        let packed = enc.finish()?;
        let offset = u32::try_from(self.out.len())?;
        let (packed_len, len) = (u32::try_from(packed.len())?, u32::try_from(data.len())?);
        // Fields the local header and the directory entry share: version
        // needed 2.0, no flags, deflate, a fixed date (1980-01-01), then the
        // checksum, the sizes and the name's length.
        let mut common = Vec::with_capacity(26);
        for v in [20u16, 0, 8, 0, 0x21] {
            common.extend_from_slice(&v.to_le_bytes());
        }
        for v in [crc.sum(), packed_len, len] {
            common.extend_from_slice(&v.to_le_bytes());
        }
        common.extend_from_slice(&u16::try_from(name.len())?.to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes());

        self.out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        self.out.extend_from_slice(&common);
        self.out.extend_from_slice(name.as_bytes());
        self.out.extend_from_slice(&packed);

        self.directory
            .extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        self.directory.extend_from_slice(&20u16.to_le_bytes());
        self.directory.extend_from_slice(&common);
        // Comment length (2), disk number (2), internal (2) and external
        // (4) attributes.
        self.directory.extend_from_slice(&[0u8; 10]);
        self.directory.extend_from_slice(&offset.to_le_bytes());
        self.directory.extend_from_slice(name.as_bytes());
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("too many files for a zip"))?;
        Ok(())
    }

    fn finish(mut self) -> anyhow::Result<Vec<u8>> {
        let start = u32::try_from(self.out.len())?;
        let size = u32::try_from(self.directory.len())?;
        self.out.append(&mut self.directory);
        self.out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        self.out.extend_from_slice(&[0u8; 4]);
        self.out.extend_from_slice(&self.entries.to_le_bytes());
        self.out.extend_from_slice(&self.entries.to_le_bytes());
        self.out.extend_from_slice(&size.to_le_bytes());
        self.out.extend_from_slice(&start.to_le_bytes());
        self.out.extend_from_slice(&0u16.to_le_bytes());
        Ok(self.out)
    }
}

const SHEETS: [&str; 3] = ["Summary", "Findings", "Events"];

const STYLES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<fonts count=\"2\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font>\
<font><b/><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>\
<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill>\
<fill><patternFill patternType=\"gray125\"/></fill></fills>\
<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>\
<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>\
<cellXfs count=\"2\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>\
<xf numFmtId=\"0\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/></cellXfs>\
<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles>\
</styleSheet>";

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The scan as the bytes of an `.xlsx` file.
pub fn workbook(
    scan: &ScanRecord,
    events: &[Event],
    correlations: &[Correlation],
) -> anyhow::Result<Vec<u8>> {
    let by_id: HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    let marked = events.iter().filter(|e| e.false_positive).count();

    let mut summary = Sheet::new(&[("Scan", 24), ("", 60)]);
    let (letter, score) = grade(correlations);
    let when =
        |t: Option<chrono::DateTime<chrono::Utc>>| t.map(|t| t.to_rfc3339()).unwrap_or_default();
    let mut facts = vec![
        ("Name", scan.name.clone()),
        ("Target", scan.target.clone()),
        ("Target type", scan.target_kind.clone()),
        ("Status", scan.status.as_str().to_string()),
        ("Started", when(scan.started)),
        ("Ended", when(scan.ended)),
        ("Grade", format!("{letter} ({score:.0}/100)")),
        ("Findings", correlations.len().to_string()),
        ("Events", events.len().to_string()),
        ("Marked false positive", marked.to_string()),
        ("Modules", scan.modules.join(", ")),
        ("Scan id", scan.id.to_string()),
    ];
    if events.len() > MAX_ROWS {
        facts.push((
            "Note",
            format!(
                "The Events sheet holds the first {MAX_ROWS} events; export CSV or JSON for all of them."
            ),
        ));
    }
    for (k, v) in facts {
        summary.push(&[Cell::Text(k), Cell::Owned(v)], false);
    }

    let mut findings = Sheet::new(&[
        ("Risk", 10),
        ("Rule", 34),
        ("Finding", 70),
        ("Events", 9),
        ("Evidence", 80),
    ]);
    for c in correlations {
        let evidence: Vec<&str> = c
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id))
            .map(|e| e.data.as_str())
            .take(20)
            .collect();
        findings.push(
            &[
                Cell::Text(&c.risk),
                Cell::Text(&c.rule_id),
                Cell::Text(&c.title),
                Cell::Number(c.event_ids.len() as i64),
                Cell::Owned(evidence.join("\n")),
            ],
            false,
        );
    }

    let mut sheet = Sheet::new(&[
        ("Generated", 26),
        ("Type", 28),
        ("Data", 70),
        ("Module", 20),
        ("Source module", 20),
        ("Source data", 50),
        ("Confidence", 11),
        ("Visibility", 10),
        ("Risk", 6),
        ("On target", 10),
        ("False positive", 14),
    ]);
    for e in events.iter().take(MAX_ROWS) {
        let src = e.source_id.and_then(|s| by_id.get(&s));
        sheet.push(
            &[
                Cell::Owned(e.generated.to_rfc3339()),
                Cell::Text(&e.event_type),
                Cell::Text(&e.data),
                Cell::Text(&e.module),
                Cell::Text(src.map(|s| s.module.as_str()).unwrap_or("")),
                Cell::Text(src.map(|s| s.data.as_str()).unwrap_or("")),
                Cell::Number(e.confidence as i64),
                Cell::Number(e.visibility as i64),
                Cell::Number(e.risk as i64),
                Cell::Text(yes_no(e.on_target)),
                Cell::Text(yes_no(e.false_positive)),
            ],
            false,
        );
    }

    let mut types = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>",
    );
    let mut book = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>",
    );
    let mut rels = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (i, name) in SHEETS.iter().enumerate() {
        let n = i + 1;
        types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        ));
        book.push_str(&format!(
            "<sheet name=\"{name}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>"
        ));
        rels.push_str(&format!(
            "<Relationship Id=\"rId{n}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{n}.xml\"/>"
        ));
    }
    types.push_str("</Types>");
    book.push_str("</sheets></workbook>");
    rels.push_str(
        "<Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>",
    );

    let mut zip = Zip::default();
    zip.add("[Content_Types].xml", types.as_bytes())?;
    zip.add(
        "_rels/.rels",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
          <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
          <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
          </Relationships>",
    )?;
    zip.add("xl/workbook.xml", book.as_bytes())?;
    zip.add("xl/_rels/workbook.xml.rels", rels.as_bytes())?;
    zip.add("xl/styles.xml", STYLES.as_bytes())?;
    for (i, sheet) in [summary, findings, sheet].into_iter().enumerate() {
        zip.add(
            &format!("xl/worksheets/sheet{}.xml", i + 1),
            sheet.finish().as_bytes(),
        )?;
    }
    zip.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;
    use uuid::Uuid;

    /// The files of a zip, read back from its local headers.
    fn unzip(bytes: &[u8]) -> HashMap<String, String> {
        let u16_at = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]) as usize;
        let u32_at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        let mut files = HashMap::new();
        let mut at = 0;
        while u32_at(at) == 0x0403_4b50 {
            let (crc, packed, len) = (u32_at(at + 14), u32_at(at + 18), u32_at(at + 22));
            let name_len = u16_at(at + 26);
            let data = at + 30 + name_len;
            let name = String::from_utf8(bytes[at + 30..data].to_vec()).unwrap();
            let mut body = Vec::new();
            DeflateDecoder::new(&bytes[data..data + packed as usize])
                .read_to_end(&mut body)
                .unwrap();
            assert_eq!(body.len(), len as usize, "{name}");
            let mut sum = Crc::new();
            sum.update(&body);
            assert_eq!(sum.sum(), crc, "{name}");
            files.insert(name, String::from_utf8(body).unwrap());
            at = data + packed as usize;
        }
        // What follows the files is the directory: one 46-byte entry and a
        // name per file, each pointing back at that file's header.
        let end = bytes.len() - 22;
        let mut entry = at;
        let mut listed = 0;
        while entry < end {
            assert_eq!(u32_at(entry), 0x0201_4b50);
            let name_len = u16_at(entry + 28);
            let name = std::str::from_utf8(&bytes[entry + 46..entry + 46 + name_len]).unwrap();
            let local = u32_at(entry + 42) as usize;
            assert_eq!(u32_at(local), 0x0403_4b50, "{name}");
            assert_eq!(&bytes[local + 30..local + 30 + name_len], name.as_bytes());
            assert!(files.contains_key(name));
            entry += 46 + name_len;
            listed += 1;
        }
        assert_eq!(entry, end);
        assert_eq!(listed, files.len());
        assert_eq!(u32_at(end), 0x0605_4b50);
        assert_eq!(u16_at(end + 10), files.len());
        assert_eq!(u32_at(end + 16) as usize, at);
        assert_eq!(u32_at(end + 12) as usize, end - at);
        files
    }

    #[test]
    fn writes_a_workbook_that_reads_back() {
        let scan_id = Uuid::new_v4();
        let root = Event::root(scan_id, "example.com");
        let mut host = Event::new(
            scan_id,
            "INTERNET_NAME",
            "=cmd|' /C calc'!A0 <b>&\u{1}",
            "dns",
            Some(&root),
        );
        host.false_positive = true;
        let scan = ScanRecord {
            id: scan_id,
            name: "example".into(),
            target: "example.com".into(),
            target_kind: "domain".into(),
            status: crate::scan::ScanStatus::Finished,
            modules: vec!["dns".into()],
            created: chrono::Utc::now(),
            started: None,
            ended: None,
            event_count: 2,
        };
        let finding = Correlation {
            id: Uuid::new_v4(),
            scan_id,
            rule_id: "a_rule".into(),
            rule_name: "A rule".into(),
            risk: "HIGH".into(),
            title: "Something".into(),
            event_ids: vec![host.id],
        };
        let bytes = workbook(&scan, &[root, host], &[finding]).unwrap();
        let files = unzip(&bytes);
        assert_eq!(files.len(), 8);
        let events = &files["xl/worksheets/sheet3.xml"];
        // Text, escaped, and never a formula.
        assert!(events.contains(
            "t=\"inlineStr\"><is><t xml:space=\"preserve\">=cmd|' /C calc'!A0 &lt;b&gt;&amp;\u{fffd}</t>"
        ));
        assert!(!events.contains("<f>"));
        assert!(events.contains("<row r=\"3\">"));
        assert!(events.contains(">yes</t></is></c></row></sheetData>"));
        assert!(files["xl/worksheets/sheet2.xml"].contains(">a_rule<"));
        assert!(files["xl/worksheets/sheet1.xml"].contains(">example.com<"));
        assert!(files["xl/workbook.xml"].contains("<sheet name=\"Events\" sheetId=\"3\""));
    }
}
