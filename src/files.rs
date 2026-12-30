use crate::error::RedactError;
use crate::types::{MaskOutcome, MaskReport};
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use regex::Regex;
use std::borrow::Cow;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Supported binary document formats handled in pure Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryDocKind {
    Docx,
    Xlsx,
    Pdf,
}

impl BinaryDocKind {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|s| s.to_str())?
            .to_ascii_lowercase()
            .as_str()
        {
            "docx" => Some(Self::Docx),
            "xlsx" => Some(Self::Xlsx),
            "pdf" => Some(Self::Pdf),
            _ => None,
        }
    }
}

/// Options for binary Office document masking/unmasking.
#[derive(Debug, Clone, Default)]
pub struct OfficeOptions {
    /// Remove author, last editor, company, manager, and comment author metadata.
    pub strip_metadata: bool,
}

/// Owned result returned by text transformation callbacks for binary documents.
/// `text: None` indicates the input was unchanged (zero heap allocation on clean text).
#[derive(Debug, Clone, Default)]
pub struct TransformResult {
    pub text: Option<String>,
    pub report: MaskReport,
}

impl<'a> From<MaskOutcome<'a>> for TransformResult {
    fn from(out: MaskOutcome<'a>) -> Self {
        match out.text {
            Cow::Borrowed(_) => Self {
                text: None,
                report: out.report,
            },
            Cow::Owned(s) => Self {
                text: Some(s),
                report: out.report,
            },
        }
    }
}

/// Transforms a DOCX archive in place, masking or restoring text across paragraphs (even when split
/// across multiple `<w:r>` runs), headers, footers, footnotes, endnotes, comments, hyperlink targets,
/// and document properties while preserving formatting.
pub fn transform_docx_bytes<F>(
    bytes: &[u8],
    opts: &OfficeOptions,
    mut transform: F,
) -> Result<(Vec<u8>, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    transform_zip(bytes, |name, data, report| {
        if is_docx_xml_part(name) {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (mut updated, rep) = transform_grouped_xml(
                &xml,
                b"p",
                &[b"t", b"delText", b"instrText"],
                &[],
                &mut transform,
            )?;
            report.merge(rep);
            if opts.strip_metadata {
                updated = strip_docx_part_authors(&updated);
            }
            return Ok(updated.into_bytes());
        }
        if name.starts_with("word/_rels/") && name.ends_with(".rels") {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (updated, rep) = transform_rel_targets(&xml, &mut transform)?;
            report.merge(rep);
            return Ok(updated.into_bytes());
        }
        if is_doc_prop(name) {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (mut updated, rep) = transform_xml_text_nodes(&xml, &mut transform)?;
            report.merge(rep);
            if opts.strip_metadata {
                updated = strip_doc_props_xml(&updated);
            }
            return Ok(updated.into_bytes());
        }
        if opts.strip_metadata && name == "word/people.xml" {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            return Ok(strip_people_xml(&xml).into_bytes());
        }
        Ok(data)
    })
}

/// Transforms an XLSX archive in place: shared strings, inline strings, matched numeric cells
/// (converted to `inlineStr`), cell comments, and document properties.
pub fn transform_xlsx_bytes<F>(
    bytes: &[u8],
    opts: &OfficeOptions,
    mut transform: F,
) -> Result<(Vec<u8>, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    transform_zip(bytes, |name, data, report| {
        if name == "xl/sharedStrings.xml" {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (updated, rep) =
                transform_grouped_xml(&xml, b"si", &[b"t"], &[b"rPh"], &mut transform)?;
            report.merge(rep);
            return Ok(updated.into_bytes());
        }
        if name.starts_with("xl/worksheets/") && name.ends_with(".xml") {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (updated, rep) = transform_xlsx_sheet(&xml, &mut transform)?;
            report.merge(rep);
            return Ok(updated.into_bytes());
        }
        if is_xlsx_comment_part(name) {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (mut updated, rep) =
                transform_grouped_xml(&xml, b"comment", &[b"t"], &[b"rPh"], &mut transform)?;
            report.merge(rep);
            if opts.strip_metadata {
                updated = strip_xlsx_comment_authors(&updated);
            }
            return Ok(updated.into_bytes());
        }
        if is_doc_prop(name) {
            let xml = String::from_utf8(data).map_err(|e| RedactError::Config(e.to_string()))?;
            let (mut updated, rep) = transform_xml_text_nodes(&xml, &mut transform)?;
            report.merge(rep);
            if opts.strip_metadata {
                updated = strip_doc_props_xml(&updated);
            }
            return Ok(updated.into_bytes());
        }
        Ok(data)
    })
}

/// Extracts text from a PDF in pure Rust (page-by-page) and applies `transform` to the extracted text.
/// Outputs Markdown/text rather than rewriting PDF streams so no hidden text layer can leak.
pub fn extract_and_mask_pdf_bytes<F>(
    bytes: &[u8],
    mut transform: F,
) -> Result<(String, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    let doc = lopdf::Document::load_mem(bytes)
        .map_err(|e| RedactError::Config(format!("failed to parse PDF: {e}")))?;
    let mut page_nums: Vec<u32> = doc.get_pages().keys().copied().collect();
    page_nums.sort_unstable();

    let mut pages = Vec::with_capacity(page_nums.len());
    for p in page_nums {
        let raw = doc.extract_text(&[p]).unwrap_or_default();
        pages.push(format!("--- Page {p} ---\n{}", raw.trim()));
    }
    let full = pages.join("\n\n");
    let res = transform(&full)?;
    let out = res.text.unwrap_or(full);
    Ok((out, res.report))
}

fn transform_zip<F>(bytes: &[u8], mut handle: F) -> Result<(Vec<u8>, MaskReport), RedactError>
where
    F: FnMut(&str, Vec<u8>, &mut MaskReport) -> Result<Vec<u8>, RedactError>,
{
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|e| RedactError::Config(format!("invalid ZIP/Office archive: {e}")))?;
    let mut out_buf = Cursor::new(Vec::with_capacity(bytes.len()));
    let mut writer = ZipWriter::new(&mut out_buf);
    let mut report = MaskReport::default();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| RedactError::Config(format!("zip entry error: {e}")))?;
        let name = entry.name().to_string();
        let options = SimpleFileOptions::default().compression_method(
            if entry.compression() == CompressionMethod::Stored {
                CompressionMethod::Stored
            } else {
                CompressionMethod::Deflated
            },
        );
        if entry.is_dir() {
            writer
                .add_directory(&name, options)
                .map_err(|e| RedactError::Config(e.to_string()))?;
            continue;
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut data)?;
        let final_bytes = handle(&name, data, &mut report)?;
        writer
            .start_file(&name, options)
            .map_err(|e| RedactError::Config(e.to_string()))?;
        writer.write_all(&final_bytes)?;
    }

    writer
        .finish()
        .map_err(|e| RedactError::Config(e.to_string()))?;
    Ok((out_buf.into_inner(), report))
}

fn is_docx_xml_part(name: &str) -> bool {
    if !name.starts_with("word/") || !name.ends_with(".xml") {
        return false;
    }
    let stem = &name["word/".len()..name.len() - 4];
    matches!(stem, "document" | "footnotes" | "endnotes" | "comments")
        || stem.starts_with("header")
        || stem.starts_with("footer")
}

fn is_xlsx_comment_part(name: &str) -> bool {
    (name.starts_with("xl/comments") || name.starts_with("xl/comments/")) && name.ends_with(".xml")
}

fn is_doc_prop(name: &str) -> bool {
    matches!(
        name,
        "docProps/core.xml" | "docProps/app.xml" | "docProps/custom.xml"
    )
}

fn local_name(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|&b| b == b':') {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    }
}

/// Parses XML into owned events, groups text elements inside `group_tag` (e.g. `<w:p>` or `<si>`),
/// runs `transform` on the joined group text so cross-run values are caught, and writes the replaced
/// text cleanly back into the first run of each group.
fn transform_grouped_xml<F>(
    xml: &str,
    group_tag: &[u8],
    text_tags: &[&[u8]],
    skip_tags: &[&[u8]],
    transform: &mut F,
) -> Result<(String, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut events: Vec<Event<'static>> = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => events.push(ev.into_owned()),
            Err(e) => return Err(RedactError::Config(format!("XML parse error: {e}"))),
        }
        buf.clear();
    }

    // Track groups: each group holds indices into `events` for (open_tag_idx, text_event_idx).
    let mut groups: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut group_stack: Vec<usize> = Vec::new();
    let mut skip_depth = 0usize;
    let mut cur_text_open: Option<usize> = None;

    for idx in 0..events.len() {
        match &events[idx] {
            Event::Start(e) => {
                let name = e.name();
                let ln = local_name(name.as_ref());
                if skip_tags.iter().any(|&s| s == ln) {
                    skip_depth += 1;
                    continue;
                }
                if skip_depth > 0 {
                    continue;
                }
                if ln == group_tag {
                    let gid = groups.len();
                    groups.push(Vec::new());
                    group_stack.push(gid);
                } else if !group_stack.is_empty() && text_tags.iter().any(|&t| t == ln) {
                    cur_text_open = Some(idx);
                }
            }
            Event::End(e) => {
                let name = e.name();
                let ln = local_name(name.as_ref());
                if skip_tags.iter().any(|&s| s == ln) {
                    skip_depth = skip_depth.saturating_sub(1);
                    continue;
                }
                if skip_depth > 0 {
                    continue;
                }
                if ln == group_tag {
                    group_stack.pop();
                } else if text_tags.iter().any(|&t| t == ln) {
                    cur_text_open = None;
                }
            }
            Event::Text(_) => {
                if skip_depth == 0
                    && let (Some(&gid), Some(open_idx)) = (group_stack.last(), cur_text_open)
                {
                    groups[gid].push((open_idx, idx));
                }
            }
            _ => {}
        }
    }

    let mut report = MaskReport::default();

    for group in groups {
        if group.is_empty() {
            continue;
        }
        let mut texts: Vec<String> = Vec::with_capacity(group.len());
        let mut joined = String::new();
        for &(_, tidx) in &group {
            let s = match &events[tidx] {
                Event::Text(t) => t
                    .unescape()
                    .map(Cow::into_owned)
                    .unwrap_or_else(|_| String::from_utf8_lossy(t.as_ref()).into_owned()),
                _ => String::new(),
            };
            joined.push_str(&s);
            texts.push(s);
        }
        if joined.is_empty() {
            continue;
        }
        let res = transform(&joined)?;
        report.merge(res.report);
        let Some(new_full) = res.text else {
            continue;
        };

        // Put the transformed string into the first text run and empty remaining runs in the group
        // when multi-run replacement occurred, ensuring xml:space="preserve" on the target element.
        if group.len() == 1 {
            let (open_idx, tidx) = group[0];
            events[tidx] = Event::Text(BytesText::new(&new_full).into_owned());
            ensure_xml_space_preserve(&mut events[open_idx]);
        } else {
            // Preserve unchanged prefix/suffix runs where possible, or place into the first run.
            let (first_open, first_tidx) = group[0];
            events[first_tidx] = Event::Text(BytesText::new(&new_full).into_owned());
            ensure_xml_space_preserve(&mut events[first_open]);
            for &(open_idx, tidx) in &group[1..] {
                events[tidx] = Event::Text(BytesText::new("").into_owned());
                ensure_xml_space_preserve(&mut events[open_idx]);
            }
        }
    }

    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(xml.len())));
    for ev in events {
        writer
            .write_event(ev)
            .map_err(|e| RedactError::Config(format!("XML write error: {e}")))?;
    }
    let out = String::from_utf8(writer.into_inner().into_inner())
        .map_err(|e| RedactError::Config(e.to_string()))?;
    Ok((out, report))
}

fn ensure_xml_space_preserve(ev: &mut Event<'static>) {
    if let Event::Start(start) = ev {
        let has_space = start
            .attributes()
            .flatten()
            .any(|a| a.key.as_ref() == b"xml:space");
        if !has_space {
            let mut owned = BytesStart::new(String::from_utf8_lossy(start.name().as_ref()).into_owned());
            for a in start.attributes().flatten() {
                owned.push_attribute(a);
            }
            owned.push_attribute(("xml:space", "preserve"));
            *start = owned.into_owned();
        }
    }
}

/// Transforms XLSX worksheet inline strings and matched numeric cells (converting numeric cells
/// that match a rule into `inlineStr` so tokens fit cleanly without corrupting spreadsheet types).
fn transform_xlsx_sheet<F>(
    xml: &str,
    transform: &mut F,
) -> Result<(String, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    let (after_inline, mut report) =
        transform_grouped_xml(xml, b"is", &[b"t"], &[b"rPh"], transform)?;

    // Also scan numeric cells without formulas: `<c r="B2" ...><v>903456789</v></c>`.
    static NUM_CELL_RE: OnceLock<Regex> = OnceLock::new();
    let re = NUM_CELL_RE.get_or_init(|| {
        Regex::new(r#"<c\b([^>]*)>\s*<v>([^<]+)</v>\s*</c>"#).expect("valid num cell regex")
    });

    let mut out = String::with_capacity(after_inline.len());
    let mut last = 0usize;
    for cap in re.captures_iter(&after_inline) {
        let full = cap.get(0).unwrap();
        let attrs = cap.get(1).unwrap().as_str();
        let val = cap.get(2).unwrap().as_str();

        // Skip shared string index cells (t="s"), booleans (t="b"), strings (t="str"), errors (t="e").
        let is_numeric = !attrs.contains("t=\"") || attrs.contains("t=\"n\"");
        if !is_numeric {
            continue;
        }
        let res = transform(val)?;
        report.merge(res.report);
        let Some(new_val) = res.text else {
            continue;
        };
        out.push_str(&after_inline[last..full.start()]);
        let cleaned_attrs = attrs.replace(" t=\"n\"", "").replace("t=\"n\"", "");
        let escaped = quick_xml::escape::escape(&new_val);
        out.push_str(&format!(
            "<c{cleaned_attrs} t=\"inlineStr\"><is><t xml:space=\"preserve\">{escaped}</t></is></c>"
        ));
        last = full.end();
    }
    if last == 0 {
        return Ok((after_inline, report));
    }
    out.push_str(&after_inline[last..]);
    Ok((out, report))
}

fn transform_rel_targets<F>(
    xml: &str,
    transform: &mut F,
) -> Result<(String, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"Target="([^"]*)""#).unwrap());
    let mut report = MaskReport::default();
    let mut out = String::with_capacity(xml.len());
    let mut last = 0usize;
    for cap in re.captures_iter(xml) {
        let m = cap.get(1).unwrap();
        let decoded = quick_xml::escape::unescape(m.as_str())
            .map(Cow::into_owned)
            .unwrap_or_else(|_| m.as_str().to_string());
        let res = transform(&decoded)?;
        report.merge(res.report);
        let Some(new_val) = res.text else {
            continue;
        };
        out.push_str(&xml[last..m.start()]);
        out.push_str(&quick_xml::escape::escape(&new_val));
        last = m.end();
    }
    if last == 0 {
        return Ok((xml.to_string(), report));
    }
    out.push_str(&xml[last..]);
    Ok((out, report))
}

fn transform_xml_text_nodes<F>(
    xml: &str,
    transform: &mut F,
) -> Result<(String, MaskReport), RedactError>
where
    F: FnMut(&str) -> Result<TransformResult, RedactError>,
{
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r">([^<]+)<").unwrap());
    let mut report = MaskReport::default();
    let mut out = String::with_capacity(xml.len());
    let mut last = 0usize;
    for cap in re.captures_iter(xml) {
        let m = cap.get(1).unwrap();
        let decoded = quick_xml::escape::unescape(m.as_str())
            .map(Cow::into_owned)
            .unwrap_or_else(|_| m.as_str().to_string());
        let res = transform(&decoded)?;
        report.merge(res.report);
        let Some(new_val) = res.text else {
            continue;
        };
        out.push_str(&xml[last..m.start()]);
        out.push_str(&quick_xml::escape::escape(&new_val));
        last = m.end();
    }
    if last == 0 {
        return Ok((xml.to_string(), report));
    }
    out.push_str(&xml[last..]);
    Ok((out, report))
}

fn strip_doc_props_xml(xml: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?s)<(dc:creator|cp:lastModifiedBy|Company|Manager)([^>]*)>.*?</(?:dc:creator|cp:lastModifiedBy|Company|Manager)>")
            .unwrap()
    });
    re.replace_all(xml, "<$1$2></$1>").into_owned()
}

fn strip_docx_part_authors(xml: &str) -> String {
    static RE_AUTHOR: OnceLock<Regex> = OnceLock::new();
    static RE_INIT: OnceLock<Regex> = OnceLock::new();
    let a = RE_AUTHOR
        .get_or_init(|| Regex::new(r#"w:author="[^"]*""#).unwrap())
        .replace_all(xml, r#"w:author="Redacted""#);
    RE_INIT
        .get_or_init(|| Regex::new(r#"w:initials="[^"]*""#).unwrap())
        .replace_all(&a, r#"w:initials="R""#)
        .into_owned()
}

fn strip_people_xml(xml: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"w15:author="[^"]*""#).unwrap())
        .replace_all(xml, r#"w15:author="Redacted""#)
        .into_owned()
}

fn strip_xlsx_comment_authors(xml: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<author>.*?</author>").unwrap())
        .replace_all(xml, "<author>Redacted</author>")
        .into_owned()
}
