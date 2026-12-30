use redact_core::{
    Candidate, ConfigFile, DetectorPlugin, JsonPolicy, MaskMode, Masker, MemoryTokenStore,
    PackSpec, RuleSpec, Vault,
};
use serde_json::json;
use std::borrow::Cow;
use tempfile::TempDir;

#[test]
fn clean_input_borrows_with_zero_allocation() {
    let masker = Masker::preset("default").unwrap();
    let input = "Normal engineering log: build succeeded in 1.2s for PR #42.";
    let out = masker.mask_str(input);
    assert!(matches!(out.text, Cow::Borrowed(_)));
    assert!(out.report.is_clean());
}

#[test]
fn masks_secrets_and_credentials_while_preserving_labels_and_uuids() {
    let masker = Masker::preset("default").unwrap();
    let input = "\
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234
DATABASE_URL=postgres://admin:S3cr3tP4ss!@db.internal:5432/app
password: MyRealPassword99!
Cookie: session_id=abc123def456ghi789jkl012
request_id: 550e8400-e29b-41d4-a716-446655440000
note: please reset password before login and set API_KEY=YOUR_API_KEY_HERE
";
    let out = masker.mask_str(input);
    assert!(!out.text.contains("dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"));
    assert!(!out.text.contains("ghp_1234567890abcdef1234567890abcdef1234"));
    assert!(!out.text.contains("S3cr3tP4ss!"));
    assert!(!out.text.contains("MyRealPassword99!"));
    assert!(!out.text.contains("session_id=abc123def456ghi789jkl012"));

    // Labels and safe values stay intact
    assert!(out.text.contains("Authorization: Bearer [REDACTED:"));
    assert!(out.text.contains("postgres://admin:[REDACTED:DB_PASSWORD]@db.internal:5432/app"));
    assert!(out.text.contains("550e8400-e29b-41d4-a716-446655440000"));
    assert!(out.text.contains("reset password"));
    assert!(out.text.contains("YOUR_API_KEY_HERE"));
}

#[test]
fn regional_pii_packs_validate_checksums_and_context() {
    let masker = Masker::preset("pii").unwrap();
    let input = "\
Email: an.nguyen@example.com
Phone: 0903 456 789
CCCD: 079099000001
Invalid CCCD: 999999999999
Order: mã đơn 079099000001
Card: 4111 1111 1111 1111
Fake card: 4111 1111 1111 1112
IBAN: DE89 3704 0044 0532 0130 00
SSN: 123-45-6789
";
    let out = masker.mask_str(input);
    assert!(out.text.contains("Email: [REDACTED:EMAIL]"));
    assert!(out.text.contains("Phone: [REDACTED:PHONE]"));
    assert!(out.text.contains("CCCD: [REDACTED:NATIONAL_ID]"));
    assert!(out.text.contains("Invalid CCCD: 999999999999"));
    assert!(out.text.contains("Order: mã đơn 079099000001"));
    assert!(out.text.contains("Card: [REDACTED:CARD]"));
    assert!(out.text.contains("Fake card: 4111 1111 1111 1112"));
    assert!(out.text.contains("IBAN: [REDACTED:BANK_ACCOUNT]"));
    assert!(out.text.contains("SSN: [REDACTED:SSN]"));
}

#[test]
fn vn_names_pack_excludes_places_and_trims_non_name_suffix() {
    let masker = Masker::builder().use_pack("names-vn").unwrap().build().unwrap();
    let out = masker.mask_str("Ứng viên Phạm Minh Tú Senior tại Hà Nội nộp Hồ Sơ.");
    assert!(out.text.contains("Ứng viên [REDACTED:PERSON] Senior"));
    assert!(out.text.contains("Hà Nội"));
    assert!(out.text.contains("Hồ Sơ"));
}

#[test]
fn custom_toml_pack_extends_builtin_and_applies_allowlists() {
    let toml_pack = r#"
id = "acme-support"
description = "Custom support pack"
extends = ["secrets"]
allow_patterns = ['\bTICKET-\d+\b']
allow_values = ["support@acme.example"]

[[rules]]
id = "customer-code"
category = "CUSTOMER_ID"
pattern = '\bCUST-\d{6}\b'
priority = 0

[[rules]]
id = "internal-codenames"
category = "PROJECT"
kind = "dictionary"
entries = ["Project Apollo", "Apollo"]
priority = 0
"#;
    let pack = PackSpec::parse_auto(toml_pack, Some("toml")).unwrap();
    let masker = Masker::builder()
        .with_pack(pack)
        .use_pack("pii-contact")
        .unwrap()
        .build()
        .unwrap();

    let out = masker.mask_str(
        "TICKET-9921 for CUST-123456 on Project Apollo: contact support@acme.example or alice@client.org",
    );
    assert!(out.text.contains("TICKET-9921"));
    assert!(out.text.contains("[REDACTED:CUSTOMER_ID]"));
    assert!(out.text.contains("[REDACTED:PROJECT]"));
    assert!(out.text.contains("support@acme.example"));
    assert!(out.text.contains("[REDACTED:EMAIL]"));
}

struct PrefixPlugin;
impl DetectorPlugin for PrefixPlugin {
    fn id(&self) -> &str {
        "prefix-plugin"
    }
    fn detect(&self, text: &str, out: &mut Vec<Candidate>) {
        if let Some(pos) = text.find("SECRET_BLOB:") {
            let start = pos + "SECRET_BLOB:".len();
            let end = text[start..]
                .find(char::is_whitespace)
                .map(|i| start + i)
                .unwrap_or(text.len());
            out.push(Candidate {
                start,
                end,
                category: "BLOB".into(),
                rule_id: self.id().into(),
                priority: 0,
            });
        }
    }
}

#[test]
fn programmatic_detector_plugin_integrates_with_core_engine() {
    let masker = Masker::empty_builder()
        .add_plugin(PrefixPlugin)
        .mode(MaskMode::RedactTemplate("<{category}>".into()))
        .build()
        .unwrap();
    let out = masker.mask_str("payload SECRET_BLOB:abc987xyz done");
    assert_eq!(out.text, "payload SECRET_BLOB:<BLOB> done");
    assert_eq!(out.report.total, 1);
}

#[test]
fn mask_json_respects_field_policy_and_keeps_machine_ids() {
    let masker = Masker::builder()
        .use_preset("pii")
        .unwrap()
        .allow_pattern(r"\bPROJ-\d+\b")
        .build()
        .unwrap();

    let mut payload = json!({
        "id": "19:abc@thread.v2",
        "key": "PROJ-123",
        "url": "https://example.com/alice@example.com",
        "body": "Contact alice@example.com with token ghp_1234567890abcdef1234567890abcdef1234 on PROJ-123",
        "nested": {
            "comment": "Call 0903456789"
        }
    });

    let report = masker.mask_json(&mut payload, &JsonPolicy::safe_defaults());
    assert_eq!(payload["id"], "19:abc@thread.v2");
    assert_eq!(payload["key"], "PROJ-123");
    assert_eq!(payload["url"], "https://example.com/alice@example.com");
    assert_eq!(
        payload["body"],
        "Contact [REDACTED:EMAIL] with token [REDACTED:GITHUB_TOKEN] on PROJ-123"
    );
    assert_eq!(payload["nested"]["comment"], "Call [REDACTED:PHONE]");
    assert_eq!(report.total, 3);
}

#[test]
fn reversible_vault_encrypts_at_rest_and_restores_mangled_tokens() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("vault.db");
    let mut vault = Vault::open(&db_path).unwrap();

    let masker = Masker::preset("pii").unwrap();
    let secret_email = "confidential.person@private-corp.org";
    let secret_phone = "0903 456 789";
    let input = format!("Send to {secret_email} or {secret_phone}, CC {secret_email}");

    let masked = masker
        .mask_str_with_store(&input, "sess-1", &mut vault)
        .unwrap();
    assert_eq!(masked.text, "Send to [EMAIL_1] or [PHONE_1], CC [EMAIL_1]");

    // Verify raw plaintext does NOT appear anywhere in the SQLite file on disk.
    let db_bytes = std::fs::read(&db_path).unwrap();
    assert!(
        !db_bytes
            .windows(secret_email.len())
            .any(|w| w == secret_email.as_bytes()),
        "plaintext email must never exist unencrypted in vault.db"
    );

    // Tolerant restore handles markdown escapes, lowercase, leading zeros, and fullwidth brackets.
    let ai_reply = r"Replied to \[email\_001\] and 【PHONE 1】.";
    let restored = Masker::unmask_str(ai_reply, "sess-1", &vault).unwrap();
    assert_eq!(
        restored.text,
        format!("Replied to {secret_email} and {secret_phone}.")
    );
}

#[test]
fn memory_store_and_streaming_pem_redaction() {
    let masker = Masker::preset("secrets").unwrap();
    let pem = "header\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC\n-----END PRIVATE KEY-----\nfooter\n";
    let mut out_buf = Vec::new();
    let report = masker.mask_stream(pem.as_bytes(), &mut out_buf).unwrap();
    let out_str = String::from_utf8(out_buf).unwrap();
    assert_eq!(out_str, "header\n[REDACTED:PRIVATE_KEY]\nfooter\n");
    assert_eq!(report.total, 1);

    let mut mem = MemoryTokenStore::default();
    let tok = masker
        .mask_str_with_store("token ghp_1234567890abcdef1234567890abcdef1234", "s", &mut mem)
        .unwrap();
    assert_eq!(tok.text, "token [GITHUB_TOKEN_1]");
    let back = Masker::unmask_str(&tok.text, "s", &mem).unwrap();
    assert_eq!(back.text, "token ghp_1234567890abcdef1234567890abcdef1234");
}

#[test]
fn config_file_parses_toml_and_custom_rules() {
    let cfg = ConfigFile::parse_auto(
        r#"
preset = "secrets"
placeholder = "<MASKED:{category}>"

[[rules]]
id = "custom-id"
category = "INTERNAL_ID"
pattern = '\bINT-\d{5}\b'
"#,
        Some("toml"),
    )
    .unwrap();
    let masker = Masker::builder().apply_config(cfg).unwrap().build().unwrap();
    let out = masker.mask_str("Check INT-54321");
    assert_eq!(out.text, "Check <MASKED:INTERNAL_ID>");
}

#[test]
fn custom_rule_spec_helpers_work_cleanly() {
    let masker = Masker::empty_builder()
        .add_rule(RuleSpec::regex("acct", "ACCOUNT", r"\bACC-\d{4}\b"))
        .add_rule(RuleSpec::dictionary(
            "codenames",
            "CODENAME",
            vec!["Mercury".into()],
        ))
        .build()
        .unwrap();
    let out = masker.mask_str("ACC-4242 belongs to mercury");
    assert_eq!(out.text, "[REDACTED:ACCOUNT] belongs to [REDACTED:CODENAME]");
}

#[cfg(unix)]
#[test]
fn external_command_plugin_supports_bytes_and_unicode_char_offsets() {
    use redact_core::{ExternalCommandPlugin, ExternalPluginSpec};

    // "Gặp Nguyễn Văn A tại Hà Nội"
    // Char indices: "Nguyễn Văn A" starts at char 4 and ends at char 16.
    let text = "Gặp Nguyễn Văn A tại Hà Nội";
    let start_char = text[..text.find("Nguyễn Văn A").unwrap()].chars().count();
    let end_char = start_char + "Nguyễn Văn A".chars().count();

    let char_spec = ExternalPluginSpec {
        id: "mock-ner-chars".into(),
        command: "sh".into(),
        args: vec![
            "-c".into(),
            format!(
                r#"cat >/dev/null; printf '{{"spans":[{{"start":{start_char},"end":{end_char},"category":"PERSON","rule_id":"ner-person"}}]}}'"#
            ),
        ],
        priority: 1,
        offset_unit: "chars".into(),
    };

    let masker = Masker::empty_builder()
        .add_plugin(ExternalCommandPlugin::new(char_spec))
        .build()
        .unwrap();
    let out = masker.mask_str(text);
    assert_eq!(out.text, "Gặp [REDACTED:PERSON] tại Hà Nội");
    assert_eq!(out.report.total, 1);

    // Also test byte offsets and TOML [[plugins]] config parsing.
    let byte_start = text.find("Hà Nội").unwrap();
    let byte_end = byte_start + "Hà Nội".len();
    let cfg = ConfigFile::parse_auto(
        &format!(
            r#"
preset = "secrets"

[[plugins]]
id = "mock-ner-bytes"
command = "sh"
args = ["-c", 'cat >/dev/null; printf "{{\"spans\":[{{\"start\":{byte_start},\"end\":{byte_end},\"category\":\"LOCATION\"}}]}}"']
offset_unit = "bytes"
"#
        ),
        Some("toml"),
    )
    .unwrap();
    let masker_bytes = Masker::builder().apply_config(cfg).unwrap().build().unwrap();
    let out_bytes = masker_bytes.mask_str(text);
    assert_eq!(out_bytes.text, "Gặp Nguyễn Văn A tại [REDACTED:LOCATION]");
}

#[cfg(feature = "files")]
mod binary_doc_tests {
    use super::*;
    use redact_core::{
        OfficeOptions, extract_and_mask_pdf_bytes, transform_docx_bytes, transform_xlsx_bytes,
    };
    use std::io::{Cursor, Read, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    fn build_zip(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, body) in entries {
            writer.start_file(name, opts).unwrap();
            writer.write_all(body.as_bytes()).unwrap();
        }
        writer.finish().unwrap();
        buf.into_inner()
    }

    fn read_zip_entry(bytes: &[u8], name: &str) -> String {
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut file = archive.by_name(name).unwrap();
        let mut out = String::new();
        file.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn docx_masks_split_runs_strips_metadata_and_round_trips_tokenize() {
        let docx = build_zip(&[
            (
                "word/document.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Reach alice</w:t></w:r>
      <w:r><w:t>@example.com now</w:t></w:r>
    </w:p>
    <w:comment w:id="0" w:author="Alice Nguyen" w:initials="AN">
      <w:p><w:r><w:t>Token ghp_1234567890abcdef1234567890abcdef1234</w:t></w:r></w:p>
    </w:comment>
  </w:body>
</w:document>"#,
            ),
            (
                "word/_rels/document.xml.rels",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships><Relationship Id="rId1" Target="mailto:alice@example.com"/></Relationships>"#,
            ),
            (
                "docProps/core.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties><dc:creator>Alice Nguyen</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy></cp:coreProperties>"#,
            ),
        ]);

        let masker = Masker::preset("pii").unwrap();
        let (masked, report) = transform_docx_bytes(
            &docx,
            &OfficeOptions {
                strip_metadata: true,
            },
            |s| Ok(masker.mask_str(s).into()),
        )
        .unwrap();

        assert!(report.total >= 3);
        let doc_xml = read_zip_entry(&masked, "word/document.xml");
        assert!(doc_xml.contains("Reach [REDACTED:EMAIL] now"));
        assert!(doc_xml.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(!doc_xml.contains("alice@example.com"));
        assert!(!doc_xml.contains("Alice Nguyen"));
        assert!(doc_xml.contains(r#"w:author="Redacted""#));

        let rels_xml = read_zip_entry(&masked, "word/_rels/document.xml.rels");
        assert!(rels_xml.contains("mailto:[REDACTED:EMAIL]"));

        let core_xml = read_zip_entry(&masked, "docProps/core.xml");
        assert!(!core_xml.contains("Alice Nguyen"));
        assert!(!core_xml.contains("Bob"));

        // Reversible tokenize -> unmask round-trip
        let mut store = MemoryTokenStore::default();
        let (tok_docx, _) = transform_docx_bytes(&docx, &OfficeOptions::default(), |s| {
            Ok(masker.mask_str_with_store(s, "docx-sess", &mut store)?.into())
        })
        .unwrap();
        let tok_xml = read_zip_entry(&tok_docx, "word/document.xml");
        assert!(tok_xml.contains("Reach [EMAIL_1] now"));
        assert!(!tok_xml.contains("alice@example.com"));

        let (restored_docx, _) = transform_docx_bytes(&tok_docx, &OfficeOptions::default(), |s| {
            Ok(Masker::unmask_str(s, "docx-sess", &store)?.into())
        })
        .unwrap();
        let restored_xml = read_zip_entry(&restored_docx, "word/document.xml");
        assert!(restored_xml.contains("Reach alice@example.com now"));
    }

    #[test]
    fn xlsx_masks_shared_strings_numeric_cells_and_round_trips() {
        let xlsx = build_zip(&[
            (
                "xl/sharedStrings.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst><si><t>Email alice@example.com</t></si></sst>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet><sheetData><row r="2"><c r="B2"><v>079099000001</v></c><c r="C2"><v>42</v></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/comments1.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<comments><authors><author>Alice</author></authors><commentList><comment ref="B2"><text><t>Call 0903456789</t></text></comment></commentList></comments>"#,
            ),
        ]);

        let masker = Masker::preset("pii").unwrap();
        let (masked, report) = transform_xlsx_bytes(
            &xlsx,
            &OfficeOptions {
                strip_metadata: true,
            },
            |s| Ok(masker.mask_str(s).into()),
        )
        .unwrap();

        assert_eq!(report.total, 3);
        let shared = read_zip_entry(&masked, "xl/sharedStrings.xml");
        assert!(shared.contains("Email [REDACTED:EMAIL]"));
        assert!(!shared.contains("alice@example.com"));

        let sheet = read_zip_entry(&masked, "xl/worksheets/sheet1.xml");
        assert!(sheet.contains(r#"t="inlineStr""#));
        assert!(sheet.contains("[REDACTED:NATIONAL_ID]"));
        assert!(sheet.contains("<c r=\"C2\"><v>42</v></c>"));

        let comments = read_zip_entry(&masked, "xl/comments1.xml");
        assert!(comments.contains("Call [REDACTED:PHONE]"));
        assert!(comments.contains("<author>Redacted</author>"));

        // Reversible round-trip
        let mut store = MemoryTokenStore::default();
        let (tok_xlsx, _) = transform_xlsx_bytes(&xlsx, &OfficeOptions::default(), |s| {
            Ok(masker.mask_str_with_store(s, "xlsx-sess", &mut store)?.into())
        })
        .unwrap();
        let (restored_xlsx, _) = transform_xlsx_bytes(&tok_xlsx, &OfficeOptions::default(), |s| {
            Ok(Masker::unmask_str(s, "xlsx-sess", &store)?.into())
        })
        .unwrap();
        assert!(
            read_zip_entry(&restored_xlsx, "xl/sharedStrings.xml")
                .contains("Email alice@example.com")
        );
        assert!(
            read_zip_entry(&restored_xlsx, "xl/worksheets/sheet1.xml").contains("079099000001")
        );
    }

    #[test]
    fn pdf_extracts_and_masks_text_in_pure_rust() {
        use lopdf::{Dictionary, Document, Object, Stream, content::{Content, Operation}};

        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Font".to_vec())),
            ("Subtype", Object::Name(b"Type1".to_vec())),
            ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ]));
        let resources_id = doc.add_object(Dictionary::from_iter([(
            "Font",
            Object::Dictionary(Dictionary::from_iter([("F1", Object::Reference(font_id))])),
        )]));
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec![Object::Name(b"F1".to_vec()), Object::Integer(12)]),
                Operation::new("Td", vec![Object::Integer(72), Object::Integer(720)]),
                Operation::new(
                    "Tj",
                    vec![Object::string_literal(
                        "Contact alice@example.com token ghp_1234567890abcdef1234567890abcdef1234",
                    )],
                ),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
        let page_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            ("Contents", Object::Reference(content_id)),
            ("Resources", Object::Reference(resources_id)),
        ]));
        doc.objects.insert(
            pages_id,
            Object::Dictionary(Dictionary::from_iter([
                ("Type", Object::Name(b"Pages".to_vec())),
                ("Kids", Object::Array(vec![Object::Reference(page_id)])),
                ("Count", Object::Integer(1)),
            ])),
        );
        let catalog_id = doc.add_object(Dictionary::from_iter([
            ("Type", Object::Name(b"Catalog".to_vec())),
            ("Pages", Object::Reference(pages_id)),
        ]));
        doc.trailer.set("Root", catalog_id);

        let mut pdf_bytes = Vec::new();
        doc.save_to(&mut pdf_bytes).unwrap();

        let masker = Masker::preset("pii").unwrap();
        let (masked_text, report) =
            extract_and_mask_pdf_bytes(&pdf_bytes, |s| Ok(masker.mask_str(s).into())).unwrap();

        assert_eq!(report.total, 2);
        assert!(masked_text.contains("--- Page 1 ---"));
        assert!(masked_text.contains("[REDACTED:EMAIL]"));
        assert!(masked_text.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(!masked_text.contains("alice@example.com"));
        assert!(!masked_text.contains("ghp_1234567890abcdef1234567890abcdef1234"));
    }
}

#[cfg(all(feature = "ocr", target_os = "macos"))]
#[test]
fn macos_vision_ocr_extracts_and_masks_rendered_bmp() {
    use redact_core::ocr_image_file;

    // 5x7 crisp bitmap font for digits and '-' to render "123-45-6789" into a 24-bit BMP.
    fn glyph(ch: char) -> [u8; 7] {
        match ch {
            '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
            '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
            '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
            '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
            '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
            '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
            '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
            '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
            '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
            '-' => [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000],
            _ => [0; 7],
        }
    }

    let text = "123-45-6789";
    let scale = 8usize;
    let margin = 40usize;
    let char_adv = 7 * scale;
    let width = margin * 2 + text.len() * char_adv;
    let height = margin * 2 + 7 * scale;
    let row_stride = (width * 3 + 3) & !3;
    let pixel_bytes = row_stride * height;
    let file_size = 54 + pixel_bytes;

    let mut bmp = vec![255u8; file_size];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
    bmp[6..10].copy_from_slice(&0u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&(width as i32).to_le_bytes());
    bmp[22..26].copy_from_slice(&(height as i32).to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    bmp[30..34].copy_from_slice(&0u32.to_le_bytes());
    bmp[34..38].copy_from_slice(&(pixel_bytes as u32).to_le_bytes());
    bmp[38..54].fill(0);

    for (ci, ch) in text.chars().enumerate() {
        let rows = glyph(ch);
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5usize {
                if (bits >> (4 - rx)) & 1 == 1 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = margin + ci * char_adv + rx * scale + sx;
                            let py = margin + ry * scale + sy;
                            // BMP rows are stored bottom-up
                            let bmp_y = height - 1 - py;
                            let off = 54 + bmp_y * row_stride + px * 3;
                            bmp[off] = 0;
                            bmp[off + 1] = 0;
                            bmp[off + 2] = 0;
                        }
                    }
                }
            }
        }
    }

    let dir = TempDir::new().unwrap();
    let img_path = dir.path().join("ssn.bmp");
    std::fs::write(&img_path, bmp).unwrap();

    let extracted = ocr_image_file(&img_path).unwrap();
    let masker = Masker::preset("pii").unwrap();
    let out = masker.mask_str(&extracted);
    assert!(
        out.text.contains("[REDACTED:SSN]"),
        "expected Apple Vision to extract SSN; got extracted={extracted:?}, masked={:?}",
        out.text
    );
}
