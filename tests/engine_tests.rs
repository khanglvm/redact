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
