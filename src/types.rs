use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// How detected spans are replaced in output text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MaskMode {
    /// One-way stateless redaction (`[REDACTED:CATEGORY]`, or a custom template with `{category}`).
    #[default]
    Redact,
    /// One-way stateless redaction with a custom placeholder template containing `{category}`.
    RedactTemplate(String),
    /// Reversible deterministic tokenization (`[CATEGORY_1]`), backed by a `TokenStore`.
    Tokenize { session: String },
}

/// Raw match produced by any built-in rule or custom `DetectorPlugin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub start: usize,
    pub end: usize,
    pub category: String,
    pub rule_id: String,
    /// Lower value wins on overlapping matches (0 = custom/plugin, 1 = secret/dictionary, 2 = pattern).
    pub priority: u8,
}

/// A final non-overlapping span that was replaced in the text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchSpan {
    pub start: usize,
    pub end: usize,
    pub category: String,
    pub rule_id: String,
    pub priority: u8,
    pub replacement: String,
}

/// Structured summary of all masking performed on an input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskReport {
    pub total: usize,
    pub by_category: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<MatchSpan>,
}

impl MaskReport {
    pub fn is_clean(&self) -> bool {
        self.total == 0
    }

    pub fn merge(&mut self, other: MaskReport) {
        self.total += other.total;
        for (k, v) in other.by_category {
            *self.by_category.entry(k).or_insert(0) += v;
        }
        for (k, v) in other.by_rule {
            *self.by_rule.entry(k).or_insert(0) += v;
        }
    }

    /// Compact single-line notice suitable for stderr or structured metadata.
    pub fn summary_line(&self) -> Option<String> {
        if self.total == 0 {
            return None;
        }
        let parts: Vec<String> = self
            .by_category
            .iter()
            .map(|(cat, count)| format!("{count} {cat}"))
            .collect();
        Some(format!("[redacted: {}]", parts.join(", ")))
    }
}

/// Result of masking text. Clean inputs borrow the original `&str` with zero allocation.
#[derive(Debug, Clone)]
pub struct MaskOutcome<'a> {
    pub text: Cow<'a, str>,
    pub report: MaskReport,
}

/// Controls which JSON object keys are scanned or skipped during `mask_json`.
#[derive(Debug, Clone, Default)]
pub struct JsonPolicy {
    /// If non-empty, only string fields whose key matches an entry are scanned.
    pub include_fields: Vec<String>,
    /// String fields whose key matches an entry are skipped.
    pub exclude_fields: Vec<String>,
}

impl JsonPolicy {
    /// Skips common machine identifier keys (`id`, `url`, `timestamp`, `sha`, etc.) while scanning free-text fields.
    pub fn safe_defaults() -> Self {
        Self {
            include_fields: Vec::new(),
            exclude_fields: vec![
                "id".into(),
                "uuid".into(),
                "key".into(),
                "ref".into(),
                "url".into(),
                "href".into(),
                "created_at".into(),
                "updated_at".into(),
                "timestamp".into(),
                "sha".into(),
                "commit".into(),
                "hash".into(),
                "revision".into(),
                "status".into(),
                "type".into(),
                "kind".into(),
            ],
        }
    }

    pub fn should_scan_key(&self, key: &str) -> bool {
        if self.exclude_fields.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return false;
        }
        if self.include_fields.is_empty() {
            return true;
        }
        self.include_fields.iter().any(|k| k.eq_ignore_ascii_case(key))
    }
}

/// Programmatic detector plugin interface for Rust consumers that need custom logic beyond regex/dictionaries.
pub trait DetectorPlugin: Send + Sync {
    fn id(&self) -> &str;
    fn detect(&self, text: &str, out: &mut Vec<Candidate>);
}

/// Storage backend for reversible `tokenize` / `unmask`.
pub trait TokenStore {
    fn get_or_create(
        &mut self,
        session: &str,
        category: &str,
        value: &str,
    ) -> Result<String, crate::RedactError>;

    fn resolve(
        &self,
        session: &str,
        category: &str,
        number: u64,
    ) -> Result<Option<String>, crate::RedactError>;
}
