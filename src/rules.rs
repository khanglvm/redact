use crate::ext_plugin::ExternalPluginSpec;
use crate::RedactError;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    #[default]
    Regex,
    Dictionary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoundaryMode {
    #[default]
    None,
    /// Must not be adjacent to any Unicode letter or digit.
    NotAlphaNum,
    /// Standalone numeric token: not preceded by digit or unescaped ASCII letter/underscore, not followed by word char.
    NumberStandalone,
    /// Must not be adjacent to any Unicode letter or combining mark.
    NotLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeywordSide {
    #[default]
    Before,
    After,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidatorKind {
    Luhn,
    Iban,
    VnCccd,
    HighEntropy,
    VnName,
}

/// Declarative detection rule. Built-in packs and user/community plugins use the exact same schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub category: String,
    #[serde(default)]
    pub kind: RuleKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Lower wins on overlap (0 = custom, 1 = secret/dictionary, 2 = PII pattern).
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub multiline: bool,
    /// Masks only this regex capture group, preserving surrounding syntax (e.g. `password=` or `Bearer `).
    #[serde(default)]
    pub capture_group: Option<usize>,
    #[serde(default)]
    pub boundary: BoundaryMode,
    /// Terms for `RuleKind::Dictionary`.
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "default_window")]
    pub window: usize,
    #[serde(default)]
    pub side: KeywordSide,
    #[serde(default)]
    pub not_near: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub validator: Option<ValidatorKind>,
    #[serde(default)]
    pub min_entropy: Option<f64>,
    /// Case-insensitive substring triggers for fast prefiltering. Empty means always run.
    #[serde(default)]
    pub triggers: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_priority() -> u8 {
    1
}
fn default_window() -> usize {
    48
}

impl RuleSpec {
    /// Creates a custom regex rule with highest priority (`0`).
    pub fn regex(
        id: impl Into<String>,
        category: impl Into<String>,
        pattern: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            category: category.into().to_ascii_uppercase(),
            kind: RuleKind::Regex,
            enabled: true,
            priority: 0,
            pattern: Some(pattern.into()),
            case_insensitive: false,
            multiline: false,
            capture_group: None,
            boundary: BoundaryMode::None,
            entries: Vec::new(),
            keywords: Vec::new(),
            window: default_window(),
            side: KeywordSide::Before,
            not_near: Vec::new(),
            exclude: Vec::new(),
            validator: None,
            min_entropy: None,
            triggers: Vec::new(),
        }
    }

    /// Creates a custom dictionary rule matching exact terms (case-insensitive by default).
    pub fn dictionary(
        id: impl Into<String>,
        category: impl Into<String>,
        entries: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            category: category.into().to_ascii_uppercase(),
            kind: RuleKind::Dictionary,
            enabled: true,
            priority: 0,
            pattern: None,
            case_insensitive: true,
            multiline: false,
            capture_group: None,
            boundary: BoundaryMode::NotAlphaNum,
            entries,
            keywords: Vec::new(),
            window: default_window(),
            side: KeywordSide::Before,
            not_near: Vec::new(),
            exclude: Vec::new(),
            validator: None,
            min_entropy: None,
            triggers: Vec::new(),
        }
    }

    pub fn with_capture_group(mut self, group: usize) -> Self {
        self.capture_group = Some(group);
        self
    }

    pub fn with_boundary(mut self, boundary: BoundaryMode) -> Self {
        self.boundary = boundary;
        self
    }

    pub fn with_keywords(mut self, keywords: Vec<String>, window: usize) -> Self {
        self.keywords = keywords;
        self.window = window;
        self
    }

    pub fn with_not_near(mut self, not_near: Vec<String>) -> Self {
        self.not_near = not_near;
        self
    }

    pub fn with_validator(mut self, validator: ValidatorKind) -> Self {
        self.validator = Some(validator);
        self
    }

    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }
}

/// Reusable pattern pack (plugin). Both built-in packs and third-party TOML/JSON packs share this schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSpec {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: Option<String>,
    /// Other pack IDs this pack depends on or extends.
    #[serde(default)]
    pub extends: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub disable_rules: Vec<String>,
    #[serde(default)]
    pub allow_values: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
}

impl PackSpec {
    pub fn new(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            version: None,
            extends: Vec::new(),
            rules: Vec::new(),
            disable_rules: Vec::new(),
            allow_values: Vec::new(),
            allow_patterns: Vec::new(),
        }
    }

    pub fn parse_auto(src: &str, ext_hint: Option<&str>) -> Result<Self, RedactError> {
        let is_json = matches!(ext_hint, Some("json")) || src.trim_start().starts_with('{');
        if is_json {
            serde_json::from_str(src).map_err(|e| RedactError::Config(e.to_string()))
        } else {
            toml::from_str(src).map_err(|e| RedactError::Config(e.to_string()))
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, RedactError> {
        let src = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|s| s.to_str());
        Self::parse_auto(&src, ext)
    }
}

/// Named preset combining packs, overrides, and allowlists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetSpec {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub disable_rules: Vec<String>,
    #[serde(default)]
    pub allow_values: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
}

/// Consumer configuration file (TOML or JSON) combining presets, built-in/external packs, and inline custom rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(default)]
    pub preset: Option<String>,
    /// Pack names (built-in or registered) or file paths to `.toml`/`.json` pack plugins.
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub disable_rules: Vec<String>,
    #[serde(default)]
    pub allow_values: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    /// Opt-in external detector plugins (for example local NER sidecars) invoked over JSON stdin/stdout.
    #[serde(default)]
    pub plugins: Vec<ExternalPluginSpec>,
    #[serde(default)]
    pub placeholder: Option<String>,
}

impl ConfigFile {
    pub fn parse_auto(src: &str, ext_hint: Option<&str>) -> Result<Self, RedactError> {
        let is_json = matches!(ext_hint, Some("json")) || src.trim_start().starts_with('{');
        if is_json {
            serde_json::from_str(src).map_err(|e| RedactError::Config(e.to_string()))
        } else {
            toml::from_str(src).map_err(|e| RedactError::Config(e.to_string()))
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, RedactError> {
        let src = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|s| s.to_str());
        Self::parse_auto(&src, ext)
    }
}
