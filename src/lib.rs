//! Fast, extendable Rust engine for masking sensitive content before AI agents or downstream tools see it.
//!
//! Built-in pattern sets are registered as reusable [`PackSpec`] plugins in [`Registry`], using the
//! exact same schema as consumer-provided packs and custom rules.
//!
//! ```rust
//! use redact_core::{Masker, RuleSpec};
//!
//! let masker = Masker::builder()
//!     .use_pack("secrets")?
//!     .use_pack("credentials")?
//!     .add_rule(RuleSpec::regex("emp-id", "EMPLOYEE_ID", r"\bEMP-\d{6}\b"))
//!     .allow_pattern(r"\bPROJ-\d+\b")
//!     .build()?;
//!
//! let out = masker.mask_str("PROJ-42 belongs to EMP-102938 with token ghp_1234567890abcdef1234567890abcdef1234");
//! assert!(out.text.contains("PROJ-42"));
//! assert!(out.text.contains("[REDACTED:EMPLOYEE_ID]"));
//! assert!(out.text.contains("[REDACTED:GITHUB_TOKEN]"));
//! # Ok::<(), redact_core::RedactError>(())
//! ```

pub mod engine;
pub mod error;
pub mod packs;
pub mod rules;
pub mod types;
pub mod validators;
#[cfg(feature = "vault")]
pub mod vault;

pub use engine::{Masker, MaskerBuilder, MemoryTokenStore};
pub use error::RedactError;
pub use packs::{Registry, builtin_registry};
pub use rules::{
    BoundaryMode, ConfigFile, KeywordSide, PackSpec, PresetSpec, RuleKind, RuleSpec, ValidatorKind,
};
pub use types::{
    Candidate, DetectorPlugin, JsonPolicy, MaskMode, MaskOutcome, MaskReport, MatchSpan, TokenStore,
};
#[cfg(feature = "vault")]
pub use vault::{SessionInfo, Vault};
