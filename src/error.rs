use thiserror::Error;

#[derive(Debug, Error)]
pub enum RedactError {
    #[error("unknown pack '{0}'")]
    UnknownPack(String),

    #[error("unknown preset '{0}'")]
    UnknownPreset(String),

    #[error("invalid regex in rule '{rule_id}': {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid allow pattern '{pattern}': {source}")]
    InvalidAllowPattern {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(feature = "vault")]
    #[error("vault error: {0}")]
    Vault(String),
}
