use crate::types::{Candidate, DetectorPlugin};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::process::{Command, Stdio};

/// Declarative configuration for an opt-in external detector plugin (for example a local NER
/// sidecar such as `privacy-filter.cpp`, Presidio, spaCy, or a custom script).
///
/// Protocol over stdin/stdout JSON:
/// - Input:  `{"text":"..."}`
/// - Output: `{"spans":[{"start":0,"end":12,"category":"PERSON","rule_id":"ner","offset_unit":"bytes"|"chars"}]}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalPluginSpec {
    pub id: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Lower wins on overlap (default `1`).
    #[serde(default = "default_plugin_priority")]
    pub priority: u8,
    /// Offset unit returned by the plugin: `"bytes"` (default) or `"chars"` (Unicode scalar offsets).
    #[serde(default = "default_offset_unit")]
    pub offset_unit: String,
}

fn default_plugin_priority() -> u8 {
    1
}

fn default_offset_unit() -> String {
    "bytes".into()
}

#[derive(Deserialize)]
struct PluginOutput {
    #[serde(default)]
    spans: Vec<PluginSpan>,
}

#[derive(Deserialize)]
struct PluginSpan {
    start: usize,
    end: usize,
    category: String,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    priority: Option<u8>,
    #[serde(default)]
    offset_unit: Option<String>,
}

/// `DetectorPlugin` that delegates to an opt-in external command (local NER/ML model or custom detector).
/// Zero overhead unless explicitly added to a `Masker`.
pub struct ExternalCommandPlugin {
    spec: ExternalPluginSpec,
}

impl ExternalCommandPlugin {
    pub fn new(spec: ExternalPluginSpec) -> Self {
        Self { spec }
    }

    /// Parses a simple shell-like command string (`"python3 ner.py --lang en"`) into an `ExternalCommandPlugin`.
    pub fn from_command_line(id: impl Into<String>, cmdline: &str) -> Result<Self, crate::RedactError> {
        let parts = split_command_line(cmdline);
        let Some((cmd, args)) = parts.split_first() else {
            return Err(crate::RedactError::Config("empty external plugin command".into()));
        };
        Ok(Self::new(ExternalPluginSpec {
            id: id.into(),
            command: cmd.clone(),
            args: args.to_vec(),
            priority: 1,
            offset_unit: "bytes".into(),
        }))
    }
}

impl DetectorPlugin for ExternalCommandPlugin {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn detect(&self, text: &str, out: &mut Vec<Candidate>) {
        if text.is_empty() {
            return;
        }
        let mut child = match Command::new(&self.spec.command)
            .args(&self.spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return,
        };

        let payload = serde_json::json!({ "text": text }).to_string();
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
            let _ = stdin.write_all(b"\n");
        }

        let output = match child.wait_with_output() {
            Ok(o) if o.status.success() => o,
            _ => return,
        };

        let parsed: PluginOutput = match serde_json::from_slice(&output.stdout) {
            Ok(p) => p,
            Err(_) => return,
        };

        let mut char_to_byte: Option<Vec<usize>> = None;

        for sp in parsed.spans {
            let unit = sp
                .offset_unit
                .as_deref()
                .unwrap_or(&self.spec.offset_unit);
            let (start, end) = if unit.eq_ignore_ascii_case("chars") {
                let map = char_to_byte.get_or_insert_with(|| {
                    let mut v: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
                    v.push(text.len());
                    v
                });
                match (map.get(sp.start), map.get(sp.end)) {
                    (Some(&s), Some(&e)) => (s, e),
                    _ => continue,
                }
            } else {
                if !text.is_char_boundary(sp.start) || !text.is_char_boundary(sp.end) {
                    continue;
                }
                (sp.start, sp.end)
            };

            if start >= end || end > text.len() {
                continue;
            }
            out.push(Candidate {
                start,
                end,
                category: sp.category.to_ascii_uppercase(),
                rule_id: sp.rule_id.unwrap_or_else(|| self.spec.id.clone()),
                priority: sp.priority.unwrap_or(self.spec.priority),
            });
        }
    }
}

fn split_command_line(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
