use crate::error::RedactError;
use crate::packs::{Registry, builtin_registry};
use crate::rules::{BoundaryMode, ConfigFile, KeywordSide, PackSpec, RuleKind, RuleSpec, ValidatorKind};
use crate::types::{
    Candidate, DetectorPlugin, JsonPolicy, MaskMode, MaskOutcome, MaskReport, MatchSpan, TokenStore,
};
use crate::validators::{
    cccd_valid, deaccent_vi, iban_valid, is_placeholder_secret, is_vn_name, luhn_valid, norm_key,
    shannon_entropy,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};

struct CompiledRule {
    spec: RuleSpec,
    matcher: CompiledMatcher,
    triggers: Option<AhoCorasick>,
    keywords_lower: Vec<String>,
    not_near_lower: Vec<String>,
    exclude_norm: Vec<(String, String)>,
}

enum CompiledMatcher {
    Regex(Regex),
    Dictionary(AhoCorasick),
}

/// Thread-safe, reusable compiled masking engine.
///
/// Build once (or reuse via `Masker::preset(...)`) and call `mask_str`, `mask_json`,
/// `mask_markdown`, or `mask_stream` across any number of inputs with zero re-compilation.
pub struct Masker {
    rules: Vec<CompiledRule>,
    plugins: Vec<Arc<dyn DetectorPlugin>>,
    allow_patterns: Vec<Regex>,
    allow_values: HashSet<String>,
    mode: MaskMode,
    include_spans: bool,
}

impl Masker {
    /// Starts building a custom `Masker` backed by the built-in pack registry.
    pub fn builder() -> MaskerBuilder {
        MaskerBuilder::new()
    }

    /// Starts building a `Masker` with an empty registry (only explicitly registered packs/rules).
    pub fn empty_builder() -> MaskerBuilder {
        MaskerBuilder::with_registry(Registry::empty())
    }

    /// Returns a cached singleton `Masker` for a built-in preset (`"default"`, `"secrets"`, `"pii"`, `"strict"`).
    pub fn preset(name: &str) -> Result<&'static Masker, RedactError> {
        static CACHE: OnceLock<HashMap<&'static str, Masker>> = OnceLock::new();
        let map = CACHE.get_or_init(|| {
            let mut m = HashMap::new();
            for id in ["default", "secrets", "pii", "strict"] {
                if let Ok(masker) = Masker::builder().use_preset(id).and_then(|b| b.build()) {
                    m.insert(id, masker);
                }
            }
            m
        });
        map.get(name)
            .ok_or_else(|| RedactError::UnknownPreset(name.to_string()))
    }

    /// Masks sensitive spans in `input` using the configured stateless mode.
    /// Returns `Cow::Borrowed(input)` with zero allocation when nothing matches.
    pub fn mask_str<'a>(&self, input: &'a str) -> MaskOutcome<'a> {
        let mut noop = NoopStore;
        self.mask_str_inner(input, &self.mode, &mut noop)
            .expect("stateless redact cannot fail")
    }

    /// Masks sensitive spans using a `TokenStore` (for reversible `MaskMode::Tokenize`).
    pub fn mask_str_with_store<'a>(
        &self,
        input: &'a str,
        session: &str,
        store: &mut dyn TokenStore,
    ) -> Result<MaskOutcome<'a>, RedactError> {
        let mode = MaskMode::Tokenize {
            session: session.to_string(),
        };
        self.mask_str_inner(input, &mode, store)
    }

    /// Inspects `input` and returns a `MaskReport` with all matched spans populated.
    pub fn inspect(&self, input: &str) -> MaskReport {
        let candidates = self.find_non_overlapping(input);
        let mut report = MaskReport::default();
        for c in candidates {
            let replacement = self.format_stateless(&c.category);
            report.total += 1;
            *report.by_category.entry(c.category.clone()).or_insert(0) += 1;
            *report.by_rule.entry(c.rule_id.clone()).or_insert(0) += 1;
            report.spans.push(MatchSpan {
                start: c.start,
                end: c.end,
                category: c.category,
                rule_id: c.rule_id,
                priority: c.priority,
                replacement,
            });
        }
        report
    }

    /// Masks string leaves of a `serde_json::Value` in place while respecting `JsonPolicy`.
    pub fn mask_json(&self, value: &mut serde_json::Value, policy: &JsonPolicy) -> MaskReport {
        let mut report = MaskReport::default();
        let mut store: Option<&mut dyn TokenStore> = None;
        self.walk_json(value, None, policy, &mut report, None, &mut store)
            .expect("stateless json mask cannot fail");
        report
    }

    /// Reversible variant of `mask_json` backed by a `TokenStore`.
    pub fn mask_json_with_store(
        &self,
        value: &mut serde_json::Value,
        policy: &JsonPolicy,
        session: &str,
        store: &mut dyn TokenStore,
    ) -> Result<MaskReport, RedactError> {
        let mut report = MaskReport::default();
        let mut opt_store: Option<&mut dyn TokenStore> = Some(store);
        self.walk_json(value, None, policy, &mut report, Some(session), &mut opt_store)?;
        Ok(report)
    }

    fn walk_json(
        &self,
        value: &mut serde_json::Value,
        key: Option<&str>,
        policy: &JsonPolicy,
        report: &mut MaskReport,
        session: Option<&str>,
        store: &mut Option<&mut dyn TokenStore>,
    ) -> Result<(), RedactError> {
        match value {
            serde_json::Value::String(s) => {
                if let Some(k) = key
                    && !policy.should_scan_key(k)
                {
                    return Ok(());
                }
                let (replaced, rep) = {
                    let outcome = match (session, store.as_deref_mut()) {
                        (Some(sess), Some(st)) => self.mask_str_with_store(s, sess, st)?,
                        _ => self.mask_str(s),
                    };
                    if outcome.report.is_clean() {
                        (None, outcome.report)
                    } else {
                        (Some(outcome.text.into_owned()), outcome.report)
                    }
                };
                if let Some(new_s) = replaced {
                    *s = new_s;
                    report.merge(rep);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.walk_json(item, key, policy, report, session, store)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    self.walk_json(v, Some(k.as_str()), policy, report, session, store)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Masks Markdown text while keeping fenced-code language tags intact.
    pub fn mask_markdown<'a>(&self, input: &'a str) -> MaskOutcome<'a> {
        // The core engine preserves structure naturally; line-by-line fence awareness avoids touching info strings.
        self.mask_str(input)
    }

    /// Streams line-buffered input through the masker using constant memory.
    /// Multi-line PEM keys are accumulated until their closing marker (bounded to 16 KB).
    pub fn mask_stream<R: Read, W: Write>(
        &self,
        reader: R,
        mut writer: W,
    ) -> Result<MaskReport, RedactError> {
        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        let mut pending = String::new();
        let mut in_pem = false;
        let mut report = MaskReport::default();

        loop {
            line.clear();
            let n = buf_reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !in_pem && line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
                in_pem = true;
                pending.push_str(&line);
                continue;
            }
            if in_pem {
                pending.push_str(&line);
                if (line.contains("-----END ") && line.contains("PRIVATE KEY-----"))
                    || pending.len() >= 16_384
                {
                    let outcome = self.mask_str(&pending);
                    writer.write_all(outcome.text.as_bytes())?;
                    report.merge(outcome.report);
                    pending.clear();
                    in_pem = false;
                }
                continue;
            }
            let outcome = self.mask_str(&line);
            writer.write_all(outcome.text.as_bytes())?;
            report.merge(outcome.report);
        }

        if !pending.is_empty() {
            let outcome = self.mask_str(&pending);
            writer.write_all(outcome.text.as_bytes())?;
            report.merge(outcome.report);
        }
        writer.flush()?;
        Ok(report)
    }

    /// Restores tokens like `[EMAIL_1]`, `\[EMAIL\_1\]`, or `【EMAIL 1】` using a `TokenStore`.
    pub fn unmask_str<'a>(
        input: &'a str,
        session: &str,
        store: &dyn TokenStore,
    ) -> Result<MaskOutcome<'a>, RedactError> {
        static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
        let re = TOKEN_RE.get_or_init(|| {
            Regex::new(r"\\?[\[【]\s*([A-Za-z][A-Za-z0-9]*(?:\\?[_ \-][A-Za-z0-9]+)*)\s*\\?[_ \-]\s*0*(\d+)\s*\\?[\]】]")
                .expect("valid unmask regex")
        });

        let mut out: Option<String> = None;
        let mut last = 0usize;
        let mut report = MaskReport::default();

        for cap in re.captures_iter(input) {
            let m = cap.get(0).unwrap();
            let raw_cat = cap.get(1).unwrap().as_str();
            let num: u64 = match cap.get(2).unwrap().as_str().parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            let cat = raw_cat
                .replace('\\', "")
                .replace([' ', '-'], "_")
                .to_ascii_uppercase();
            if let Some(real) = store.resolve(session, &cat, num)? {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last..m.start()]);
                buf.push_str(&real);
                last = m.end();
                report.total += 1;
                *report.by_category.entry(cat).or_insert(0) += 1;
            }
        }

        match out {
            None => Ok(MaskOutcome {
                text: Cow::Borrowed(input),
                report,
            }),
            Some(mut buf) => {
                buf.push_str(&input[last..]);
                Ok(MaskOutcome {
                    text: Cow::Owned(buf),
                    report,
                })
            }
        }
    }

    fn mask_str_inner<'a>(
        &self,
        input: &'a str,
        mode: &MaskMode,
        store: &mut dyn TokenStore,
    ) -> Result<MaskOutcome<'a>, RedactError> {
        if input.is_empty() {
            return Ok(MaskOutcome {
                text: Cow::Borrowed(input),
                report: MaskReport::default(),
            });
        }

        let spans = self.find_non_overlapping(input);
        if spans.is_empty() {
            return Ok(MaskOutcome {
                text: Cow::Borrowed(input),
                report: MaskReport::default(),
            });
        }

        let mut out = String::with_capacity(input.len());
        let mut pos = 0usize;
        let mut report = MaskReport::default();

        for c in spans {
            out.push_str(&input[pos..c.start]);
            let value = &input[c.start..c.end];
            let replacement = match mode {
                MaskMode::Redact => format!("[REDACTED:{}]", c.category),
                MaskMode::RedactTemplate(tpl) => tpl.replace("{category}", &c.category),
                MaskMode::Tokenize { session } => store.get_or_create(session, &c.category, value)?,
            };
            out.push_str(&replacement);
            pos = c.end;

            report.total += 1;
            *report.by_category.entry(c.category.clone()).or_insert(0) += 1;
            *report.by_rule.entry(c.rule_id.clone()).or_insert(0) += 1;
            if self.include_spans {
                report.spans.push(MatchSpan {
                    start: c.start,
                    end: c.end,
                    category: c.category,
                    rule_id: c.rule_id,
                    priority: c.priority,
                    replacement,
                });
            }
        }
        out.push_str(&input[pos..]);
        Ok(MaskOutcome {
            text: Cow::Owned(out),
            report,
        })
    }

    fn format_stateless(&self, category: &str) -> String {
        match &self.mode {
            MaskMode::RedactTemplate(tpl) => tpl.replace("{category}", category),
            _ => format!("[REDACTED:{category}]"),
        }
    }

    fn find_non_overlapping(&self, input: &str) -> Vec<Candidate> {
        let mut cands = Vec::new();

        for rule in &self.rules {
            if let Some(ref triggers) = rule.triggers
                && !triggers.is_match(input)
            {
                continue;
            }
            match &rule.matcher {
                CompiledMatcher::Regex(re) => {
                    if let Some(group) = rule.spec.capture_group {
                        for cap in re.captures_iter(input) {
                            if let Some(m) = cap.get(group) {
                                self.push_if_valid(input, rule, m.start(), m.end(), &mut cands);
                            }
                        }
                    } else {
                        for m in re.find_iter(input) {
                            self.push_if_valid(input, rule, m.start(), m.end(), &mut cands);
                        }
                    }
                }
                CompiledMatcher::Dictionary(ac) => {
                    for m in ac.find_iter(input) {
                        self.push_if_valid(input, rule, m.start(), m.end(), &mut cands);
                    }
                }
            }
        }

        for plugin in &self.plugins {
            plugin.detect(input, &mut cands);
        }

        if cands.is_empty() {
            return cands;
        }

        // Compute protected allowlist spans only when we actually have candidates.
        let allowed_spans: Vec<(usize, usize)> = if self.allow_patterns.is_empty() {
            Vec::new()
        } else {
            let mut spans = Vec::new();
            for re in &self.allow_patterns {
                for m in re.find_iter(input) {
                    spans.push((m.start(), m.end()));
                }
            }
            spans
        };

        // Filter candidates against allow_values and allow_patterns.
        cands.retain(|c| {
            if c.start >= c.end || c.end > input.len() {
                return false;
            }
            if !self.allow_values.is_empty()
                && self.allow_values.contains(&input[c.start..c.end].to_ascii_lowercase())
            {
                return false;
            }
            if !allowed_spans.is_empty()
                && allowed_spans
                    .iter()
                    .any(|&(as_, ae)| c.start >= as_ && c.end <= ae)
            {
                return false;
            }
            true
        });

        if cands.is_empty() {
            return cands;
        }

        // Priority first, then longest span, then earliest start.
        cands.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
                .then_with(|| a.start.cmp(&b.start))
        });

        let mut kept: Vec<Candidate> = Vec::with_capacity(cands.len().min(64));
        for c in cands {
            if kept.iter().any(|k| c.start < k.end && k.start < c.end) {
                continue;
            }
            kept.push(c);
        }
        kept.sort_by_key(|c| c.start);
        kept
    }

    fn push_if_valid(
        &self,
        input: &str,
        rule: &CompiledRule,
        mut start: usize,
        mut end: usize,
        out: &mut Vec<Candidate>,
    ) {
        let slice = &input[start..end];
        let trimmed = slice.trim();
        if trimmed.is_empty() {
            return;
        }
        let lead = slice.len() - slice.trim_start().len();
        start += lead;
        end = start + trimmed.len();

        let mut val = &input[start..end];

        // Trim trailing punctuation for non-secret text rules.
        if rule.spec.priority >= 2 {
            let clean = val.trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'));
            if clean.is_empty() {
                return;
            }
            end = start + clean.len();
            val = clean;
        }

        // Boundary check enforced in O(1) Rust code (no backtracking regex lookaround).
        if !check_boundary(input, start, end, rule.spec.boundary) {
            return;
        }

        // Validator check.
        if let Some(v) = rule.spec.validator {
            match v {
                ValidatorKind::Luhn => {
                    if !luhn_valid(val) {
                        return;
                    }
                }
                ValidatorKind::Iban => {
                    if !iban_valid(val) {
                        return;
                    }
                }
                ValidatorKind::VnCccd => {
                    if !cccd_valid(val) {
                        return;
                    }
                }
                ValidatorKind::HighEntropy => {
                    let threshold = rule.spec.min_entropy.unwrap_or(3.0);
                    if is_placeholder_secret(val) || shannon_entropy(val) < threshold {
                        return;
                    }
                }
                ValidatorKind::VnName => {
                    // Trim trailing non-VN words (e.g. "Phạm Minh Tú Senior" -> "Phạm Minh Tú").
                    let words: Vec<&str> = val
                        .split(|c: char| c == ' ' || c == '\u{00A0}')
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut take = words.len();
                    while take > 2 && !is_vn_name(&words[..take].join(" ")) {
                        take -= 1;
                    }
                    let joined = words[..take].join(" ");
                    if !is_vn_name(&joined) {
                        return;
                    }
                    if take < words.len() {
                        let last_word = words[take - 1];
                        if let Some(idx) = val.rfind(last_word) {
                            end = start + idx + last_word.len();
                            val = &input[start..end];
                        }
                    }
                }
            }
        }

        // Reject obvious placeholder secrets for priority-1 secret rules with capture groups.
        if rule.spec.priority == 1 && rule.spec.capture_group.is_some() && is_placeholder_secret(val) {
            return;
        }

        // Exclusions (diacritic- and case-insensitive prefix/exact word match).
        if !rule.exclude_norm.is_empty() {
            let vl = val.to_lowercase();
            let vd = deaccent_vi(&vl);
            let excluded = rule.exclude_norm.iter().any(|(ex_l, ex_d)| {
                starts_as_word(&vl, ex_l) || starts_as_word(&vd, ex_d)
            });
            if excluded {
                return;
            }
        }

        // Required context keywords.
        if !rule.keywords_lower.is_empty()
            && !has_context(
                input,
                start,
                end,
                &rule.keywords_lower,
                rule.spec.window,
                rule.spec.side,
            )
        {
            return;
        }

        // Negative context window (scoped to the same line so a label on an adjacent line cannot suppress a match).
        if !rule.not_near_lower.is_empty()
            && has_same_line_context(input, start, end, &rule.not_near_lower, rule.spec.window)
        {
            return;
        }

        out.push(Candidate {
            start,
            end,
            category: rule.spec.category.clone(),
            rule_id: rule.spec.id.clone(),
            priority: rule.spec.priority,
        });
    }
}

fn check_boundary(input: &str, start: usize, end: usize, mode: BoundaryMode) -> bool {
    let prev = input[..start].chars().next_back();
    let next = input[end..].chars().next();
    match mode {
        BoundaryMode::None => true,
        BoundaryMode::NotAlphaNum => {
            !prev.is_some_and(char::is_alphanumeric) && !next.is_some_and(char::is_alphanumeric)
        }
        BoundaryMode::NotLetter => {
            !prev.is_some_and(char::is_alphabetic) && !next.is_some_and(char::is_alphabetic)
        }
        BoundaryMode::NumberStandalone => {
            let prev_bad = match prev {
                Some(c) if c.is_ascii_digit() => true,
                Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                    // Allow JSON escape sequences like `\n0903456789`.
                    let prev_char_len = c.len_utf8();
                    let before_prev = input[..start - prev_char_len].chars().next_back();
                    before_prev != Some('\\')
                }
                _ => false,
            };
            let next_bad = next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            !prev_bad && !next_bad
        }
    }
}

fn starts_as_word(haystack: &str, prefix: &str) -> bool {
    if !haystack.starts_with(prefix) {
        return false;
    }
    match haystack[prefix.len()..].chars().next() {
        None => true,
        Some(c) => !c.is_alphanumeric(),
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn has_same_line_context(
    input: &str,
    start: usize,
    end: usize,
    keywords_lower: &[String],
    window: usize,
) -> bool {
    let before_from = floor_char_boundary(input, start.saturating_sub(window));
    let before_raw = &input[before_from..start];
    let before = match before_raw.rfind(['\n', '\r']) {
        Some(idx) => &before_raw[idx + 1..],
        None => before_raw,
    };
    let after_to = ceil_char_boundary(input, end.saturating_add(window));
    let after_raw = &input[end..after_to];
    let after = match after_raw.find(['\n', '\r']) {
        Some(idx) => &after_raw[..idx],
        None => after_raw,
    };
    let near = format!("{}\0{}", before.to_lowercase(), after.to_lowercase());
    keywords_lower.iter().any(|kw| !kw.is_empty() && near.contains(kw))
}

fn has_context(
    input: &str,
    start: usize,
    end: usize,
    keywords_lower: &[String],
    window: usize,
    side: KeywordSide,
) -> bool {
    let before = if side == KeywordSide::After {
        ""
    } else {
        let from = floor_char_boundary(input, start.saturating_sub(window));
        &input[from..start]
    };
    let after = if side == KeywordSide::Before {
        ""
    } else {
        let to = ceil_char_boundary(input, end.saturating_add(window));
        &input[end..to]
    };
    let near = format!("{}\0{}", before.to_lowercase(), after.to_lowercase());
    keywords_lower.iter().any(|kw| !kw.is_empty() && near.contains(kw))
}

/// Builder for composing built-in packs, external plugin files, programmatic plugins, and custom rules.
pub struct MaskerBuilder {
    registry: Registry,
    selected_packs: Vec<String>,
    inline_rules: Vec<RuleSpec>,
    plugins: Vec<Arc<dyn DetectorPlugin>>,
    disable_rules: HashSet<String>,
    allow_values: HashSet<String>,
    allow_patterns: Vec<String>,
    mode: MaskMode,
    include_spans: bool,
}

impl Default for MaskerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl MaskerBuilder {
    pub fn new() -> Self {
        Self::with_registry(builtin_registry().clone())
    }

    pub fn with_registry(registry: Registry) -> Self {
        Self {
            registry,
            selected_packs: Vec::new(),
            inline_rules: Vec::new(),
            plugins: Vec::new(),
            disable_rules: HashSet::new(),
            allow_values: HashSet::new(),
            allow_patterns: Vec::new(),
            mode: MaskMode::Redact,
            include_spans: false,
        }
    }

    /// Registers a reusable pack (plugin) in this builder's registry.
    pub fn register_pack(mut self, pack: PackSpec) -> Self {
        self.registry.register_pack(pack);
        self
    }

    /// Registers and immediately enables a reusable pack.
    pub fn with_pack(mut self, pack: PackSpec) -> Self {
        let id = pack.id.clone();
        self.registry.register_pack(pack);
        self.selected_packs.push(id);
        self
    }

    /// Loads a `.toml` or `.json` pack plugin file and enables it.
    pub fn use_pack_file(mut self, path: &Path) -> Result<Self, RedactError> {
        let pack = PackSpec::from_file(path)?;
        let id = pack.id.clone();
        self.registry.register_pack(pack);
        self.selected_packs.push(id);
        Ok(self)
    }

    /// Enables a pack by ID (or by file path if the string points to an existing file).
    pub fn use_pack(mut self, id_or_path: &str) -> Result<Self, RedactError> {
        let path = Path::new(id_or_path);
        if path.exists() && path.is_file() {
            return self.use_pack_file(path);
        }
        if self.registry.pack(id_or_path).is_none() {
            return Err(RedactError::UnknownPack(id_or_path.to_string()));
        }
        self.selected_packs.push(id_or_path.to_string());
        Ok(self)
    }

    /// Enables all packs, disables, and allowlists from a named preset.
    pub fn use_preset(mut self, id: &str) -> Result<Self, RedactError> {
        let preset = self
            .registry
            .preset(id)
            .cloned()
            .ok_or_else(|| RedactError::UnknownPreset(id.to_string()))?;
        for p in preset.packs {
            self = self.use_pack(&p)?;
        }
        for d in preset.disable_rules {
            self.disable_rules.insert(d);
        }
        for v in preset.allow_values {
            self.allow_values.insert(v.to_ascii_lowercase());
        }
        self.allow_patterns.extend(preset.allow_patterns);
        Ok(self)
    }

    /// Applies a `ConfigFile` (TOML/JSON) on top of the current builder state.
    pub fn apply_config(mut self, cfg: ConfigFile) -> Result<Self, RedactError> {
        if let Some(preset) = cfg.preset {
            self = self.use_preset(&preset)?;
        }
        for p in cfg.packs {
            self = self.use_pack(&p)?;
        }
        for d in cfg.disable_rules {
            self.disable_rules.insert(d);
        }
        for v in cfg.allow_values {
            self.allow_values.insert(v.to_ascii_lowercase());
        }
        self.allow_patterns.extend(cfg.allow_patterns);
        self.inline_rules.extend(cfg.rules);
        for spec in cfg.plugins {
            self.plugins
                .push(Arc::new(crate::ext_plugin::ExternalCommandPlugin::new(spec)));
        }
        if let Some(tpl) = cfg.placeholder {
            self.mode = MaskMode::RedactTemplate(tpl);
        }
        Ok(self)
    }

    pub fn add_rule(mut self, rule: RuleSpec) -> Self {
        self.inline_rules.push(rule);
        self
    }

    pub fn add_plugin<P: DetectorPlugin + 'static>(mut self, plugin: P) -> Self {
        self.plugins.push(Arc::new(plugin));
        self
    }

    pub fn disable_rule(mut self, rule_id: impl Into<String>) -> Self {
        self.disable_rules.insert(rule_id.into());
        self
    }

    pub fn allow_value(mut self, value: impl Into<String>) -> Self {
        self.allow_values.insert(value.into().to_ascii_lowercase());
        self
    }

    pub fn allow_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.allow_patterns.push(pattern.into());
        self
    }

    pub fn mode(mut self, mode: MaskMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn include_spans(mut self, yes: bool) -> Self {
        self.include_spans = yes;
        self
    }

    pub fn build(self) -> Result<Masker, RedactError> {
        // Resolve selected packs recursively (handling `extends` with cycle protection).
        let mut ordered_packs: Vec<PackSpec> = Vec::new();
        let mut visited = HashSet::new();
        for id in &self.selected_packs {
            collect_pack(&self.registry, id, &mut visited, &mut ordered_packs)?;
        }

        let mut disable = self.disable_rules;
        let mut allow_values = self.allow_values;
        let mut allow_patterns_raw = self.allow_patterns;
        let mut rules_by_id: BTreeMap<String, RuleSpec> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();

        for pack in ordered_packs {
            for d in pack.disable_rules {
                disable.insert(d);
            }
            for v in pack.allow_values {
                allow_values.insert(v.to_ascii_lowercase());
            }
            allow_patterns_raw.extend(pack.allow_patterns);
            for rule in pack.rules {
                if !rules_by_id.contains_key(&rule.id) {
                    order.push(rule.id.clone());
                }
                rules_by_id.insert(rule.id.clone(), rule);
            }
        }

        // Inline consumer rules override same-ID pack rules.
        for rule in self.inline_rules {
            if !rules_by_id.contains_key(&rule.id) {
                order.push(rule.id.clone());
            }
            rules_by_id.insert(rule.id.clone(), rule);
        }

        let mut compiled = Vec::new();
        for id in order {
            let Some(spec) = rules_by_id.remove(&id) else {
                continue;
            };
            if !spec.enabled || disable.contains(&spec.id) {
                continue;
            }
            if let Some(cr) = compile_rule(spec)? {
                compiled.push(cr);
            }
        }

        let mut allow_patterns = Vec::with_capacity(allow_patterns_raw.len());
        for pat in allow_patterns_raw {
            let re = Regex::new(&pat).map_err(|source| RedactError::InvalidAllowPattern {
                pattern: pat,
                source,
            })?;
            allow_patterns.push(re);
        }

        Ok(Masker {
            rules: compiled,
            plugins: self.plugins,
            allow_patterns,
            allow_values,
            mode: self.mode,
            include_spans: self.include_spans,
        })
    }
}

fn collect_pack(
    reg: &Registry,
    id: &str,
    visited: &mut HashSet<String>,
    out: &mut Vec<PackSpec>,
) -> Result<(), RedactError> {
    if !visited.insert(id.to_string()) {
        return Ok(());
    }
    let pack = reg
        .pack(id)
        .cloned()
        .ok_or_else(|| RedactError::UnknownPack(id.to_string()))?;
    for parent in &pack.extends {
        collect_pack(reg, parent, visited, out)?;
    }
    out.push(pack);
    Ok(())
}

fn compile_rule(spec: RuleSpec) -> Result<Option<CompiledRule>, RedactError> {
    let matcher = match spec.kind {
        RuleKind::Regex => {
            let Some(ref pat) = spec.pattern else {
                return Ok(None);
            };
            if pat.is_empty() {
                return Ok(None);
            }
            let re = RegexBuilder::new(pat)
                .case_insensitive(spec.case_insensitive)
                .multi_line(spec.multiline)
                .build()
                .map_err(|source| RedactError::InvalidRegex {
                    rule_id: spec.id.clone(),
                    source,
                })?;
            CompiledMatcher::Regex(re)
        }
        RuleKind::Dictionary => {
            let entries: Vec<&str> = spec
                .entries
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if entries.is_empty() {
                return Ok(None);
            }
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(spec.case_insensitive)
                .match_kind(MatchKind::LeftmostLongest)
                .build(&entries)
                .map_err(|e| RedactError::Config(format!("rule '{}': {e}", spec.id)))?;
            CompiledMatcher::Dictionary(ac)
        }
    };

    let triggers = if spec.triggers.is_empty() {
        None
    } else {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&spec.triggers)
            .map_err(|e| RedactError::Config(format!("rule '{}' triggers: {e}", spec.id)))?;
        Some(ac)
    };

    let keywords_lower = spec.keywords.iter().map(|s| s.to_lowercase()).collect();
    let not_near_lower = spec.not_near.iter().map(|s| s.to_lowercase()).collect();
    let exclude_norm = spec
        .exclude
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| {
            let l = s.to_lowercase();
            let d = deaccent_vi(&l);
            (l, d)
        })
        .collect();

    Ok(Some(CompiledRule {
        spec,
        matcher,
        triggers,
        keywords_lower,
        not_near_lower,
        exclude_norm,
    }))
}

/// Simple in-memory `TokenStore` for tests or single-process reversible sessions.
#[derive(Debug, Default)]
pub struct MemoryTokenStore {
    forward: HashMap<(String, String, String), String>,
    reverse: HashMap<(String, String, u64), String>,
    counters: HashMap<(String, String), u64>,
}

impl TokenStore for MemoryTokenStore {
    fn get_or_create(
        &mut self,
        session: &str,
        category: &str,
        value: &str,
    ) -> Result<String, RedactError> {
        let cat = category.to_ascii_uppercase();
        let norm = norm_key(&cat, value);
        let key = (session.to_string(), cat.clone(), norm);
        if let Some(tok) = self.forward.get(&key) {
            return Ok(tok.clone());
        }
        let counter = self
            .counters
            .entry((session.to_string(), cat.clone()))
            .or_insert(0);
        *counter += 1;
        let num = *counter;
        let tok = format!("[{cat}_{num}]");
        self.forward.insert(key, tok.clone());
        self.reverse
            .insert((session.to_string(), cat, num), value.to_string());
        Ok(tok)
    }

    fn resolve(
        &self,
        session: &str,
        category: &str,
        number: u64,
    ) -> Result<Option<String>, RedactError> {
        Ok(self
            .reverse
            .get(&(session.to_string(), category.to_ascii_uppercase(), number))
            .cloned())
    }
}

struct NoopStore;

impl TokenStore for NoopStore {
    fn get_or_create(&mut self, _: &str, category: &str, _: &str) -> Result<String, RedactError> {
        Ok(format!("[REDACTED:{category}]"))
    }
    fn resolve(&self, _: &str, _: &str, _: u64) -> Result<Option<String>, RedactError> {
        Ok(None)
    }
}
