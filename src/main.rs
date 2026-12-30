use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(feature = "files")]
use redact_core::{
    BinaryDocKind, OfficeOptions, extract_and_mask_pdf_bytes, transform_docx_bytes,
    transform_xlsx_bytes,
};
#[cfg(feature = "ocr")]
use redact_core::{is_image_path, ocr_image_file};
use redact_core::{
    ConfigFile, ExternalCommandPlugin, JsonPolicy, MaskMode, Masker, MaskerBuilder, RedactError,
    RuleSpec, builtin_registry,
};
#[cfg(feature = "vault")]
use redact_core::Vault;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "redact",
    version,
    about = "Fast, extendable CLI for masking sensitive content before AI agents see it"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    mask: MaskArgs,
}

#[derive(Subcommand)]
enum Commands {
    /// Mask sensitive values from stdin or a file (default command when no subcommand is given)
    Mask(MaskArgs),
    /// Restore tokenized placeholders from a session
    Unmask(UnmaskArgs),
    /// Scan input and exit with code 2 if sensitive content is detected
    Check(CheckArgs),
    /// Explain every match with rule ID, category, and span offsets
    Explain(MaskArgs),
    /// List available built-in presets
    Presets {
        #[arg(long)]
        json: bool,
    },
    /// List available built-in reusable packs
    Packs {
        #[arg(long)]
        json: bool,
    },
    /// List rules inside a preset or pack
    Rules {
        #[arg(long, default_value = "default")]
        preset: String,
        #[arg(long)]
        pack: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Manage local reversible tokenization sessions
    Sessions {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Persistent NDJSON stdio worker used by SDKs (Node/Python/etc.) for sub-millisecond batch calls
    ServeStdio,
}

#[derive(Subcommand)]
enum SessionAction {
    List {
        #[arg(long)]
        json: bool,
    },
    Delete {
        session: String,
    },
    Purge,
}

#[derive(Clone, Copy, ValueEnum, Debug, Default)]
enum CliMode {
    #[default]
    Redact,
    Tokenize,
}

#[derive(Args, Debug, Clone)]
struct RuleOptions {
    /// Preset name (e.g. default, secrets, pii, strict). Omitted when --pack is explicitly given.
    #[arg(long)]
    preset: Option<String>,

    /// Built-in pack name or path to a .toml/.json pack plugin (repeatable)
    #[arg(long = "pack", short = 'p')]
    packs: Vec<String>,

    /// TOML or JSON config file combining packs, rules, and allowlists
    #[arg(long, short = 'c')]
    config: Option<PathBuf>,

    /// Inline custom regex rule as CATEGORY=PATTERN (repeatable)
    #[arg(long = "rule", short = 'r')]
    rules: Vec<String>,

    /// Disable a specific rule ID (repeatable)
    #[arg(long = "disable")]
    disable_rules: Vec<String>,

    /// Exact value to allow without masking (repeatable)
    #[arg(long = "allow-value")]
    allow_values: Vec<String>,

    /// Regex pattern to preserve without masking (repeatable)
    #[arg(long = "allow")]
    allow_patterns: Vec<String>,

    /// Custom stateless placeholder template containing {category}, e.g. "<{category}>"
    #[arg(long)]
    placeholder: Option<String>,

    /// Opt-in external detector command (JSON stdin/stdout plugin, e.g. local NER sidecar; repeatable)
    #[arg(long = "plugin-cmd")]
    plugin_cmds: Vec<String>,
}

#[derive(Args, Debug, Clone)]
struct MaskArgs {
    #[command(flatten)]
    opts: RuleOptions,

    /// Input file path (reads stdin when omitted or '-')
    #[arg(long, short = 'i')]
    input: Option<PathBuf>,

    /// Output file path (writes stdout when omitted)
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,

    /// Replacement mode: stateless redact or reversible tokenize
    #[arg(long, value_enum, default_value_t = CliMode::Redact)]
    mode: CliMode,

    /// Session ID for reversible tokenization
    #[arg(long, default_value = "default")]
    session: String,

    /// Treat input as JSON and mask only string values
    #[arg(long)]
    json: bool,

    /// Comma-separated JSON keys to scan (implies --json)
    #[arg(long, value_delimiter = ',')]
    json_fields: Vec<String>,

    /// Comma-separated JSON keys to skip (implies --json)
    #[arg(long, value_delimiter = ',')]
    exclude_fields: Vec<String>,

    /// Print redaction summary to stderr when matches occur
    #[arg(long)]
    report_stderr: bool,

    /// Stream line-by-line (constant memory, stateless text mode only)
    #[arg(long)]
    stream: bool,

    /// Opt-in OCR for image files (.png, .jpg, .webp, .tiff, .heic) using Apple Vision (macOS) or tesseract
    #[arg(long)]
    ocr: bool,

    /// Strip author, company, manager, and comment-author metadata when masking DOCX/XLSX files
    #[arg(long)]
    strip_metadata: bool,
}

#[derive(Args, Debug)]
struct UnmaskArgs {
    /// Session ID used when tokenizing
    #[arg(long, default_value = "default")]
    session: String,

    /// Input file path (reads stdin when omitted or '-')
    #[arg(long, short = 'i')]
    input: Option<PathBuf>,

    /// Output file path (writes stdout when omitted)
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct CheckArgs {
    #[command(flatten)]
    opts: RuleOptions,

    /// Files to check (reads stdin when empty)
    files: Vec<PathBuf>,

    /// Emit machine-readable JSON findings
    #[arg(long)]
    json: bool,

    /// Opt-in OCR for image files passed to `redact check`
    #[arg(long)]
    ocr: bool,
}

fn build_masker(opts: &RuleOptions, include_spans: bool) -> Result<Masker, RedactError> {
    let mut builder = MaskerBuilder::new().include_spans(include_spans);

    // Load user-installed packs from ~/.config/redact/packs/*.{toml,json} if present.
    #[cfg(feature = "vault")]
    if let Some(cfg_dir) = dirs::config_dir() {
        let pack_dir = cfg_dir.join("redact").join("packs");
        if let Ok(entries) = fs::read_dir(&pack_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if matches!(p.extension().and_then(|s| s.to_str()), Some("toml" | "json"))
                    && let Ok(spec) = redact_core::PackSpec::from_file(&p)
                {
                    builder = builder.register_pack(spec);
                }
            }
        }
    }

    if let Some(ref cfg_path) = opts.config {
        let cfg = ConfigFile::from_file(cfg_path)?;
        builder = builder.apply_config(cfg)?;
    }

    if let Some(ref preset) = opts.preset {
        builder = builder.use_preset(preset)?;
    } else if opts.packs.is_empty() && opts.config.is_none() && opts.rules.is_empty() {
        builder = builder.use_preset("default")?;
    }

    for p in &opts.packs {
        builder = builder.use_pack(p)?;
    }

    for (idx, raw) in opts.rules.iter().enumerate() {
        let Some((cat, pat)) = raw.split_once('=') else {
            return Err(RedactError::Config(format!(
                "invalid --rule '{raw}': expected CATEGORY=REGEX"
            )));
        };
        builder = builder.add_rule(RuleSpec::regex(format!("cli-rule-{}", idx + 1), cat, pat));
    }

    for d in &opts.disable_rules {
        builder = builder.disable_rule(d.clone());
    }
    for v in &opts.allow_values {
        builder = builder.allow_value(v.clone());
    }
    for pat in &opts.allow_patterns {
        builder = builder.allow_pattern(pat.clone());
    }
    if let Some(ref tpl) = opts.placeholder {
        builder = builder.mode(MaskMode::RedactTemplate(tpl.clone()));
    }
    for (idx, cmd) in opts.plugin_cmds.iter().enumerate() {
        let plugin = ExternalCommandPlugin::from_command_line(format!("ext-plugin-{}", idx + 1), cmd)?;
        builder = builder.add_plugin(plugin);
    }

    builder.build()
}

fn read_input(path: &Option<PathBuf>) -> Result<String, RedactError> {
    match path {
        Some(p) if p.as_os_str() != "-" => Ok(fs::read_to_string(p)?),
        _ => {
            let mut s = String::new();
            io::stdin().read_to_string(&mut s)?;
            Ok(s)
        }
    }
}

fn write_output(path: &Option<PathBuf>, content: &str) -> Result<(), RedactError> {
    match path {
        Some(p) => Ok(fs::write(p, content)?),
        None => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(content.as_bytes())?;
            stdout.flush()?;
            Ok(())
        }
    }
}

fn run_mask(args: &MaskArgs) -> Result<(), RedactError> {
    let masker = build_masker(&args.opts, false)?;
    let is_json = args.json || !args.json_fields.is_empty() || !args.exclude_fields.is_empty();

    // Opt-in binary Office/PDF handling when `--input` points to a .docx, .xlsx, or .pdf file.
    #[cfg(feature = "files")]
    if let Some(ref inp_path) = args.input
        && inp_path.as_os_str() != "-"
        && let Some(kind) = BinaryDocKind::from_path(inp_path)
    {
        let raw_bytes = fs::read(inp_path)?;
        let office_opts = OfficeOptions {
            strip_metadata: args.strip_metadata,
        };
        #[cfg(feature = "vault")]
        let mut vault = if matches!(args.mode, CliMode::Tokenize) {
            Some(Vault::open_default()?)
        } else {
            None
        };

        let mut xform = |s: &str| -> Result<redact_core::TransformResult, RedactError> {
            match args.mode {
                CliMode::Redact => Ok(masker.mask_str(s).into()),
                CliMode::Tokenize => {
                    #[cfg(feature = "vault")]
                    {
                        Ok(masker
                            .mask_str_with_store(s, &args.session, vault.as_mut().unwrap())?
                            .into())
                    }
                    #[cfg(not(feature = "vault"))]
                    Err(RedactError::Config("built without vault feature".into()))
                }
            }
        };

        match kind {
            BinaryDocKind::Docx => {
                let out_path = args.output.as_ref().ok_or_else(|| {
                    RedactError::Config(
                        "masking a .docx file requires `--output <path.docx>`".into(),
                    )
                })?;
                let (out_bytes, report) = transform_docx_bytes(&raw_bytes, &office_opts, &mut xform)?;
                fs::write(out_path, out_bytes)?;
                if args.report_stderr
                    && let Some(line) = report.summary_line()
                {
                    eprintln!("{line}");
                }
                return Ok(());
            }
            BinaryDocKind::Xlsx => {
                let out_path = args.output.as_ref().ok_or_else(|| {
                    RedactError::Config(
                        "masking an .xlsx file requires `--output <path.xlsx>`".into(),
                    )
                })?;
                let (out_bytes, report) = transform_xlsx_bytes(&raw_bytes, &office_opts, &mut xform)?;
                fs::write(out_path, out_bytes)?;
                if args.report_stderr
                    && let Some(line) = report.summary_line()
                {
                    eprintln!("{line}");
                }
                return Ok(());
            }
            BinaryDocKind::Pdf => {
                let (text, report) = extract_and_mask_pdf_bytes(&raw_bytes, &mut xform)?;
                write_output(&args.output, &text)?;
                if args.report_stderr
                    && let Some(line) = report.summary_line()
                {
                    eprintln!("{line}");
                }
                return Ok(());
            }
        }
    }

    // Opt-in image OCR when `--ocr` is passed with an image file.
    #[cfg(feature = "ocr")]
    if args.ocr
        && let Some(ref inp_path) = args.input
        && inp_path.as_os_str() != "-"
    {
        let extracted = ocr_image_file(inp_path)?;
        let outcome = match args.mode {
            CliMode::Redact => masker.mask_str(&extracted),
            CliMode::Tokenize => {
                #[cfg(feature = "vault")]
                {
                    let mut vault = Vault::open_default()?;
                    masker.mask_str_with_store(&extracted, &args.session, &mut vault)?
                }
                #[cfg(not(feature = "vault"))]
                return Err(RedactError::Config("built without vault feature".into()));
            }
        };
        write_output(&args.output, &outcome.text)?;
        if args.report_stderr
            && let Some(line) = outcome.report.summary_line()
        {
            eprintln!("{line}");
        }
        return Ok(());
    }

    if args.stream && !is_json && matches!(args.mode, CliMode::Redact) {
        let report = match (&args.input, &args.output) {
            (Some(inp), Some(out)) if inp.as_os_str() != "-" => {
                masker.mask_stream(fs::File::open(inp)?, fs::File::create(out)?)?
            }
            (Some(inp), None) if inp.as_os_str() != "-" => {
                masker.mask_stream(fs::File::open(inp)?, io::stdout().lock())?
            }
            (_, Some(out)) => masker.mask_stream(io::stdin().lock(), fs::File::create(out)?)?,
            (_, None) => masker.mask_stream(io::stdin().lock(), io::stdout().lock())?,
        };
        if args.report_stderr
            && let Some(line) = report.summary_line()
        {
            eprintln!("{line}");
        }
        return Ok(());
    }

    let input = read_input(&args.input)?;

    if is_json {
        let mut val: serde_json::Value = serde_json::from_str(&input)
            .map_err(|e| RedactError::Config(format!("invalid JSON input: {e}")))?;
        let policy = if args.json_fields.is_empty() && args.exclude_fields.is_empty() {
            JsonPolicy::safe_defaults()
        } else {
            JsonPolicy {
                include_fields: args.json_fields.clone(),
                exclude_fields: args.exclude_fields.clone(),
            }
        };
        let report = match args.mode {
            CliMode::Redact => masker.mask_json(&mut val, &policy),
            CliMode::Tokenize => {
                #[cfg(feature = "vault")]
                {
                    let mut vault = Vault::open_default()?;
                    masker.mask_json_with_store(&mut val, &policy, &args.session, &mut vault)?
                }
                #[cfg(not(feature = "vault"))]
                {
                    return Err(RedactError::Config("built without vault feature".into()));
                }
            }
        };
        let out = serde_json::to_string_pretty(&val)
            .map_err(|e| RedactError::Config(e.to_string()))?;
        write_output(&args.output, &format!("{out}\n"))?;
        if args.report_stderr
            && let Some(line) = report.summary_line()
        {
            eprintln!("{line}");
        }
        return Ok(());
    }

    let outcome = match args.mode {
        CliMode::Redact => masker.mask_str(&input),
        CliMode::Tokenize => {
            #[cfg(feature = "vault")]
            {
                let mut vault = Vault::open_default()?;
                masker.mask_str_with_store(&input, &args.session, &mut vault)?
            }
            #[cfg(not(feature = "vault"))]
            {
                return Err(RedactError::Config("built without vault feature".into()));
            }
        }
    };

    write_output(&args.output, &outcome.text)?;
    if args.report_stderr
        && let Some(line) = outcome.report.summary_line()
    {
        eprintln!("{line}");
    }
    Ok(())
}

fn run_unmask(args: &UnmaskArgs) -> Result<(), RedactError> {
    #[cfg(feature = "vault")]
    {
        let vault = Vault::open_default()?;

        #[cfg(feature = "files")]
        if let Some(ref inp_path) = args.input
            && inp_path.as_os_str() != "-"
            && let Some(kind) = BinaryDocKind::from_path(inp_path)
        {
            let raw_bytes = fs::read(inp_path)?;
            let opts = OfficeOptions::default();
            let mut xform = |s: &str| -> Result<redact_core::TransformResult, RedactError> {
                Ok(Masker::unmask_str(s, &args.session, &vault)?.into())
            };
            match kind {
                BinaryDocKind::Docx => {
                    let out_path = args.output.as_ref().ok_or_else(|| {
                        RedactError::Config(
                            "unmasking a .docx file requires `--output <path.docx>`".into(),
                        )
                    })?;
                    let (out_bytes, _) = transform_docx_bytes(&raw_bytes, &opts, &mut xform)?;
                    fs::write(out_path, out_bytes)?;
                    return Ok(());
                }
                BinaryDocKind::Xlsx => {
                    let out_path = args.output.as_ref().ok_or_else(|| {
                        RedactError::Config(
                            "unmasking an .xlsx file requires `--output <path.xlsx>`".into(),
                        )
                    })?;
                    let (out_bytes, _) = transform_xlsx_bytes(&raw_bytes, &opts, &mut xform)?;
                    fs::write(out_path, out_bytes)?;
                    return Ok(());
                }
                BinaryDocKind::Pdf => {
                    let (text, _) = extract_and_mask_pdf_bytes(&raw_bytes, &mut xform)?;
                    write_output(&args.output, &text)?;
                    return Ok(());
                }
            }
        }

        let input = read_input(&args.input)?;
        let outcome = Masker::unmask_str(&input, &args.session, &vault)?;
        write_output(&args.output, &outcome.text)?;
        Ok(())
    }
    #[cfg(not(feature = "vault"))]
    {
        let _ = args;
        Err(RedactError::Config("built without vault feature".into()))
    }
}

fn run_check(args: &CheckArgs) -> Result<bool, RedactError> {
    let masker = build_masker(&args.opts, true)?;
    let mut found_any = false;
    let mut results = Vec::new();

    if args.files.is_empty() {
        let mut s = String::new();
        io::stdin().read_to_string(&mut s)?;
        let report = masker.inspect(&s);
        if !report.is_clean() {
            found_any = true;
        }
        results.push(serde_json::json!({ "source": "stdin", "report": report }));
    } else {
        for path in &args.files {
            let s = read_text_for_inspect(path, args.ocr)?;
            let report = masker.inspect(&s);
            if !report.is_clean() {
                found_any = true;
            }
            results.push(serde_json::json!({ "source": path, "report": report }));
        }
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": !found_any,
                "results": results,
            }))
            .unwrap()
        );
    } else if found_any {
        for r in &results {
            let total = r["report"]["total"].as_u64().unwrap_or(0);
            if total > 0 {
                let src = r["source"].as_str().unwrap_or("stdin");
                eprintln!("{src}: {total} sensitive match(es) found");
                if let Some(spans) = r["report"]["spans"].as_array() {
                    for sp in spans {
                        eprintln!(
                            "  [{}..{}] {} ({})",
                            sp["start"],
                            sp["end"],
                            sp["category"].as_str().unwrap_or(""),
                            sp["rule_id"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
    }

    Ok(found_any)
}

fn read_text_for_inspect(path: &std::path::Path, ocr: bool) -> Result<String, RedactError> {
    #[cfg(feature = "ocr")]
    if ocr && is_image_path(path) {
        return ocr_image_file(path);
    }
    #[cfg(not(feature = "ocr"))]
    let _ = ocr;

    #[cfg(feature = "files")]
    if let Some(kind) = BinaryDocKind::from_path(path) {
        let bytes = fs::read(path)?;
        let mut extracted = String::new();
        let opts = OfficeOptions::default();
        let mut collect = |s: &str| -> Result<redact_core::TransformResult, RedactError> {
            if !s.is_empty() {
                if !extracted.is_empty() {
                    extracted.push('\n');
                }
                extracted.push_str(s);
            }
            Ok(redact_core::TransformResult::default())
        };
        match kind {
            BinaryDocKind::Docx => {
                let _ = transform_docx_bytes(&bytes, &opts, &mut collect)?;
            }
            BinaryDocKind::Xlsx => {
                let _ = transform_xlsx_bytes(&bytes, &opts, &mut collect)?;
            }
            BinaryDocKind::Pdf => {
                let (txt, _) = extract_and_mask_pdf_bytes(&bytes, &mut collect)?;
                extracted = txt;
            }
        }
        return Ok(extracted);
    }

    Ok(fs::read_to_string(path)?)
}

fn run_explain(args: &MaskArgs) -> Result<(), RedactError> {
    let masker = build_masker(&args.opts, true)?;
    let input = match &args.input {
        Some(p) if p.as_os_str() != "-" => read_text_for_inspect(p, args.ocr)?,
        _ => read_input(&args.input)?,
    };
    let report = masker.inspect(&input);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

#[derive(Deserialize)]
struct RpcRequest {
    id: Option<serde_json::Value>,
    op: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    json: Option<serde_json::Value>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    packs: Vec<String>,
    #[serde(default)]
    rules: Vec<RuleSpec>,
    #[serde(default)]
    disable_rules: Vec<String>,
    #[serde(default)]
    allow_values: Vec<String>,
    #[serde(default)]
    allow_patterns: Vec<String>,
    #[serde(default)]
    placeholder: Option<String>,
    #[serde(default)]
    include_fields: Vec<String>,
    #[serde(default)]
    exclude_fields: Vec<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    include_spans: bool,
    #[serde(default)]
    plugin_cmds: Vec<String>,
    #[serde(default)]
    input_path: Option<String>,
    #[serde(default)]
    output_path: Option<String>,
    #[serde(default)]
    strip_metadata: bool,
    #[serde(default)]
    ocr: bool,
}

#[derive(Serialize)]
struct RpcResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    json: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<redact_core::MaskReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_serve_stdio() -> Result<(), RedactError> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let mut cache: std::collections::HashMap<String, Masker> = std::collections::HashMap::new();
    #[cfg(feature = "vault")]
    let mut vault: Option<Vault> = None;

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let req: RpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = RpcResponse {
                    id: None,
                    ok: false,
                    text: None,
                    json: None,
                    report: None,
                    error: Some(format!("invalid request JSON: {e}")),
                };
                writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap())?;
                stdout.flush()?;
                continue;
            }
        };

        let id = req.id.clone();
        let res = (|| -> Result<RpcResponse, RedactError> {
            if req.op == "unmask" {
                #[cfg(feature = "vault")]
                {
                    let text = req.text.unwrap_or_default();
                    let session = req.session.as_deref().unwrap_or("default");
                    if vault.is_none() {
                        vault = Some(Vault::open_default()?);
                    }
                    let outcome = Masker::unmask_str(&text, session, vault.as_ref().unwrap())?;
                    return Ok(RpcResponse {
                        id: id.clone(),
                        ok: true,
                        text: Some(outcome.text.into_owned()),
                        json: None,
                        report: Some(outcome.report),
                        error: None,
                    });
                }
                #[cfg(not(feature = "vault"))]
                return Err(RedactError::Config("built without vault feature".into()));
            }

            let cache_key = serde_json::to_string(&(
                &req.preset,
                &req.packs,
                &req.rules,
                &req.disable_rules,
                &req.allow_values,
                &req.allow_patterns,
                &req.placeholder,
                &req.plugin_cmds,
                req.include_spans,
            ))
            .unwrap_or_default();

            if !cache.contains_key(&cache_key) {
                let mut b = MaskerBuilder::new().include_spans(req.include_spans);
                if let Some(ref p) = req.preset {
                    b = b.use_preset(p)?;
                } else if req.packs.is_empty() && req.rules.is_empty() && req.plugin_cmds.is_empty() {
                    b = b.use_preset("default")?;
                }
                for p in &req.packs {
                    b = b.use_pack(p)?;
                }
                for rule in req.rules {
                    b = b.add_rule(rule);
                }
                for d in req.disable_rules {
                    b = b.disable_rule(d);
                }
                for v in req.allow_values {
                    b = b.allow_value(v);
                }
                for pat in req.allow_patterns {
                    b = b.allow_pattern(pat);
                }
                if let Some(tpl) = req.placeholder {
                    b = b.mode(MaskMode::RedactTemplate(tpl));
                }
                for (idx, cmd) in req.plugin_cmds.iter().enumerate() {
                    let plugin = ExternalCommandPlugin::from_command_line(
                        format!("rpc-plugin-{}", idx + 1),
                        cmd,
                    )?;
                    b = b.add_plugin(plugin);
                }
                if cache.len() >= 32 {
                    cache.clear();
                }
                cache.insert(cache_key.clone(), b.build()?);
            }
            let masker = cache.get(&cache_key).unwrap();

            let tokenize = req.mode.as_deref() == Some("tokenize");
            let session = req.session.as_deref().unwrap_or("default");

            match req.op.as_str() {
                "mask" => {
                    let text = req.text.unwrap_or_default();
                    let outcome = if tokenize {
                        #[cfg(feature = "vault")]
                        {
                            if vault.is_none() {
                                vault = Some(Vault::open_default()?);
                            }
                            masker.mask_str_with_store(&text, session, vault.as_mut().unwrap())?
                        }
                        #[cfg(not(feature = "vault"))]
                        return Err(RedactError::Config("built without vault feature".into()));
                    } else {
                        masker.mask_str(&text)
                    };
                    Ok(RpcResponse {
                        id: id.clone(),
                        ok: true,
                        text: Some(outcome.text.into_owned()),
                        json: None,
                        report: Some(outcome.report),
                        error: None,
                    })
                }
                "mask_json" => {
                    let mut val = req.json.unwrap_or(serde_json::Value::Null);
                    let policy = if req.include_fields.is_empty() && req.exclude_fields.is_empty() {
                        JsonPolicy::safe_defaults()
                    } else {
                        JsonPolicy {
                            include_fields: req.include_fields,
                            exclude_fields: req.exclude_fields,
                        }
                    };
                    let report = if tokenize {
                        #[cfg(feature = "vault")]
                        {
                            if vault.is_none() {
                                vault = Some(Vault::open_default()?);
                            }
                            masker.mask_json_with_store(
                                &mut val,
                                &policy,
                                session,
                                vault.as_mut().unwrap(),
                            )?
                        }
                        #[cfg(not(feature = "vault"))]
                        return Err(RedactError::Config("built without vault feature".into()));
                    } else {
                        masker.mask_json(&mut val, &policy)
                    };
                    Ok(RpcResponse {
                        id: id.clone(),
                        ok: true,
                        text: None,
                        json: Some(val),
                        report: Some(report),
                        error: None,
                    })
                }
                "check" | "inspect" => {
                    let text = req.text.unwrap_or_default();
                    let report = masker.inspect(&text);
                    Ok(RpcResponse {
                        id: id.clone(),
                        ok: true,
                        text: None,
                        json: None,
                        report: Some(report),
                        error: None,
                    })
                }
                "mask_file" => {
                    let inp = PathBuf::from(req.input_path.ok_or_else(|| {
                        RedactError::Config("mask_file requires input_path".into())
                    })?);
                    let out_p = req.output_path.map(PathBuf::from);
                    #[cfg(feature = "ocr")]
                    if req.ocr && is_image_path(&inp) {
                        let extracted = ocr_image_file(&inp)?;
                        let outcome = if tokenize {
                            #[cfg(feature = "vault")]
                            {
                                if vault.is_none() {
                                    vault = Some(Vault::open_default()?);
                                }
                                masker.mask_str_with_store(&extracted, session, vault.as_mut().unwrap())?
                            }
                            #[cfg(not(feature = "vault"))]
                            return Err(RedactError::Config("built without vault feature".into()));
                        } else {
                            masker.mask_str(&extracted)
                        };
                        if let Some(ref p) = out_p {
                            fs::write(p, outcome.text.as_bytes())?;
                        }
                        return Ok(RpcResponse {
                            id: id.clone(),
                            ok: true,
                            text: Some(outcome.text.into_owned()),
                            json: None,
                            report: Some(outcome.report),
                            error: None,
                        });
                    }
                    #[cfg(feature = "files")]
                    if let Some(kind) = BinaryDocKind::from_path(&inp) {
                        let raw = fs::read(&inp)?;
                        let opts = OfficeOptions {
                            strip_metadata: req.strip_metadata,
                        };
                        if tokenize {
                            #[cfg(feature = "vault")]
                            if vault.is_none() {
                                vault = Some(Vault::open_default()?);
                            }
                        }
                        let mut xform = |s: &str| -> Result<redact_core::TransformResult, RedactError> {
                            if tokenize {
                                #[cfg(feature = "vault")]
                                {
                                    Ok(masker
                                        .mask_str_with_store(s, session, vault.as_mut().unwrap())?
                                        .into())
                                }
                                #[cfg(not(feature = "vault"))]
                                Err(RedactError::Config("built without vault feature".into()))
                            } else {
                                Ok(masker.mask_str(s).into())
                            }
                        };
                        return match kind {
                            BinaryDocKind::Docx => {
                                let dest = out_p.ok_or_else(|| {
                                    RedactError::Config("mask_file(.docx) requires output_path".into())
                                })?;
                                let (out_bytes, report) =
                                    transform_docx_bytes(&raw, &opts, &mut xform)?;
                                fs::write(&dest, out_bytes)?;
                                Ok(RpcResponse {
                                    id: id.clone(),
                                    ok: true,
                                    text: None,
                                    json: None,
                                    report: Some(report),
                                    error: None,
                                })
                            }
                            BinaryDocKind::Xlsx => {
                                let dest = out_p.ok_or_else(|| {
                                    RedactError::Config("mask_file(.xlsx) requires output_path".into())
                                })?;
                                let (out_bytes, report) =
                                    transform_xlsx_bytes(&raw, &opts, &mut xform)?;
                                fs::write(&dest, out_bytes)?;
                                Ok(RpcResponse {
                                    id: id.clone(),
                                    ok: true,
                                    text: None,
                                    json: None,
                                    report: Some(report),
                                    error: None,
                                })
                            }
                            BinaryDocKind::Pdf => {
                                let (text, report) = extract_and_mask_pdf_bytes(&raw, &mut xform)?;
                                if let Some(ref dest) = out_p {
                                    fs::write(dest, &text)?;
                                }
                                Ok(RpcResponse {
                                    id: id.clone(),
                                    ok: true,
                                    text: Some(text),
                                    json: None,
                                    report: Some(report),
                                    error: None,
                                })
                            }
                        };
                    }
                    let raw = fs::read_to_string(&inp)?;
                    let outcome = masker.mask_str(&raw);
                    if let Some(ref dest) = out_p {
                        fs::write(dest, outcome.text.as_bytes())?;
                    }
                    Ok(RpcResponse {
                        id: id.clone(),
                        ok: true,
                        text: Some(outcome.text.into_owned()),
                        json: None,
                        report: Some(outcome.report),
                        error: None,
                    })
                }
                other => Err(RedactError::Config(format!("unknown op '{other}'"))),
            }
        })();

        let resp = match res {
            Ok(r) => r,
            Err(e) => RpcResponse {
                id,
                ok: false,
                text: None,
                json: None,
                report: None,
                error: Some(e.to_string()),
            },
        };
        writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap())?;
        stdout.flush()?;
    }
    Ok(())
}

fn main() -> ExitCode {
    // Support bare `--version` outputting only semver for fast installer verification.
    if std::env::args().nth(1).as_deref() == Some("--version") && std::env::args().len() == 2 {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let cli = Cli::parse();
    let result: Result<ExitCode, RedactError> = match cli.command {
        None => run_mask(&cli.mask).map(|()| ExitCode::SUCCESS),
        Some(Commands::Mask(args)) => run_mask(&args).map(|()| ExitCode::SUCCESS),
        Some(Commands::Unmask(args)) => run_unmask(&args).map(|()| ExitCode::SUCCESS),
        Some(Commands::Check(args)) => run_check(&args).map(|found| {
            if found {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }),
        Some(Commands::Explain(args)) => run_explain(&args).map(|()| ExitCode::SUCCESS),
        Some(Commands::Presets { json }) => {
            let list: Vec<_> = builtin_registry().presets().cloned().collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&list).unwrap());
            } else {
                for p in list {
                    println!(
                        "{:<12} [{}] - {}",
                        p.id,
                        p.packs.join(", "),
                        p.description
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Packs { json }) => {
            let list: Vec<_> = builtin_registry()
                .packs()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id,
                        "rules": p.rules.len(),
                        "description": p.description,
                    })
                })
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&list).unwrap());
            } else {
                for p in builtin_registry().packs() {
                    println!(
                        "{:<14} ({:>2} rules) - {}",
                        p.id,
                        p.rules.len(),
                        p.description
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Rules { preset, pack, json }) => {
            let reg = builtin_registry();
            let mut rules = Vec::new();
            if !pack.is_empty() {
                for id in &pack {
                    match reg.pack(id) {
                        Some(p) => rules.extend(p.rules.clone()),
                        None => {
                            eprintln!("error: unknown pack '{id}'");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            } else if let Some(pr) = reg.preset(&preset) {
                for pid in &pr.packs {
                    if let Some(p) = reg.pack(pid) {
                        rules.extend(p.rules.clone());
                    }
                }
            } else {
                eprintln!("error: unknown preset '{preset}'");
                return ExitCode::FAILURE;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rules).unwrap());
            } else {
                for r in rules {
                    println!("{:<24} {:<14} p={}", r.id, r.category, r.priority);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Sessions { action }) => {
            #[cfg(feature = "vault")]
            {
                (|| -> Result<ExitCode, RedactError> {
                    let vault = Vault::open_default()?;
                    match action {
                        SessionAction::List { json } => {
                            let sessions = vault.list_sessions()?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(&sessions).unwrap());
                            } else if sessions.is_empty() {
                                println!("No sessions stored.");
                            } else {
                                for s in sessions {
                                    println!("{:<24} {} token(s)", s.session, s.count);
                                }
                            }
                        }
                        SessionAction::Delete { session } => {
                            let n = vault.delete_session(&session)?;
                            println!("Deleted {n} token(s) from session '{session}'.");
                        }
                        SessionAction::Purge => {
                            let n = vault.purge()?;
                            println!("Purged {n} token(s) across all sessions.");
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                })()
            }
            #[cfg(not(feature = "vault"))]
            {
                let _ = action;
                Err(RedactError::Config("built without vault feature".into()))
            }
        }
        Some(Commands::ServeStdio) => run_serve_stdio().map(|()| ExitCode::SUCCESS),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
