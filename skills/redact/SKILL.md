---
name: redact
description: Mask secrets, credentials, and personal data with `@khanglvm/redact` before content enters an AI agent context, and restore reversible session tokens when needed. Use when sanitizing CLI outputs, logs, JSON payloads, DOCX/XLSX/PDF documents, screenshots (`--ocr`), building leak checks in CI or hooks, authoring reusable TOML/JSON rule packs, or embedding `redact-core` in Rust/Node tools.
---

# redact

Use `@khanglvm/redact` (`redact` CLI, `redact-core` Rust crate, `@khanglvm/redact` Node.js SDK) to mask sensitive values at the tool or file boundary with linear-time matching.

## Install and verify

```bash
npm install -g @khanglvm/redact
redact --version
redact packs
```

## Core workflows

### 1. Mask text, logs, or JSON before reading into context

```bash
# Default preset (secrets, credentials, checksum-validated PII)
some-tool | redact --report-stderr

# Stream multi-megabyte logs in constant memory
cat app.log | redact --stream --preset secrets

# Mask JSON string leaves while preserving machine IDs (id, key, url, sha)
some-api --json | redact --preset default --json --exclude-fields id,key,url,thread_id
```

### 2. Check for leaks in CI or hooks

Exits `0` when clean and `2` when sensitive content matches:

```bash
redact check --preset pii --json path/to/file.txt
redact check --ocr --preset default screenshot.png
```

### 3. Mask binary Office, PDF, and image files (opt-in)

```bash
# In-place format-preserving DOCX and XLSX masking (optional metadata stripping)
redact -i report.docx -o report.masked.docx --preset pii --strip-metadata
redact -i sheet.xlsx -o sheet.masked.xlsx --preset pii --strip-metadata

# Extract and mask PDF text (outputs Markdown/text so hidden PDF layers cannot leak)
redact -i resume.pdf -o resume.masked.md --preset pii

# Opt-in image OCR (Apple Vision on macOS, tesseract on Linux/Windows)
redact --ocr -i screenshot.png --preset default --report-stderr
```

### 4. Reversible tokenization and restore

Uses an AES-256-GCM encrypted SQLite WAL vault (`~/.config/redact/vault.db`, override with `REDACT_VAULT_PATH`):

```bash
# Text
echo "Contact alice@example.com" | redact --pack pii-contact --mode tokenize --session s1
echo "Replied to [EMAIL_1]" | redact unmask --session s1

# Format-preserving DOCX / XLSX round-trip
redact -i offer.docx -o offer.tok.docx --preset pii --mode tokenize --session offer1
redact unmask -i offer.tok.docx -o offer.restored.docx --session offer1
```

### 5. Extend with custom packs, inline rules, or local NER plugins

- Pass built-in pack IDs (`secrets`, `credentials`, `pii-strict`, `pii-contact`, `pii-vn`, `pii-us`, `pii-jp`, `names-vn`, `network`) or a `.toml`/`.json` pack file via `--pack`.
- Add inline regex rules with `--rule 'CATEGORY=REGEX'` and preserve domain IDs with `--allow 'REGEX'`.
- Attach an opt-in external detector (local NER sidecar, Presidio, `privacy-filter.cpp`, or custom script) via `--plugin-cmd '<cmd>'` using the JSON stdin/stdout protocol:
  - Stdin: `{"text":"..."}`
  - Stdout: `{"spans":[{"start":0,"end":12,"category":"PERSON","rule_id":"ner","offset_unit":"bytes"}]}` (`offset_unit` may be `"bytes"` or `"chars"`).

### 6. Embed in Rust or Node.js CLIs

- **Rust (`Cargo.toml`):** depend on `redact-core` with `default-features = false` for zero CLI/SQLite overhead (enable `files`, `ocr`, or `vault` only when needed). Construct one `Masker` with your CLI's allowlists, call `mask_json` / `mask_str`, and print `report.summary_line()` to `stderr`.
- **Node.js / TypeScript:** import `{ mask, maskJson, maskFile, check, unmask, createMasker }` from `@khanglvm/redact`. Use `createMasker()` for repeated async calls over one warm native Rust worker.
