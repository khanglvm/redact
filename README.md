# @khanglvm/redact

Fast, extendable Rust CLI, library, and Node.js SDK for masking sensitive data before AI agents or downstream tools read it. Built-in rule packs and custom consumer packs share the same plugin schema.

Full documentation lives at [docs.khangle.dev/redact](https://docs.khangle.dev/redact) (and in [`docs/`](docs/index.md)).

## Install

<!-- docs:begin install.md -->
Install `@khanglvm/redact` as a global CLI, a Node.js dependency, or an embedded Rust crate.

### CLI and Node.js SDK

```bash
npm install -g @khanglvm/redact
```

Or add it to a Node.js project:

```bash
npm install @khanglvm/redact
```

`npm install` downloads the SHA-256 verified native binary for macOS (`arm64`, `x64`), Linux (`x64`, `arm64`), or Windows (`x64`) from GitHub Releases. If a prebuilt binary is unavailable for your platform and Rust is installed, `postinstall` builds from source with `cargo build --release --locked`.

### Rust crate

Add `redact-core` to `Cargo.toml`. Disabling default features removes `clap` and the SQLite vault dependencies for lightweight in-process embedding:

```toml
redact-core = { git = "https://github.com/khanglvm/redact", tag = "v0.2.0", default-features = false }
```

Enable optional features only when your Rust tool needs them (`vault` for encrypted SQLite tokenization, `files` for DOCX/XLSX/PDF, `ocr` for image OCR):

```toml
redact-core = { git = "https://github.com/khanglvm/redact", tag = "v0.2.0", default-features = false, features = ["vault", "files", "ocr"] }
```

### Agent skill

Install the `redact` skill for Claude Code, Codex, Antigravity, or other `skills`-compatible coding agents:

```bash
npx skills add khanglvm/redact
```
<!-- docs:end -->

## Quick start

<!-- docs:begin quickstart.md -->
Mask plain text, JSON payloads, binary documents, screenshots, or streams in one command, check for leaks in CI, or tokenize values reversibly with a local encrypted vault.

### Mask stdin with the default preset

The `default` preset enables `secrets`, `credentials`, and checksum-validated `pii-strict`:

```bash
echo "token=ghp_1234567890abcdef1234567890abcdef1234" | redact
# token=[REDACTED:GITHUB_TOKEN]
```

### Combine packs, custom rules, and allowlists

Mix built-in packs with inline rules and regex allowlists so project identifiers stay intact:

```bash
cat payload.json | redact \
  --pack secrets \
  --pack pii-contact \
  --rule 'EMPLOYEE_ID=\bEMP-\d{6}\b' \
  --allow '\bPROJ-\d+\b' \
  --json
```

### Mask DOCX, XLSX, PDF, and screenshots

Binary `.docx` and `.xlsx` files are masked in place while preserving layout (including values split across XML runs). Add `--strip-metadata` to scrub author and company metadata. `.pdf` files are extracted to Markdown/text and masked so hidden text layers cannot leak. Pass `--ocr` to extract and mask text from images (in-process Apple Vision on macOS, `tesseract` on Linux and Windows):

```bash
redact -i report.docx -o report.masked.docx --preset pii --strip-metadata
redact -i sheet.xlsx -o sheet.masked.xlsx --preset pii --strip-metadata
redact -i resume.pdf -o resume.masked.md --preset pii
redact --ocr -i screenshot.png --preset default --report-stderr
```

### Check for leaks in CI or hooks

`redact check` scans stdin, text files, DOCX/XLSX/PDF documents, and (with `--ocr`) images. It exits `0` when clean and `2` when any rule matches:

```bash
cat output.txt | redact check --preset pii --json
redact check --preset pii --json report.docx sheet.xlsx
```

### Reversible tokenization

Use `--mode tokenize` to replace matches with deterministic session tokens (`[EMAIL_1]`) stored in an AES-256-GCM encrypted SQLite WAL vault (`~/.config/redact/vault.db`, override with `REDACT_VAULT_PATH`), then restore them later in text, `.docx`, or `.xlsx` files:

```bash
echo "Contact alice@example.com" | redact --pack pii-contact --mode tokenize --session demo
# Contact [EMAIL_1]

echo "Replied to [EMAIL_1]" | redact unmask --session demo
# Replied to alice@example.com

redact -i contract.docx -o contract.tok.docx --preset pii --mode tokenize --session demo
redact unmask -i contract.tok.docx -o contract.restored.docx --session demo
```
<!-- docs:end -->

## Packs, custom rules, and SDKs

Built-in packs (`secrets`, `credentials`, `pii-strict`, `pii-contact`, `pii-vn`, `pii-us`, `pii-jp`, `names-vn`, `network`) and presets (`default`, `secrets`, `pii`, `strict`) can be mixed with TOML/JSON pack files, opt-in external ML/NER detector commands (`--plugin-cmd`), or Rust `DetectorPlugin`s. See [`docs/packs.md`](docs/packs.md), [`docs/reference.md`](docs/reference.md), and [`docs/agents.md`](docs/agents.md).

## Develop

```bash
cargo test --locked
cargo build --release --locked
node --test tests/node.test.mjs
node scripts/docs-readme.mjs --check
```
