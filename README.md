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
redact-core = { git = "https://github.com/khanglvm/redact", tag = "v0.1.1", default-features = false }
```

Enable the `vault` feature when your Rust tool needs reversible `tokenize` and `unmask` backed by the encrypted SQLite store:

```toml
redact-core = { git = "https://github.com/khanglvm/redact", tag = "v0.1.1", default-features = false, features = ["vault"] }
```
<!-- docs:end -->

## Quick start

<!-- docs:begin quickstart.md -->
Mask plain text, JSON payloads, or streams in one command, check for leaks in CI, or tokenize values reversibly with a local encrypted vault.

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

### Check for leaks in CI or hooks

`redact check` exits `0` when clean and `2` when any rule matches:

```bash
cat output.txt | redact check --preset pii --json
```

### Reversible tokenization

Use `--mode tokenize` to replace matches with deterministic session tokens (`[EMAIL_1]`) stored in an AES-256-GCM encrypted SQLite WAL vault (`~/.config/redact/vault.db`, override with `REDACT_VAULT_PATH`), then restore them later:

```bash
echo "Contact alice@example.com" | redact --pack pii-contact --mode tokenize --session demo
# Contact [EMAIL_1]

echo "Replied to [EMAIL_1]" | redact unmask --session demo
# Replied to alice@example.com
```
<!-- docs:end -->

## Packs, custom rules, and SDKs

Built-in packs (`secrets`, `credentials`, `pii-strict`, `pii-contact`, `pii-vn`, `pii-us`, `pii-jp`, `names-vn`, `network`) and presets (`default`, `secrets`, `pii`, `strict`) can be mixed with TOML/JSON pack files or Rust `DetectorPlugin`s. See [`docs/packs.md`](docs/packs.md), [`docs/reference.md`](docs/reference.md), and [`docs/agents.md`](docs/agents.md).

## Develop

```bash
cargo test --locked
cargo build --release --locked
node --test tests/node.test.mjs
node scripts/docs-readme.mjs --check
```
