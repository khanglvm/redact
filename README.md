# @khanglvm/redact

Fast, extendable Rust CLI, library, and Node.js SDK for masking sensitive data before AI agents or downstream tools read it. Built-in rule packs and custom consumer packs share the same plugin schema.

## Install

```bash
npm install -g @khanglvm/redact
```

Or add the Rust library directly in `Cargo.toml` (disable default features to omit `clap` and the SQLite vault):

```toml
redact-core = { git = "https://github.com/khanglvm/redact", tag = "v0.1.0", default-features = false }
```

## Quick start

Mask stdin with the default preset (`secrets`, `credentials`, and checksum-validated PII):

```bash
echo "token=ghp_1234567890abcdef1234567890abcdef1234" | redact
# token=[REDACTED:GITHUB_TOKEN]
```

Combine specific packs, custom rules, and allowlists:

```bash
cat payload.json | redact \
  --pack secrets \
  --pack pii-contact \
  --rule 'EMPLOYEE_ID=\bEMP-\d{6}\b' \
  --allow '\bPROJ-\d+\b' \
  --json
```

Check input in CI or hooks (exits `2` when sensitive content is detected):

```bash
cat output.txt | redact check --preset pii --json
```

Tokenize reversibly with an encrypted local SQLite vault (AES-256-GCM) and restore later:

```bash
echo "Contact alice@example.com" | redact --pack pii-contact --mode tokenize --session demo
# Contact [EMAIL_1]

echo "Replied to [EMAIL_1]" | redact unmask --session demo
# Replied to alice@example.com
```

## Built-in packs and presets

List packs or presets at any time with `redact packs` and `redact presets`.

| Pack | Covers |
| :--- | :--- |
| `secrets` | API keys, cloud/git/npm/Stripe/Slack tokens, JWTs, PEM private keys, auth headers, DB URIs, `.env` secrets |
| `credentials` | HTTP cookies, inline password assignments, OTP/TOTP seeds |
| `pii-strict` | Payment cards (Luhn), IBAN (mod-97), labeled passports and bank accounts |
| `pii-contact` | Emails, E.164 international phones, labeled dates of birth and salary |
| `pii-vn` | Vietnamese CCCD (province validated), CMND, mobile numbers, MST tax IDs, addresses |
| `pii-us` | US Social Security Numbers (SSN) |
| `pii-jp` | Japanese My Number (labeled) and postal codes |
| `names-vn` | Vietnamese syllable-validated names and labeled person names (opt-in) |
| `network` | Private RFC1918 IPv4 addresses and local OS user home paths (opt-in) |

Presets compose these packs: `default` (`secrets`, `credentials`, `pii-strict`), `secrets` (`secrets`, `credentials`), `pii` (secrets, credentials, contact, and regional ID packs), and `strict` (all packs).

## Extend with custom packs

Create a TOML or JSON pack file (see [`examples/custom-pack.toml`](examples/custom-pack.toml)) and pass it via `--pack ./my-pack.toml`, or drop it into `~/.config/redact/packs/` so `redact` loads it by ID.

```toml
id = "acme-custom"
extends = ["secrets", "credentials"]
allow_patterns = ['\bPROJ-\d+\b']

[[rules]]
id = "employee-id"
category = "EMPLOYEE_ID"
pattern = '\bEMP-\d{6}\b'
priority = 0
```

## Use from Rust or Node.js

Rust consumers get in-process, linear-time matching (`regex` DFA/NFA and `aho-corasick`) with zero heap allocation on clean text (`Cow::Borrowed`):

```rust
use redact_core::{JsonPolicy, Masker, RuleSpec};

let masker = Masker::builder()
    .use_preset("default")?
    .add_rule(RuleSpec::regex("emp-id", "EMPLOYEE_ID", r"\bEMP-\d{6}\b"))
    .allow_pattern(r"\bPROJ-\d+\b")
    .build()?;

let out = masker.mask_str("PROJ-42 EMP-102938");
assert_eq!(out.text, "PROJ-42 [REDACTED:EMPLOYEE_ID]");
```

Rust callers can also implement `DetectorPlugin` for custom programmatic detection logic.

Node.js and TypeScript consumers can call `mask`, `maskJson`, `check`, `unmask`, or keep a warm native worker with `createMasker`:

```js
import { createMasker } from "@khanglvm/redact";

const masker = createMasker({
  packs: ["secrets", "pii-contact"],
  rules: [{ category: "EMPLOYEE_ID", pattern: /\bEMP-\d{6}\b/ }],
  allowPatterns: [/\bPROJ-\d+\b/],
});

const { text, report } = await masker.mask("PROJ-12 EMP-102938 alice@example.com");
masker.close();
```

## Develop

```bash
cargo test --locked
cargo build --release --locked
node --test tests/node.test.mjs
```

<details>
<summary>Vault, streaming, and binary installation details</summary>

- Reversible tokenization stores entries in `~/.config/redact/vault.db` (override with `REDACT_VAULT_PATH`) using SQLite WAL, AES-256-GCM encryption, and keyed HMAC-SHA256 deterministic lookups. Plaintext values are not written to disk.
- `redact --stream` scans line-by-line in constant memory while buffering multi-line PEM private key blocks.
- `npm install` downloads the SHA-256 verified binary for macOS (`arm64`, `x64`), Linux (`x64`, `arm64`), or Windows (`x64`) from GitHub Releases and falls back to `cargo build --release --locked` when Rust is installed.

</details>
