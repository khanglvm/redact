# Changelog

## 0.1.0

- Initial open-source release of `@khanglvm/redact` (`redact` CLI, `redact-core` Rust library, and Node.js/TypeScript SDK).
- Plugin/pack architecture with reusable built-in packs (`secrets`, `credentials`, `pii-strict`, `pii-contact`, `pii-vn`, `pii-us`, `pii-jp`, `names-vn`, `network`) and presets (`default`, `secrets`, `pii`, `strict`).
- Extensible via TOML/JSON pack files, inline regex/dictionary rules, allowlists, and Rust `DetectorPlugin`.
- JSON field-policy masking, constant-memory streaming mode, and optional AES-256-GCM encrypted SQLite vault for reversible `tokenize` and `unmask`.
