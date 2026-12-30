# Changelog

## 0.2.0

- Add opt-in pure-Rust binary document masking (`files` feature): in-place format-preserving `.docx` and `.xlsx` masking, metadata stripping (`--strip-metadata`), reversible `.docx`/`.xlsx` `unmask`, and pure-Rust `.pdf` text extraction + masking.
- Add opt-in image OCR (`--ocr`, `ocr` feature): in-process Apple Vision on macOS and `tesseract` fallback on Linux/Windows for `mask`, `check`, and `explain`.
- Add opt-in external detector plugin protocol (`--plugin-cmd` / `[[plugins]]` / `ExternalCommandPlugin`) so local ML/NER sidecars plug into `Masker` over JSON stdin/stdout with zero overhead when unused.
- Expose `maskFile` in the Node.js/TypeScript SDK (`lib/index.mjs`, `lib/index.d.ts`).
- Ship installable agent skill at `skills/redact/SKILL.md` (`npx skills add khanglvm/redact`).

## 0.1.1

- Add `docs/` pages, `docs/meta.json`, `scripts/docs-readme.mjs`, `scripts/docs-surfaces.mjs`, and `.github/workflows/docs.yml` for `docs.khangle.dev` doc sync.
- Update `README.md` with generated doc blocks and `docs.khangle.dev/redact` link.

## 0.1.0

- Initial open-source release of `@khanglvm/redact` (`redact` CLI, `redact-core` Rust library, and Node.js/TypeScript SDK).
- Plugin/pack architecture with reusable built-in packs (`secrets`, `credentials`, `pii-strict`, `pii-contact`, `pii-vn`, `pii-us`, `pii-jp`, `names-vn`, `network`) and presets (`default`, `secrets`, `pii`, `strict`).
- Extensible via TOML/JSON pack files, inline regex/dictionary rules, allowlists, and Rust `DetectorPlugin`.
- JSON field-policy masking, constant-memory streaming mode, and optional AES-256-GCM encrypted SQLite vault for reversible `tokenize` and `unmask`.
