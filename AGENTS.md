# AGENTS.md

- Keep `@khanglvm/redact` generic and vendor-neutral. Never add employer, client, or private internal references.
- Built-in patterns live in `src/packs.rs` as standard `PackSpec` entries in `Registry` using the same schema as consumer plugins.
- Keep `regex` linear-time (no backtracking PCRE crates). Implement boundary checks in Rust on match offsets.
- Keep `default-features = false` compiling cleanly with zero CLI or SQLite dependencies so Rust CLIs can embed `redact-core` cheaply.
- Keep `Cargo.toml` and `package.json` versions in sync. Run `cargo test --locked`, `cargo check --locked --no-default-features`, and `node --test tests/node.test.mjs` before pushing.
