# AGENTS.md

- Keep `@khanglvm/redact` generic and vendor-neutral. Never add employer, client, or private internal references.
- Built-in patterns live in `src/packs.rs` as standard `PackSpec` entries in `Registry` using the same schema as consumer plugins.
- Keep `regex` linear-time (no backtracking PCRE crates). Implement boundary checks in Rust on match offsets.
- Keep `default-features = false` compiling cleanly with zero CLI or SQLite dependencies so Rust CLIs can embed `redact-core` cheaply.

## Docs

`docs/` is the source of truth for this tool's documentation. docs.khangle.dev publishes the pages `docs/meta.json` lists, and llms.txt is built from the same pages for coding agents. The contract is in https://github.com/khanglvm/docs/blob/main/docs/CONTRACT.md.

- When a change adds, removes or changes a command, flag, option, config key, output format, exported API or default, update the docs page that covers it in the same commit. Add a page and list it in `docs/meta.json` when none covers it.
- Keep `docs/agents.md` exact: commands, flags, output shapes and limits, written for a coding agent.
- README sections between `<!-- docs:begin PAGE -->` and `<!-- docs:end -->` are generated. Edit the page in `docs/`, then run `node scripts/docs-readme.mjs`.
- Run `node scripts/docs-readme.mjs --check` before committing. CI runs the same check.
- Do not move or rename a published page without updating `docs/meta.json` and links to it.
- A change is finished when GitHub, docs.khangle.dev and the npm page all show it. npm takes the README only from a published version, so a change to README.md ships with a new version (see Releases). After pushing and releasing, run `node scripts/docs-surfaces.mjs` until it exits 0.

## Releases

- Keep `Cargo.toml` and `package.json` versions in sync and update `CHANGELOG.md`.
- Run `cargo test --locked`, `cargo check --locked --no-default-features`, `node --test tests/node.test.mjs`, and `node scripts/docs-readme.mjs --check` before pushing.
- Pushing a version bump in `package.json` to `main` (or pushing a matching `v<version>` tag) triggers `.github/workflows/npm-auto-publish.yml`, which builds all 5 platform binaries, publishes the GitHub Release, publishes `@khanglvm/redact` via npm OIDC trusted publishing, and refreshes `docs.khangle.dev`.
