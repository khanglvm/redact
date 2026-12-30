# @khanglvm/redact

Mask secrets, credentials, and personal data before AI agents or downstream tools read them. `@khanglvm/redact` ships a Rust library (`redact-core`), a standalone CLI (`redact`), and a Node.js and TypeScript SDK backed by the same linear-time matching engine.

Built-in rule packs and custom consumer packs use the same plugin schema, so any CLI or pipeline can combine built-in detection with domain-specific patterns and allowlists.

## Where to start

- [Install](install.md) the CLI, Rust library, or Node.js SDK.
- Run your first redaction and reversible tokenization in the [Quick start](quickstart.md).
- Compose built-in packs or author reusable TOML/JSON plugins in [Packs and custom rules](packs.md).
- Look up every CLI command, flag, and SDK method in the [Reference](reference.md).
- Wire it into coding agents and wrapper CLIs with the [For agents](agents.md) guide.
