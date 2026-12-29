import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  check,
  createMasker,
  listPacks,
  listPresets,
  mask,
  maskJson,
  resolveBinary,
  unmask,
} from "../lib/index.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("resolves native binary and lists built-in packs and presets", () => {
  const bin = resolveBinary();
  assert.ok(fs.existsSync(bin));
  const packs = listPacks();
  assert.ok(packs.some((p) => p.id === "secrets"));
  assert.ok(packs.some((p) => p.id === "pii-strict"));
  const presets = listPresets();
  assert.ok(presets.some((p) => p.id === "default"));
});

test("masks plain text with built-in packs and custom rules", () => {
  const res = mask("Token ghp_1234567890abcdef1234567890abcdef1234 for EMP-004219 on PROJ-99", {
    packs: ["secrets"],
    rules: [{ category: "EMPLOYEE_ID", pattern: /\bEMP-\d{6}\b/ }],
    allowPatterns: [/\bPROJ-\d+\b/],
  });
  assert.equal(
    res.text,
    "Token [REDACTED:GITHUB_TOKEN] for [REDACTED:EMPLOYEE_ID] on PROJ-99",
  );
  assert.equal(res.report.total, 2);
});

test("masks JSON values while keeping excluded machine keys intact", () => {
  const res = maskJson(
    {
      id: "doc-123",
      url: "https://example.com/a@b.com",
      body: "Email alice@example.com with key sk-ant-api03-1234567890abcdef1234567890",
    },
    { preset: "pii" },
  );
  assert.equal(res.value.id, "doc-123");
  assert.equal(res.value.url, "https://example.com/a@b.com");
  assert.equal(
    res.value.body,
    "Email [REDACTED:EMAIL] with key [REDACTED:API_KEY]",
  );
  assert.equal(res.report.total, 2);
});

test("check reports spans without rewriting text", () => {
  const report = check("Reach me at bob@example.com", { packs: ["pii-contact"] });
  assert.equal(report.total, 1);
  assert.equal(report.spans[0].category, "EMAIL");
});

test("persistent createMasker worker handles batch calls and reversible tokenize/unmask", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "redact-node-test-"));
  const prevVault = process.env.REDACT_VAULT_PATH;
  process.env.REDACT_VAULT_PATH = path.join(tmpDir, "vault.db");

  const worker = createMasker({ packs: ["secrets", "pii-contact"] });
  try {
    const a = await worker.mask("Mail alice@example.com", {
      mode: "tokenize",
      session: "node-sess",
    });
    assert.equal(a.text, "Mail [EMAIL_1]");

    const b = await worker.mask("Repeat alice@example.com and bob@example.com", {
      mode: "tokenize",
      session: "node-sess",
    });
    assert.equal(b.text, "Repeat [EMAIL_1] and [EMAIL_2]");

    const restored = await worker.unmask("Hello [EMAIL_1] and \\[EMAIL\\_2\\]", {
      session: "node-sess",
    });
    assert.equal(restored.text, "Hello alice@example.com and bob@example.com");

    // Also verify top-level sync unmask against the same vault
    const syncBack = unmask("Sync [EMAIL_1]", { session: "node-sess" });
    assert.equal(syncBack.text, "Sync alice@example.com");
  } finally {
    worker.close();
    if (prevVault === undefined) delete process.env.REDACT_VAULT_PATH;
    else process.env.REDACT_VAULT_PATH = prevVault;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI bin launcher masks stdin and check returns exit code 2 on leak", () => {
  const binScript = path.join(root, "bin", "redact.js");
  const masked = spawnSync(process.execPath, [binScript, "--pack", "secrets"], {
    input: "token=ghp_1234567890abcdef1234567890abcdef1234",
    encoding: "utf8",
  });
  assert.equal(masked.status, 0);
  assert.equal(masked.stdout, "token=[REDACTED:GITHUB_TOKEN]");

  const leaked = spawnSync(process.execPath, [binScript, "check", "--pack", "secrets"], {
    input: "token=ghp_1234567890abcdef1234567890abcdef1234",
    encoding: "utf8",
  });
  assert.equal(leaked.status, 2);
});
