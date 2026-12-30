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
  maskFile,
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

function buildStoredZip(entries) {
  const crcTable = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[i] = c >>> 0;
  }
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };

  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, content] of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const dataBuf = Buffer.from(content, "utf8");
    const crc = crc32(dataBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    locals.push(local, dataBuf);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centrals.push(central);

    offset += local.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...locals, centralBuf, eocd]);
}

test("maskFile masks plain text and DOCX files via sync and persistent worker APIs", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "redact-file-test-"));
  try {
    const docxIn = path.join(tmpDir, "sample.docx");
    const docxOutSync = path.join(tmpDir, "sample.sync.docx");
    const docxOutAsync = path.join(tmpDir, "sample.async.docx");
    const zipBytes = buildStoredZip([
      [
        "word/document.xml",
        `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Mail alice@example.com</w:t></w:r></w:p></w:body></w:document>`,
      ],
      [
        "docProps/core.xml",
        `<cp:coreProperties><dc:creator>Alice</dc:creator></cp:coreProperties>`,
      ],
    ]);
    fs.writeFileSync(docxIn, zipBytes);

    // Verify redact check catches the leak in the source DOCX (exit 2)
    const binScript = path.join(root, "bin", "redact.js");
    const beforeCheck = spawnSync(process.execPath, [binScript, "check", "--preset", "pii", docxIn], {
      encoding: "utf8",
    });
    assert.equal(beforeCheck.status, 2);

    // Sync maskFile
    maskFile(docxIn, {
      outputPath: docxOutSync,
      preset: "pii",
      stripMetadata: true,
    });
    assert.ok(fs.existsSync(docxOutSync));
    const afterCheck = spawnSync(process.execPath, [binScript, "check", "--preset", "pii", docxOutSync], {
      encoding: "utf8",
    });
    assert.equal(afterCheck.status, 0);

    // Async persistent worker maskFile
    const worker = createMasker({ preset: "pii" });
    try {
      const res = await worker.maskFile(docxIn, {
        outputPath: docxOutAsync,
        stripMetadata: true,
      });
      assert.equal(res.report.total, 1);
      assert.ok(fs.existsSync(docxOutAsync));
    } finally {
      worker.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("pluginCommands delegates to an opt-in external JSON detector", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "redact-plugin-test-"));
  const pluginPath = path.join(tmpDir, "ner.mjs");
  fs.writeFileSync(
    pluginPath,
    `import fs from "node:fs";
const { text } = JSON.parse(fs.readFileSync(0, "utf8"));
const target = "Alice Nguyen";
const idx = text.indexOf(target);
const spans = idx >= 0 ? [{ start: idx, end: idx + target.length, category: "PERSON", offset_unit: "chars" }] : [];
process.stdout.write(JSON.stringify({ spans }));
`,
  );
  try {
    const cmd = `${JSON.stringify(process.execPath)} ${JSON.stringify(pluginPath)}`;
    const syncRes = mask("Gặp Alice Nguyen tại văn phòng", {
      packs: ["secrets"],
      pluginCommands: [cmd],
    });
    assert.equal(syncRes.text, "Gặp [REDACTED:PERSON] tại văn phòng");

    const worker = createMasker({ packs: ["secrets"], pluginCommands: [cmd] });
    try {
      const asyncRes = await worker.mask("Hello Alice Nguyen!");
      assert.equal(asyncRes.text, "Hello [REDACTED:PERSON]!");
    } finally {
      worker.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
