import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const binName = process.platform === "win32" ? "redact.exe" : "redact";

export function resolveBinary() {
  const candidates = [
    process.env.REDACT_BIN,
    path.join(root, "bin", "native", binName),
    path.join(root, "target", "release", binName),
    path.join(root, "target", "debug", binName),
    path.join(os.homedir(), ".local", "bin", binName),
    path.join(os.homedir(), ".cargo", "bin", binName),
  ].filter(Boolean);

  for (const p of candidates) {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      if (fs.statSync(p).isFile()) return p;
    } catch {}
  }
  throw new Error(
    "Native `redact` binary not found. Reinstall `@khanglvm/redact` or run `cargo build --release`.",
  );
}

function normalizeRule(rule, idx) {
  return {
    id: rule.id || `js-rule-${idx + 1}`,
    category: String(rule.category || "CUSTOM").toUpperCase(),
    kind: rule.kind || (rule.entries ? "dictionary" : "regex"),
    enabled: rule.enabled !== false,
    priority: rule.priority ?? 0,
    pattern: rule.pattern instanceof RegExp ? rule.pattern.source : rule.pattern ?? null,
    case_insensitive:
      rule.caseInsensitive ?? (rule.pattern instanceof RegExp ? rule.pattern.ignoreCase : false),
    multiline: rule.multiline ?? (rule.pattern instanceof RegExp ? rule.pattern.multiline : false),
    capture_group: rule.captureGroup ?? null,
    boundary: rule.boundary || "none",
    entries: rule.entries || [],
    keywords: rule.keywords || [],
    window: rule.window ?? 48,
    side: rule.side || "before",
    not_near: rule.notNear || [],
    exclude: rule.exclude || [],
    validator: rule.validator ?? null,
    min_entropy: rule.minEntropy ?? null,
    triggers: rule.triggers || [],
  };
}

function toRpcBase(options = {}) {
  return {
    preset: options.preset ?? null,
    packs: options.packs || [],
    rules: (options.rules || []).map(normalizeRule),
    disable_rules: options.disableRules || [],
    allow_values: options.allowValues || [],
    allow_patterns: (options.allowPatterns || []).map((p) => (p instanceof RegExp ? p.source : p)),
    placeholder: options.placeholder ?? null,
    include_fields: options.includeFields || [],
    exclude_fields: options.excludeFields || [],
    mode: options.mode || "redact",
    session: options.session || "default",
    include_spans: Boolean(options.includeSpans),
    plugin_cmds: options.pluginCommands || [],
    strip_metadata: Boolean(options.stripMetadata),
    ocr: Boolean(options.ocr),
  };
}

function callOnceSync(payload) {
  const bin = resolveBinary();
  const res = spawnSync(bin, ["serve-stdio"], {
    input: `${JSON.stringify(payload)}\n`,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  const line = (res.stdout || "").trim().split("\n")[0];
  if (!line) {
    throw new Error(res.stderr?.trim() || `redact exited with status ${res.status}`);
  }
  const parsed = JSON.parse(line);
  if (!parsed.ok) throw new Error(parsed.error || "redact request failed");
  return parsed;
}

/**
 * Masks sensitive values in plain text synchronously.
 */
export function mask(text, options = {}) {
  const resp = callOnceSync({ op: "mask", text, ...toRpcBase(options) });
  return { text: resp.text, report: resp.report };
}

/**
 * Masks string leaves in a JSON value synchronously while respecting field policies.
 */
export function maskJson(value, options = {}) {
  const resp = callOnceSync({ op: "mask_json", json: value, ...toRpcBase(options) });
  return { value: resp.json, report: resp.report };
}

/**
 * Scans text and returns match spans without modifying the input.
 */
export function check(text, options = {}) {
  const resp = callOnceSync({ op: "check", text, ...toRpcBase({ ...options, includeSpans: true }) });
  return resp.report;
}

/**
 * Restores tokenized placeholders from a named session synchronously.
 */
export function unmask(text, { session = "default" } = {}) {
  const resp = callOnceSync({ op: "unmask", text, session });
  return { text: resp.text, report: resp.report };
}

function normalizeMaskFileArgs(outputPathOrOptions, maybeOptions) {
  if (outputPathOrOptions && typeof outputPathOrOptions === "object") {
    const { outputPath = null, ...rest } = outputPathOrOptions;
    return { outputPath, options: rest };
  }
  return { outputPath: outputPathOrOptions ?? null, options: maybeOptions || {} };
}

/**
 * Masks a text, DOCX, XLSX, PDF, or image (with `{ ocr: true }`) file synchronously.
 * Accepts either `maskFile(input, outputPath, options)` or `maskFile(input, { outputPath, ...options })`.
 */
export function maskFile(inputPath, outputPathOrOptions = null, maybeOptions = {}) {
  const { outputPath, options } = normalizeMaskFileArgs(outputPathOrOptions, maybeOptions);
  const resp = callOnceSync({
    op: "mask_file",
    input_path: inputPath,
    output_path: outputPath,
    ...toRpcBase(options),
  });
  return { text: resp.text ?? null, report: resp.report };
}

/**
 * Lists built-in reusable packs.
 */
export function listPacks() {
  const out = spawnSync(resolveBinary(), ["packs", "--json"], { encoding: "utf8" });
  if (out.status !== 0) throw new Error(out.stderr || "failed to list packs");
  return JSON.parse(out.stdout);
}

/**
 * Lists built-in presets.
 */
export function listPresets() {
  const out = spawnSync(resolveBinary(), ["presets", "--json"], { encoding: "utf8" });
  if (out.status !== 0) throw new Error(out.stderr || "failed to list presets");
  return JSON.parse(out.stdout);
}

/**
 * Creates a reusable async masker backed by a persistent native Rust worker process
 * for high-throughput, sub-millisecond calls without per-call process spawn overhead.
 */
export function createMasker(defaultOptions = {}) {
  const child = spawn(resolveBinary(), ["serve-stdio"], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  child.unref();

  const rl = readline.createInterface({ input: child.stdout });
  let nextId = 1;
  const pending = new Map();

  rl.on("line", (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const slot = pending.get(msg.id);
    if (!slot) return;
    pending.delete(msg.id);
    if (msg.ok) slot.resolve(msg);
    else slot.reject(new Error(msg.error || "redact worker error"));
  });

  child.on("exit", (code) => {
    for (const [, slot] of pending) {
      slot.reject(new Error(`redact worker exited unexpectedly (${code})`));
    }
    pending.clear();
  });

  function send(payload) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      child.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
    });
  }

  return {
    async mask(text, overrides = {}) {
      const resp = await send({ op: "mask", text, ...toRpcBase({ ...defaultOptions, ...overrides }) });
      return { text: resp.text, report: resp.report };
    },
    async maskJson(value, overrides = {}) {
      const resp = await send({
        op: "mask_json",
        json: value,
        ...toRpcBase({ ...defaultOptions, ...overrides }),
      });
      return { value: resp.json, report: resp.report };
    },
    async check(text, overrides = {}) {
      const resp = await send({
        op: "check",
        text,
        ...toRpcBase({ ...defaultOptions, ...overrides, includeSpans: true }),
      });
      return resp.report;
    },
    async unmask(text, { session = defaultOptions.session || "default" } = {}) {
      const resp = await send({ op: "unmask", text, session });
      return { text: resp.text, report: resp.report };
    },
    async maskFile(inputPath, outputPathOrOptions = null, maybeOverrides = {}) {
      const { outputPath, options: overrides } = normalizeMaskFileArgs(
        outputPathOrOptions,
        maybeOverrides,
      );
      const resp = await send({
        op: "mask_file",
        input_path: inputPath,
        output_path: outputPath,
        ...toRpcBase({ ...defaultOptions, ...overrides }),
      });
      return { text: resp.text ?? null, report: resp.report };
    },
    close() {
      rl.close();
      child.stdin.end();
      child.kill();
    },
  };
}
