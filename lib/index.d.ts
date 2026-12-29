export type RuleKind = "regex" | "dictionary";
export type BoundaryMode = "none" | "not-alpha-num" | "number-standalone" | "not-letter";
export type KeywordSide = "before" | "after" | "both";
export type ValidatorKind = "luhn" | "iban" | "vn-cccd" | "high-entropy" | "vn-name";
export type MaskMode = "redact" | "tokenize";

export interface CustomRule {
  id?: string;
  category: string;
  kind?: RuleKind;
  enabled?: boolean;
  priority?: number;
  pattern?: string | RegExp;
  caseInsensitive?: boolean;
  multiline?: boolean;
  captureGroup?: number;
  boundary?: BoundaryMode;
  entries?: string[];
  keywords?: string[];
  window?: number;
  side?: KeywordSide;
  notNear?: string[];
  exclude?: string[];
  validator?: ValidatorKind;
  minEntropy?: number;
  triggers?: string[];
}

export interface MaskOptions {
  /** Built-in preset name (`default`, `secrets`, `pii`, `strict`). */
  preset?: string;
  /** Built-in pack IDs or file paths to `.toml`/`.json` pack plugins. */
  packs?: string[];
  /** Consumer-supplied custom regex or dictionary rules. */
  rules?: CustomRule[];
  /** Built-in rule IDs to disable. */
  disableRules?: string[];
  /** Exact values that must never be masked. */
  allowValues?: string[];
  /** Regex patterns defining spans that must never be masked. */
  allowPatterns?: Array<string | RegExp>;
  /** Custom placeholder template containing `{category}`, e.g. `<{category}>`. */
  placeholder?: string;
  /** JSON keys to scan (empty scans all non-excluded keys). */
  includeFields?: string[];
  /** JSON keys to skip. */
  excludeFields?: string[];
  /** Stateless `redact` (default) or reversible `tokenize`. */
  mode?: MaskMode;
  /** Session ID when `mode` is `tokenize`. */
  session?: string;
  /** Include byte-offset match spans in the report. */
  includeSpans?: boolean;
}

export interface MatchSpan {
  start: number;
  end: number;
  category: string;
  rule_id: string;
  priority: number;
  replacement: string;
}

export interface MaskReport {
  total: number;
  by_category: Record<string, number>;
  by_rule: Record<string, number>;
  spans?: MatchSpan[];
}

export interface MaskResult {
  text: string;
  report: MaskReport;
}

export interface MaskJsonResult<T = unknown> {
  value: T;
  report: MaskReport;
}

export interface PackSummary {
  id: string;
  rules: number;
  description: string;
}

export interface PresetSummary {
  id: string;
  description: string;
  packs: string[];
}

export interface AsyncMasker {
  mask(text: string, overrides?: MaskOptions): Promise<MaskResult>;
  maskJson<T = unknown>(value: T, overrides?: MaskOptions): Promise<MaskJsonResult<T>>;
  check(text: string, overrides?: MaskOptions): Promise<MaskReport>;
  unmask(text: string, options?: { session?: string }): Promise<MaskResult>;
  close(): void;
}

export function resolveBinary(): string;
export function mask(text: string, options?: MaskOptions): MaskResult;
export function maskJson<T = unknown>(value: T, options?: MaskOptions): MaskJsonResult<T>;
export function check(text: string, options?: MaskOptions): MaskReport;
export function unmask(text: string, options?: { session?: string }): MaskResult;
export function listPacks(): PackSummary[];
export function listPresets(): PresetSummary[];
export function createMasker(defaultOptions?: MaskOptions): AsyncMasker;
