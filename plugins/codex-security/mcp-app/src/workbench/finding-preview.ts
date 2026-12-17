import { isDeepStrictEqual as equal } from "node:util";
import { hasRequiredFindingText } from "../contract-values";
import { parseJsonNumbers } from "../helpers/json";
import { isRecord } from "../record";

type Fields = Record<string, unknown>;
const previewBytes = 16000;
const summaryBytes = 2000;
const reservedRows = 4;

// Budgets count Python's compact, ASCII-escaped JSON, including punctuation.
function width(character: string) {
  if ('"\\\b\f\n\r\t'.includes(character)) return 2;
  const code = character.charCodeAt(0);
  return code >= 32 && code < 127 ? 1 : 6 * character.length;
}

function text(value: string, budget: number) {
  let remaining = budget - 2;
  if (6 * value.length <= remaining) return value;
  let end = 0;
  for (const char of value) {
    remaining -= width(char);
    if (remaining < 0) break;
    end += char.length;
  }
  return value.slice(0, end);
}

function size(value: unknown): number {
  if (typeof value === "string") {
    let n = 2;
    for (const char of value) n += width(char);
    return n;
  }
  if (Array.isArray(value) || isRecord(value)) {
    let n = 1;
    if (Array.isArray(value)) {
      for (const item of value) n += size(item) + 1;
    } else {
      for (const [key, item] of Object.entries(value))
        n += size(key) + size(item) + 2;
    }
    return Math.max(2, n);
  }
  if (typeof value === "number") {
    // Integer tokens are bigints. Python floats retain a decimal point or
    // use scientific notation with at least two exponent digits.
    if (Object.is(value, -0)) return 4;
    const abs = Math.abs(value);
    if (abs >= 1e16 || (abs > 0 && abs < 1e-4))
      return value.toExponential().replace(/e-(\d)$/u, "e-0$1").length;
    if (Number.isInteger(value)) return String(value).length + 2;
  }
  return String(value).length;
}

const first = (text: string) => text[Symbol.iterator]().next().value ?? "";
const firstItem = (list: unknown) =>
  Array.isArray(list) && typeof list[0] === "string" ? list[0] : undefined;

function testsBudget(tests: unknown, controls: unknown, budget: number) {
  const test = firstItem(tests);
  const control = firstItem(controls);
  if (!test || !control) return budget;
  const minimum = size([first(test)]);
  for (const item of [control, first(control)]) {
    const reserved = size({ preventiveControls: [item] }) - 1;
    if (budget >= minimum + reserved) return budget - reserved;
  }
  return budget;
}

// Stop at the first child that does not fit. Exceeding the depth bound
// produces a JSON null, including inside arrays.
function bound(value: unknown, budget: number, depth = 4, top = true): unknown {
  if (budget <= 0 || depth === 0) return null;
  if (typeof value === "string") return text(value, budget);
  let remaining = budget - 2;
  // An undefined result means no child fits. JSON null is a valid child.
  function take(item: unknown, available = remaining) {
    const child = bound(item, available, depth - 1, false);
    const bytes = size(child);
    if (bytes > remaining || (item && child === "")) return;
    remaining -= bytes + 1;
    return child;
  }
  if (Array.isArray(value)) {
    const result = [];
    for (const item of value) {
      const child = take(item);
      if (child === undefined) break;
      result.push(child);
    }
    return result;
  }
  if (!isRecord(value)) return value;
  const entries = [];
  for (const key of Object.keys(value).slice(0, 20)) {
    if (remaining <= 0) break;
    if (key.length > 512) continue;
    const keySize = size(key);
    if (keySize > 512 || keySize + 1 >= remaining) continue;
    remaining -= keySize + 1;
    const item = value[key];
    const available =
      top && key === "remediationTests"
        ? testsBudget(item, value.preventiveControls, remaining)
        : remaining;
    const child = take(item, available);
    if (child === undefined) break;
    entries.push([key, child]);
  }
  return Object.fromEntries(entries);
}

function nonblank(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
}

function mergeCauses(value: Fields) {
  const keys = ["rootCause", "root_cause"].filter((key) => key in value);
  const details = keys
    .map((key) => value[key])
    .filter((v) => isRecord(v) || typeof v === "string");
  if (keys.length < 2 || !details.length) return details[0] ?? null;
  const sections: Fields[] = details.map((v) =>
    typeof v === "string" ? { summary: v } : v,
  );
  const merged: Fields = Object.create(null);
  const refs = new Set<string>();
  let hasRefs = false;
  const embedded = [];
  for (const section of sections) {
    for (const [key, item] of Object.entries(section)) {
      if (
        [
          "evidenceRefs",
          "evidence_refs",
          "codeEvidence",
          "code_evidence",
          "language",
        ].includes(key)
      )
        continue;
      if (
        [
          "cause",
          "code",
          "description",
          "detail",
          "explanation",
          "rationale",
          "summary",
          "why",
        ].includes(key) &&
        !nonblank(item)
      )
        continue;
      const current = merged[key];
      if (
        current == null ||
        (typeof current === "string" && !nonblank(current)) ||
        (typeof current === "object" && !Object.keys(current).length)
      )
        merged[key] = item;
    }
    for (const key of ["evidenceRefs", "evidence_refs"]) {
      if (!(key in section)) continue;
      hasRefs = true;
      const value = section[key];
      for (const ref of Array.isArray(value) ? value : [value])
        if (typeof ref === "string") refs.add(ref);
    }
    for (const key of ["codeEvidence", "code_evidence"])
      if (Array.isArray(section[key]))
        for (const item of section[key]) embedded.push(item);
  }
  if (hasRefs) merged.evidenceRefs = [...refs];
  if (embedded.length) merged.codeEvidence = embedded;
  const source = sections.find(
    (s) => nonblank(s.language) && (!merged.code || s.code === merged.code),
  );
  if (source) merged.language = source.language;
  return merged;
}

function* evidenceRows(catalogs: unknown[]) {
  const seen = new Set<string>();
  for (const catalog of catalogs) {
    if (!Array.isArray(catalog)) continue;
    for (const item of catalog) {
      if (
        !isRecord(item) ||
        !nonblank(item.id) ||
        seen.has(item.id) ||
        !nonblank(item.code)
      )
        continue;
      seen.add(item.id);
      const code = text(item.code, 1500);
      if (seen.size > reservedRows && code !== item.code) continue;
      const row: Fields = { ...item, code };
      for (const field of ["explanation", "label", "language", "path", "role"])
        if (
          typeof row[field] !== "string" &&
          !(field === "role" && row[field] === null)
        )
          delete row[field];
      for (const field of ["startLine", "endLine"]) {
        const line = row[field];
        if (field === "endLine" && line === null) continue;
        if (typeof line !== "bigint" || line < 1n) delete row[field];
      }
      yield row;
    }
  }
}

function reserveEvidence(fields: Fields) {
  const key = "codeEvidence" in fields ? "codeEvidence" : "code_evidence";
  const catalogs = [fields.codeEvidence, fields.code_evidence];
  if (key === "codeEvidence") delete fields.code_evidence;
  const more = evidenceRows(catalogs);
  const rows: Fields[] = [];
  if (catalogs.some(Array.isArray)) {
    while (rows.length < reservedRows) {
      const item = more.next();
      if (item.done) break;
      rows.push(item.value);
    }
    fields[key] = rows;
  }
  return { key, rows, more };
}

function section(
  value: unknown,
  budget: number,
  priority: string,
  reservations: Record<string, number> = {},
) {
  if (!isRecord(value)) return bound(value, budget);
  const ordered: Fields = Object.create(null);
  for (const [aliases, bytes] of Object.entries(reservations)) {
    const key = aliases.split(" ").find((name) => name in value);
    if (key) ordered[key] = bound(value[key], bytes);
  }
  for (const key of [...priority.split(" "), ...Object.keys(value)])
    if (key in value && !(key in ordered)) ordered[key] = value[key];
  reserveEvidence(ordered);
  return bound(ordered, budget);
}

function diagnostics(value: Fields) {
  const core: Fields = {};
  if (isRecord(value.writeup) && typeof value.writeup.reportPath === "string")
    core.writeup = { reportPath: value.writeup.reportPath };
  const root = "rootCause" in value ? "rootCause" : "root_cause";
  if (root in value)
    core[root] = section(
      mergeCauses(value),
      2000,
      "description detail cause rationale why explanation evidence_refs",
      {
        "summary description detail cause rationale why": 1000,
        "evidenceRefs evidence_refs": 400,
      },
    );
  if ("validation" in value)
    core.validation = section(
      value.validation,
      3000,
      "conclusion disposition result rationale evidenceRef evidence_ref evidence_refs",
      {
        "summary conclusion rationale detail disposition": 800,
        method: 256,
        status: 128,
        "evidenceRefs evidence_refs": 400,
        assertions: 400,
        evidence: 400,
        counterEvidence: 400,
        limitations: 400,
      },
    );
  if ("attackPath" in value) {
    const path = value.attackPath;
    if (isRecord(path))
      for (const field of ["impact", "likelihood"]) {
        const item = path[field];
        if (typeof item === "string") {
          const level =
            /^(?:critical|high|medium|low|informational|ignore|unknown)$/iu.test(
              item.replace(/[İı]/gu, "i"),
            );
          path[field] = level ? { level: item } : { rationale: item };
        }
      }
    core.attackPath = section(
      path,
      4000,
      "summary description data_flow dataflow path auth_scope impact likelihood evidence_refs",
      {
        "narrative summary description": 600,
        "dataFlow data_flow dataflow path": 600,
        reachability: 500,
        steps: 500,
        "authScope auth_scope": 200,
        vector: 200,
        preconditions: 500,
        assumptions: 300,
        "evidenceRefs evidence_refs": 300,
      },
    );
  }
  for (const key of [
    "codeEvidence",
    "code_evidence",
    "provenance",
    "evidence",
    "evidenceExcerpt",
  ])
    if (key in value) core[key] = value[key];
  if (typeof core.evidenceExcerpt === "string")
    core.evidenceExcerpt = text(core.evidenceExcerpt, 8000);
  return core;
}

function metadata(value: Fields) {
  const entries = [];
  let remaining = summaryBytes - 2;
  for (const key of [
    "ruleId",
    "status",
    "detectedAt",
    "identity",
    "taxonomy",
    "severity",
    "confidence",
  ]) {
    if (!(key in value)) continue;
    let item = value[key];
    if (key === "severity" || key === "confidence")
      item = section(item, summaryBytes, "level", { level: 128 });
    if (key === "taxonomy") item = section(item, summaryBytes, "cwe");
    item = bound(item, summaryBytes);
    entries.push({ key, item, bytes: size(item) });
    remaining -= size(key) + 2;
  }
  entries.sort((a, b) => a.bytes - b.bytes);
  const result: Fields = {};
  for (const [index, { key, item }] of entries.entries()) {
    result[key] = bound(item, Math.floor(remaining / (entries.length - index)));
    remaining -= size(result[key]);
  }
  return result;
}

function compactSnippet(row: Fields, share: number) {
  const snippet = { id: row.id, code: row.code, ...row };
  const bounded = (bound(snippet, share, 3) ?? {}) as Fields;
  for (const key of Object.keys(bounded))
    if (key !== "id" && key !== "code" && !equal(bounded[key], row[key]))
      delete bounded[key];
  return bounded;
}

export function boundedFindingDetails(
  json: string,
  fullRemediationTests = false,
): Fields {
  let value: unknown;
  try {
    value = parseJsonNumbers(json, (number, token) =>
      /[.eE]/u.test(token) ? number : BigInt(token),
    );
  } catch (error) {
    if (error instanceof SyntaxError) return {};
    throw error;
  }
  if (!isRecord(value)) return {};
  const core = diagnostics(value);
  const { key, rows, more } = reserveEvidence(core);
  const meta = metadata(value);
  const guidance: [string, unknown[]][] = [];
  const other = [];
  for (const field of ["remediationTests", "preventiveControls"]) {
    if (!(field in value)) continue;
    const item = value[field];
    if (Array.isArray(item)) guidance.push([field, item]);
    else other.unshift([field, item]);
  }
  // Try to reserve one full item per guidance list. If that displaces
  // diagnostic fields, retry with only their first characters reserved.
  let projected: Fields = {};
  for (const full of [true, false]) {
    const fixed = { ...meta };
    for (const [field, items] of guidance)
      fixed[field] = full
        ? items.slice(0, 1)
        : typeof items[0] === "string"
          ? [first(items[0])]
          : [];
    const budget =
      previewBytes - (Object.keys(fixed).length ? size(fixed) - 1 : 0);
    projected = (bound(core, budget, 5) ?? {}) as Fields;
    if (rows.length && !equal(projected[key], rows)) {
      const remaining = budget - size({ ...projected, [key]: [] });
      const share = Math.floor(remaining / rows.length) - 1;
      const compact = rows.map((row) => compactSnippet(row, share));
      if (full && compact.some((row) => !("code" in row))) continue;
      projected = (bound({ ...core, [key]: compact }, budget, 5) ??
        {}) as Fields;
    }
    if (
      Object.keys(core).length === Object.keys(projected).length &&
      equal(projected.writeup, core.writeup)
    )
      break;
  }
  guidance.sort((a, b) => Number(!!a[1].length) - Number(!!b[1].length));
  const preview = bound(
    { ...meta, ...projected, ...Object.fromEntries([...guidance, ...other]) },
    previewBytes,
    5,
  ) as Fields;
  const selected = preview[key];
  if (Array.isArray(selected) && selected.length === reservedRows) {
    let remaining = previewBytes - size(preview);
    for (const row of more) {
      if (remaining <= 1) break;
      if (!equal(bound(row, remaining - 1, 3), row)) continue;
      selected.push(row);
      remaining -= size(row) + 1;
    }
  }
  // Generating or verifying an assigned patch requires all saved criteria.
  if (fullRemediationTests && Object.hasOwn(value, "remediationTests"))
    preview.remediationTests = value.remediationTests;
  return preview;
}
