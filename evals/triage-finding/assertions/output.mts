import { asRecord } from "../../../sdk/typescript/src/record.ts";

export function fixHandoffError(finding: Record<string, unknown>) {
  const handoff = finding.fix_finding_handoff;
  if (finding.verdict === "confirmed") {
    if (typeof handoff !== "string" || !handoff.trim()) {
      return "confirmed finding must include a non-empty fix_finding_handoff";
    }
  } else if (handoff !== null) {
    return "non-confirmed finding must use null for fix_finding_handoff";
  }
}

export function readRank(finding: Record<string, unknown>) {
  const priority = asRecord(finding.exploitability_stack_rank);
  if (finding.verdict === "not_actionable") {
    if (
      priority?.rank !== null ||
      priority.rank_queue !== null ||
      !Array.isArray(priority.drivers) ||
      priority.drivers.length !== 0
    ) {
      return "not_actionable finding must use null rank and rank_queue and no drivers";
    }
    return null;
  }
  if (priority?.rank_queue !== finding.verdict) {
    return `rank_queue must match verdict ${finding.verdict}`;
  }
  const rank = priority?.rank;
  if (typeof rank !== "number" || !Number.isInteger(rank) || rank < 1) {
    return "actionable or unresolved finding must use a positive integer rank";
  }
  return rank;
}

export function gradeFailures(failures: string[], successReason: string) {
  const pass = failures.length === 0;
  return {
    pass,
    score: pass ? 1 : 0,
    reason: pass ? successReason : failures.join("; "),
  };
}

export function outputText(output: unknown) {
  return typeof output === "string" ? output : JSON.stringify(output);
}

const triageVersion = "triage-finding/v0";

export function hasTriageJson(text: string) {
  // Consume escaped quotes and backslashes between matches. Retrying a quoted
  // token at every escaped quote can rescan the entire remaining response.
  for (const [, key, literal] of text.matchAll(
    /\\["'\\]|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?<=[{,])\s*(?:schema_version|verdict))\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:triage-finding\/v0|confirmed|needs_review|not_actionable)(?=\s*[,}]))/g,
  )) {
    if (key === undefined) continue;
    try {
      const name = /^["']/.test(key)
        ? JSON.parse(key.replace(/^'|'$/g, '"'))
        : key.trim();
      const value = /^["']/.test(literal)
        ? JSON.parse(literal.replace(/^'|'$/g, '"'))
        : literal;
      if (name === "schema_version" && value === triageVersion) return true;
      if (
        name === "verdict" &&
        ["confirmed", "needs_review", "not_actionable"].includes(value)
      )
        return true;
    } catch {
      // Ignore quoted prose that is not a JSON field.
    }
  }
  let depth = 0;
  let start = 0;
  for (const match of text.matchAll(
    /\\["'\\]|"(?:\\.|[^"\\])*"|(?<!\w)'(?:\\.|[^'\\])*'|[{}]/g,
  )) {
    if (match[0] === "{") {
      if (depth++ === 0) start = match.index;
    } else if (match[0] === "}" && depth > 0 && --depth === 0) {
      try {
        const result = JSON.parse(text.slice(start, match.index + 1));
        if (
          !("schema_version" in result) &&
          Array.isArray(result.findings) &&
          (result.findings.length === 0 ||
            result.findings.some(
              (finding: { message?: unknown } | null) =>
                typeof finding?.message !== "string",
            ))
        )
          return true;
      } catch {
        // Keep prose and incomplete JSON out of the findings-envelope check.
      }
    }
  }
  return false;
}

export function parseExpected(
  value: unknown,
  trim = typeof value === "string",
) {
  if (typeof value === "string") {
    value = value.split(",");
  }
  const terms = Array.isArray(value) ? value.map(String) : [];
  return trim ? terms.flatMap((term) => term.trim() || []) : terms;
}

function parseTriageJson(candidate: string) {
  try {
    const result = asRecord(JSON.parse(candidate));
    if (result?.schema_version === triageVersion) return result;
  } catch {
    // The output may contain other text or invalid fenced blocks.
  }
}

// An unfenced result can invalidate a fenced answer, but prose around a
// single JSON object does not make it a valid SastBench answer by itself.
function hasStandaloneResult(text: string) {
  const objects: { json: string; standalone: boolean }[] = [];
  let cursor = 0;
  // Validate each object once. A parent only needs to know its nested
  // object was valid, so substitute {} instead of reparsing its contents.
  for (const line of text.matchAll(/[^\r\n]+/g)) {
    const content = line[0].trim();
    const start = line.index + line[0].indexOf(content);
    for (const match of content.matchAll(/\\["\\]|"(?:\\.|[^"\\])*"|[{}]/g)) {
      const offset = start + match.index;
      if (match[0] === "{") {
        const parent = objects.at(-1);
        if (parent) parent.json += text.slice(cursor, offset) + "{}";
        objects.push({ json: "", standalone: match.index === 0 });
        cursor = offset;
      } else if (match[0] === "}") {
        const object = objects.pop();
        if (!object) continue;
        object.json += text.slice(cursor, offset + 1);
        cursor = offset + 1;
        try {
          const result = JSON.parse(object.json);
          if (
            result.schema_version === triageVersion &&
            object.standalone &&
            match.index === content.length - 1
          )
            return true;
        } catch {
          // An invalid nested object also invalidates its parents.
          objects.length = 0;
        }
      }
    }
  }
  return false;
}

export function extractTriageResult(
  output: unknown,
  failureMessage = "Could not find a parseable triage-finding/v0 JSON result",
  { requireSingle = false } = {},
) {
  const text = outputText(output);
  const plain = parseTriageJson(text);
  if (plain) return plain;
  let selected: ReturnType<typeof parseTriageJson>;
  let start = 0;
  let fenceLength = 0;
  let extraResult = false;
  // Match physical lines only. JSON strings can contain U+2028 and U+2029.
  // A backtick in the info string rules out a Markdown opening fence.
  // Other graders keep their original three-backtick closing rule.
  const fences = requireSingle
    ? /(?:^|[\r\n])[\t ]*(`{3,})([^`\r\n]*)(?=[\r\n]|$)/g
    : /^[\t ]*(```)([^\r\n]*)\r?$/gm;
  for (const match of text.matchAll(fences)) {
    if (!fenceLength) {
      if (requireSingle)
        extraResult ||= hasStandaloneResult(text.slice(start, match.index));
      fenceLength = match[1].length;
    } else {
      if (match[1].length < fenceLength || !/^[\t ]*$/.test(match[2])) continue;
      const parsed = parseTriageJson(text.slice(start, match.index));
      if (parsed) {
        if (!requireSingle) return parsed;
        if (selected) extraResult = true;
        selected = parsed;
        if (extraResult) break;
      }
      fenceLength = 0;
    }
    start = match.index + match[0].length;
  }
  if (!selected) throw new Error(failureMessage);
  if (extraResult || (!fenceLength && hasStandaloneResult(text.slice(start)))) {
    throw new Error("Invalid triage result: multiple result blocks");
  }
  return selected;
}
