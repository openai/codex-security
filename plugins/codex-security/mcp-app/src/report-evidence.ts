import {
  type Evidence,
  snippets,
  evidenceRefs,
  nonblank,
} from "./finding-evidence";
import type { Finding } from "./models";
import { asRecord, isRecord } from "./record";
import {
  blockText,
  bulletSection,
  codeFence,
  normalized,
  pathLabel,
  strings,
  text,
} from "./report-format";

type Fields = Record<string, unknown>;
export function evidenceCatalog(f: Fields) {
  const catalog = new Map<string, Evidence>();
  for (const item of snippets(f))
    if (typeof item.id === "string" && !catalog.has(item.id))
      catalog.set(item.id, item);
  return (...sections: Fields[]) => {
    const rows = new Map<string, Evidence>();
    function add(item: Evidence | undefined) {
      if (!item) return;
      const key = JSON.stringify([String(item.id ?? ""), item.code]);
      if (!rows.has(key)) rows.set(key, item);
    }
    for (const section of sections) {
      for (const ref of evidenceRefs(section)) add(catalog.get(ref));
      for (const item of snippets(section)) add(item);
    }
    return [...rows.values()];
  };
}

function integer(value: unknown): value is number | bigint {
  return typeof value === "bigint" || Number.isSafeInteger(value);
}

export function evidenceLocation(item: Evidence) {
  if (typeof item.location === "string") return normalized(item.location);
  const nested = asRecord(item.location);
  const { path, startLine: start, endLine: end } = nested?.path ? nested : item;
  if (typeof path !== "string" || !path) return "";
  const name = pathLabel(path);
  if (!integer(start) || start < 1) return name;
  return `${name}:${start}` + (integer(end) && end > start ? `-${end}` : "");
}

export function appendEvidence(lines: string[], rows: Evidence[]) {
  for (const [i, item] of rows.entries()) {
    let label = "**" + text(item.label, `Code evidence ${i + 1}`) + "**";
    const location = evidenceLocation(item);
    if (location) {
      const marker = codeFence(location, 1);
      const space =
        location.startsWith("`") || location.endsWith("`") ? " " : "";
      label += " — " + marker + space + location + space + marker;
    }
    lines.push("", label);
    const explanation = blockText(item.explanation);
    if (explanation) lines.push("", explanation);
    const language =
      typeof item.language === "string" &&
      /^[A-Za-z0-9_+.-]*$/u.test(item.language)
        ? item.language
        : "";
    const fence = codeFence(item.code);
    lines.push("", fence + language, item.code, fence);
  }
}

function labeled(items: Fields, fields: string[]) {
  return fields.flatMap((label) => {
    const value = text(items[label.toLowerCase()]);
    return value ? [`- **${label}:** ${value}`] : [];
  });
}

export function assessmentLines(label: string, value: unknown) {
  if (isRecord(value)) {
    const details = labeled(value, ["Level", "Rationale", "Why"]);
    return details.length ? [`${label} assessment:`, ...details] : [];
  }
  return nonblank(value) ? [`**${label} assessment:** ${text(value)}`] : [];
}

export function appendValidation(
  lines: string[],
  validation: Fields,
  citations?: ReturnType<typeof evidenceCatalog>,
  confidence?: Finding["confidence"],
) {
  const outcomes = labeled(validation, ["Status", "Disposition", "Result"]);
  const fallback =
    confidence === undefined
      ? ""
      : outcomes.length
        ? "Validation outcomes are recorded below."
        : confidence.rationale +
          " Validation details were not recorded separately.";
  const summary = blockText(validation.summary, fallback);
  if (summary) lines.push("", summary);
  if (validation.method)
    lines.push(
      "",
      "Validation method: " + text(validation.method, "not recorded"),
    );
  if (outcomes.length) lines.push("", ...outcomes);
  if (citations) appendEvidence(lines, citations(validation));
  for (const [field, label] of Object.entries({
    assertions: "Assertions",
    evidence: "Evidence",
    counterEvidence: "Counterevidence and remaining uncertainty",
    limitations: "Limitations",
  }))
    for (const line of bulletSection(label + ":", strings(validation[field])))
      lines.push(line);
}
