import { hasRequiredFindingText } from "./contract-values";
import { isRecord } from "./record";

type Fields = Record<string, unknown>;

export function nonblank(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
}

const refKeys = ["evidenceRefs", "evidence_refs"];
const codeKeys = ["codeEvidence", "code_evidence"];
const specialKeys = new Set([...refKeys, ...codeKeys, "language"]);
const textKeys = new Set(
  "cause code description detail explanation rationale summary why".split(" "),
);

export function stringValues(value: unknown): string[] {
  return (Array.isArray(value) ? value : [value]).filter(
    (v): v is string => typeof v === "string",
  );
}

export function evidenceRefs(section: Fields) {
  return refKeys.flatMap((key) => stringValues(section[key]));
}

export function codeCatalogs(section: Fields): unknown[][] {
  return codeKeys.map((key) => section[key]).filter(Array.isArray);
}

export function mergeCauses(value: Fields) {
  const keys = ["rootCause", "root_cause"].filter((key) => key in value);
  const details = keys
    .map((key) => value[key])
    .filter((v) => isRecord(v) || typeof v === "string");
  if (keys.length < 2 || !details.length) return details[0] ?? null;
  const sections: Fields[] = details.map((v) =>
    typeof v === "string" ? { summary: v } : v,
  );
  const merged: Fields = Object.create(null);
  for (const section of sections) {
    for (const [key, item] of Object.entries(section)) {
      if (specialKeys.has(key) || (textKeys.has(key) && !nonblank(item)))
        continue;
      const current = merged[key];
      if (
        current == null ||
        (typeof current === "string" && !nonblank(current)) ||
        (typeof current === "object" && !Object.keys(current).length)
      )
        merged[key] = item;
    }
  }
  if (sections.some((s) => refKeys.some((key) => key in s)))
    merged.evidenceRefs = [...new Set(sections.flatMap(evidenceRefs))];
  const embedded = sections.flatMap(codeCatalogs).flat();
  if (embedded.length) merged.codeEvidence = embedded;
  const source = sections.find(
    (s) => nonblank(s.language) && (!merged.code || s.code === merged.code),
  );
  if (source) merged.language = source.language;
  return merged;
}
