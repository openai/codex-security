import { hasRequiredFindingText as nonblank } from "./contract-values";
import { isRecord, stringValues } from "./record";

type Fields = Record<string, unknown>;

export { nonblank };

const refKeys = ["evidenceRefs", "evidence_refs"];
const codeKeys = ["codeEvidence", "code_evidence"];
const specialKeys = new Set([...refKeys, ...codeKeys, "language"]);
const textKeys = new Set(
  "cause code description detail explanation rationale summary why".split(" "),
);

export function evidenceRefs(section: Fields) {
  return refKeys.flatMap((key) => stringValues(section[key]));
}

export function codeCatalogs(section: Fields): unknown[][] {
  return codeKeys.map((key) => section[key]).filter(Array.isArray);
}

export type Evidence = Fields & { code: string };

// Canonical rows precede historical ones. SARIF also uses rows without a
// snippet for coordinates, while reports and duplicate ranking need code.
export function* evidenceRows(section: Fields) {
  for (const rows of codeCatalogs(section))
    for (const row of rows) if (isRecord(row)) yield row;
}

export function* snippets(section: Fields) {
  for (const row of evidenceRows(section))
    if (nonblank(row.code)) yield row as Evidence;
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
