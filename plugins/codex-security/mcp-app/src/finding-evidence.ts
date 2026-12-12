import { hasRequiredFindingText } from "./contract-values";
import { isRecord } from "./record";

type Fields = Record<string, unknown>;

export function nonblank(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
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
