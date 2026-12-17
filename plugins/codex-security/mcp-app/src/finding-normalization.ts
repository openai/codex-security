import { isRecord } from "./record.js";
import { hasRequiredFindingText } from "./contract-values.js";

type JsonObject = Record<string, unknown>;

/** Compatibility for historical report reads; never use this to admit new writes. */
export function normalizePersistedFindingDetails(
  finding: JsonObject,
  profile: "sdk" | "tracking" = "sdk",
  copy = false,
): JsonObject {
  if (copy) finding = { ...finding };
  const accepted = profile === "tracking" ? hasRequiredFindingText : nonempty;
  const evidenceIds = new Set<string>();
  if (profile === "tracking" && Array.isArray(finding["codeEvidence"])) {
    for (const evidence of finding["codeEvidence"]) {
      if (isRecord(evidence) && nonempty(evidence["id"]))
        evidenceIds.add(evidence["id"]);
    }
  }
  if (Array.isArray(finding["code_evidence"])) {
    finding["code_evidence"] = finding["code_evidence"].filter((evidence) => {
      if (
        !isRecord(evidence) ||
        !accepted(evidence["id"]) ||
        !accepted(evidence["code"])
      )
        return false;
      if (profile === "sdk") return true;
      if (evidenceIds.has(evidence["id"])) return false;
      evidenceIds.add(evidence["id"]);
      return true;
    });
  } else if (profile === "tracking" || finding["code_evidence"] !== null) {
    delete finding["code_evidence"];
  }

  const rootCause = section(finding, "rootCause");
  if (isRecord(rootCause)) normalizeLists(rootCause);
  const legacyRootCause = section(finding, "root_cause");
  if (isRecord(legacyRootCause)) {
    normalizeLists(legacyRootCause);
    normalizeStrings(legacyRootCause, ["summary", "code", "language"]);
  } else if (
    legacyRootCause !== null &&
    (typeof legacyRootCause !== "string" ||
      (profile === "tracking" && legacyRootCause === ""))
  ) {
    delete finding["root_cause"];
  }

  const validation = section(finding, "validation");
  if (isRecord(validation)) {
    normalizeLists(
      validation,
      "assertions",
      "counterEvidence",
      "evidence",
      "limitations",
    );
    normalizeStrings(validation, ["method", "summary"]);
    for (const field of ["status", "disposition", "result"]) {
      const value = validation[field];
      if (profile === "sdk" && value === null) continue;
      if (!nonempty(value)) delete validation[field];
    }
  }

  const attackPath = section(finding, "attackPath");
  if (!isRecord(attackPath)) return finding;
  normalizeLists(
    attackPath,
    "assumptions",
    "blindspots",
    "controls",
    "limitations",
    "preconditions",
    "steps",
  );
  normalizeStrings(attackPath, ["summary"]);
  for (const field of ["dataFlow", "data_flow", "dataflow", "reachability"]) {
    const detail = section(attackPath, field);
    if (!isRecord(detail)) {
      if (!nonempty(detail)) delete attackPath[field];
      continue;
    }
    normalizeStrings(detail, [
      "summary",
      "source",
      "sink",
      "outcome",
      ...(field === "reachability" ? ["attacker", "entrypoint"] : []),
    ]);
    normalizeLists(
      detail,
      "transformations",
      ...(field === "reachability" ? ["preconditions"] : []),
    );
  }
  for (const field of ["impact", "likelihood"]) {
    const detail = section(attackPath, field);
    if (isRecord(detail)) {
      normalizeStrings(detail, ["level", "rationale", "why"]);
    } else if (detail !== undefined && detail !== null && !nonempty(detail)) {
      delete attackPath[field];
    }
  }

  return finding;

  // Only these record containers are edited. Lists are replaced, so the
  // validation view can share the original evidence, strings and locations.
  function section(parent: JsonObject, key: string) {
    const value = parent[key];
    if (!copy || !isRecord(value)) return value;
    return (parent[key] = { ...value });
  }

  function normalizeLists(section: JsonObject, ...fields: string[]): void {
    for (const field of ["evidenceRefs", "evidence_refs", ...fields]) {
      const value = section[field];
      let items: string[] | undefined;
      if (accepted(value)) {
        if (field === "evidence" && profile === "sdk") continue;
        items = [value];
      } else if (Array.isArray(value)) items = value.filter(accepted);
      // Tracking drops empty lists but keeps [] when only unknown references remain.
      if (!items || (profile === "tracking" && !items.length))
        delete section[field];
      else if (
        profile === "tracking" &&
        (field === "evidenceRefs" || field === "evidence_refs")
      )
        section[field] = items.filter((ref) => evidenceIds.has(ref));
      else section[field] = items;
    }
  }

  function normalizeStrings(section: JsonObject, fields: string[]): void {
    for (const field of fields) {
      if (!nonempty(section[field])) delete section[field];
    }
  }

  function nonempty(value: unknown): value is string {
    return typeof value === "string" && value.length > 0;
  }
}
