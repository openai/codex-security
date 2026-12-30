import { stripScanText } from "./workbench/scan-text.js";
import { canonicalJson, isRecord } from "./record.js";
import { hasRequiredFindingText, sha256Text } from "./contract-values.js";

type Fields = Record<string, unknown>;
const refs = ["evidenceRefs", "evidence_refs"];
const checks = ["assertions", "counterEvidence", "evidence", "limitations"];
const attackLists = [
  "assumptions",
  "blindspots",
  "controls",
  "limitations",
  "preconditions",
  "steps",
];
const flowFields = ["summary", "source", "sink", "outcome"];

// Only an exact repeat without an authored identity can be removed before
// assigning sibling instances. Host-generated IDs do not distinguish reports.
export function unidentifiedDuplicateCheck(rows: readonly unknown[]) {
  if (!rows.some((row) => isRecord(row) && !row.identity)) return;
  // In a mixed batch an identified row can precede an anonymous repeat.
  const seen = new Set<string>();
  return (row: Fields) => {
    const {
      identity,
      findingId: _id,
      occurrenceId: _occ,
      fingerprints: _fp,
      ...rest
    } = row;
    const key = sha256Text(canonicalJson(rest));
    const duplicate = !identity && seen.has(key);
    seen.add(key);
    return duplicate;
  };
}

/** Reproduce the Python workbench's stopped finding normalization. */
export function recoverChangeConditions(finding: Fields) {
  const { severity } = finding;
  if (!isRecord(severity)) return false;
  const value = severity.changeConditions;
  if (
    !Array.isArray(value) ||
    !value.length ||
    !value.every(hasRequiredFindingText)
  )
    return false;
  severity.changeConditions = value.map(stripScanText).join(" ");
  return true;
}

export function recoverLegacyWorkerConditions(
  worker: Fields,
  warnings: string[],
) {
  if (
    !isRecord(worker.coverage) ||
    "reviewState" in worker ||
    !Array.isArray(worker.findings)
  )
    return;
  for (const [index, finding] of worker.findings.entries()) {
    if (isRecord(finding) && recoverChangeConditions(finding))
      warnings.push(
        `Recovered finding ${index + 1}: normalized severity change conditions.`,
      );
  }
}

/** Compatibility for historical report reads; never use this to admit new writes. */
export function normalizePersistedFindingDetails(
  finding: Fields,
  profile: "sdk" | "tracking" = "sdk",
  copy = false,
): Fields {
  if (copy) finding = { ...finding };
  const tracking = profile === "tracking";
  const accepted = tracking ? hasRequiredFindingText : nonempty;
  const evidenceIds = new Set<string>();
  if (tracking && Array.isArray(finding.codeEvidence)) {
    for (const item of finding.codeEvidence)
      if (isRecord(item) && nonempty(item.id)) evidenceIds.add(item.id);
  }
  if (Array.isArray(finding.code_evidence)) {
    finding.code_evidence = finding.code_evidence.filter((item) => {
      if (!isRecord(item) || !accepted(item.id) || !accepted(item.code))
        return false;
      if (!tracking) return true;
      if (evidenceIds.has(item.id)) return false;
      evidenceIds.add(item.id);
      return true;
    });
  } else if (tracking || finding.code_evidence !== null)
    delete finding.code_evidence;

  const root = section(finding, "rootCause");
  if (isRecord(root)) lists(root);
  const legacy = section(finding, "root_cause");
  if (isRecord(legacy)) {
    lists(legacy);
    strings(legacy, ["summary", "code", "language"]);
  } else if (
    legacy !== null &&
    (typeof legacy !== "string" || (tracking && !legacy))
  )
    delete finding.root_cause;

  const validation = section(finding, "validation");
  if (isRecord(validation)) {
    lists(validation, checks);
    strings(validation, ["method", "summary"]);
    strings(validation, ["status", "disposition", "result"], !tracking);
  }

  const path = section(finding, "attackPath");
  if (!isRecord(path)) return finding;
  lists(path, attackLists);
  strings(path, ["summary"]);
  for (const key of ["dataFlow", "data_flow", "dataflow", "reachability"]) {
    const detail = section(path, key);
    if (!isRecord(detail)) {
      if (!nonempty(detail)) delete path[key];
      continue;
    }
    const reach = key === "reachability";
    strings(
      detail,
      reach ? [...flowFields, "attacker", "entrypoint"] : flowFields,
    );
    lists(
      detail,
      reach ? ["transformations", "preconditions"] : ["transformations"],
    );
  }
  for (const key of ["impact", "likelihood"]) {
    const detail = section(path, key);
    if (isRecord(detail)) strings(detail, ["level", "rationale", "why"]);
    else if (detail != null && !nonempty(detail)) delete path[key];
  }

  return finding;

  // Only these record containers are edited. Lists are replaced, so the
  // validation view can share the original evidence, strings and locations.
  function section(parent: Fields, key: string) {
    const value = parent[key];
    if (!copy || !isRecord(value)) return value;
    return (parent[key] = { ...value });
  }

  function lists(section: Fields, fields?: string[]) {
    for (const field of fields ? [...refs, ...fields] : refs) {
      const value = section[field];
      let items: string[] | undefined;
      if (accepted(value)) {
        if (field === "evidence" && !tracking) continue;
        items = [value];
      } else if (Array.isArray(value)) items = value.filter(accepted);
      // Tracking drops empty lists but keeps [] when only unknown references remain.
      if (!items || (tracking && !items.length)) delete section[field];
      else if (tracking && refs.includes(field))
        section[field] = items.filter((ref) => evidenceIds.has(ref));
      else section[field] = items;
    }
  }

  function strings(section: Fields, fields: string[], nullable = false) {
    for (const field of fields) {
      const value = section[field];
      if (nullable && value === null) continue;
      if (!nonempty(value)) delete section[field];
    }
  }

  function nonempty(value: unknown): value is string {
    return typeof value === "string" && value.length > 0;
  }
}
