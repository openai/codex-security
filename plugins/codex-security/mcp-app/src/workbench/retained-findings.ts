import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import Ajv2020, { type ValidateFunction } from "ajv/dist/2020.js";
import {
  buildFindings,
  findingsWithinScope,
  isDuplicateUnidentifiedFinding,
  semanticIdentifier,
  validateFindingSemantics,
} from "../artifact-scan-draft";
import type { FindingCodeEvidence } from "../models";
import type { FinalizationOptions } from "../scan-finalization";
import {
  deriveFindingIdentity,
  portableRelativePath,
  safeRelativePath,
  SealedContractError,
} from "../contract-values";
import { nonblank, snippets } from "../finding-evidence";
import {
  normalizePersistedFindingDetails,
  recoverChangeConditions,
} from "../finding-normalization";
import type { Finding, FindingsDocument, ScanScope } from "../models";
import { isArray, isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import { defaultPluginRoot } from "../helpers/helper-files";
import { validateFindingRows } from "../sealed-contract";
import { validateParsedJson } from "../validate-json";

type Fields = Record<string, unknown>;
const slug = /^[a-z0-9][a-z0-9._/-]*$/u;

function normalize(
  row: Fields,
  changed: string[],
): asserts row is Fields & Pick<Finding, "ruleId" | "identity"> {
  const original = structuredClone(row);
  normalizePersistedFindingDetails(row, "tracking");
  if (!isDeepStrictEqual(original, row)) changed.push("legacy finding details");
  if (!isRecord(row.identity)) throw new Error("identity: expected an object");
  const identity = row.identity;
  if (isRecord(row.taxonomy) && !("cwe" in row.taxonomy)) {
    row.taxonomy.cwe = [];
    changed.push("missing taxonomy.cwe to an empty list");
  }
  for (const [owner, key, label] of [
    [row, "ruleId", "rule identifier"],
    [identity, "anchor", "semantic anchor"],
    [identity, "instance", "instance"],
  ] as const) {
    if (key === "instance" && !(key in owner)) continue;
    const raw = owner[key];
    if (!nonblank(raw)) throw new Error(key + ": expected a non-empty string");
    if (slug.test(raw)) continue;
    const value = semanticIdentifier(raw, "", "recovery");
    if (!slug.test(value))
      throw new Error(key + ": expected a stable lowercase semantic slug");
    owner[key] = value;
    changed.push(label);
  }
  if (recoverChangeConditions(row)) changed.push("severity change conditions");
}

function salvageEvidence(
  row: Fields,
  valid: ValidateFunction<FindingCodeEvidence>,
  warnings: string[],
) {
  if (!("codeEvidence" in row)) return;
  const evidence = row.codeEvidence;
  const entries = new Map<string, FindingCodeEvidence | null>();
  if (!Array.isArray(evidence))
    warnings.push("Skipped malformed codeEvidence: expected an array.");
  else
    for (const [i, item] of evidence.entries()) {
      try {
        if (
          !isRecord(item) ||
          !valid(item) ||
          !nonblank(item.code) ||
          typeof item.id !== "string"
        )
          throw new Error("Invalid evidence row");
        validateParsedJson(item, "codeEvidence");
        safeRelativePath(item.path, "evidence path");
        if (entries.has(item.id)) {
          // Conflicting excerpts cannot both support the same evidence reference.
          if (!isDeepStrictEqual(entries.get(item.id), item))
            entries.set(item.id, null);
          throw new Error("duplicate code-evidence id");
        }
        entries.set(item.id, item);
      } catch (error) {
        warnings.push(
          `Skipped malformed codeEvidence: row ${i + 1}: ${(error as Error).message}.`,
        );
      }
    }
  const kept = [...entries.values()].filter(isRecord);
  if (kept.length || (Array.isArray(evidence) && !evidence.length))
    row.codeEvidence = kept;
  else delete row.codeEvidence;
}

function evidenceStrength(row: Fields) {
  const ids = new Set<string>();
  const codes = new Set<string>();
  let count = 0;
  // Top-level rows may reuse code under distinct IDs. Inline excerpts only
  // add strength when they supply previously unseen code.
  for (const section of [row, row.rootCause, row.root_cause]) {
    if (!isRecord(section)) continue;
    for (const item of snippets(section)) {
      if (section !== row && codes.has(item.code)) continue;
      if (nonblank(item.id)) {
        if (ids.has(item.id)) continue;
        ids.add(item.id);
      }
      codes.add(item.code);
      count++;
    }
    const inline = section !== row && section.code;
    if (nonblank(inline) && !codes.has(inline)) {
      codes.add(inline);
      count++;
    }
  }
  return count;
}

function stronger(a: Finding, b: Finding) {
  const severity = ["informational", "low", "medium", "high", "critical"];
  const confidence = ["low", "medium", "high"];
  return (
    (severity.indexOf(a.severity.level) - severity.indexOf(b.severity.level) ||
      confidence.indexOf(a.confidence.level) -
        confidence.indexOf(b.confidence.level) ||
      evidenceStrength(a) - evidenceStrength(b)) > 0
  );
}

function retainHistory(winner: Finding, loser: Finding) {
  if (isDeepStrictEqual(winner, loser)) return;
  const old = loser.provenance.previousFindings;
  delete loser.provenance.previousFindings;
  const provenance = winner.provenance;
  const history = isArray(provenance.previousFindings)
    ? provenance.previousFindings
    : [];
  for (const entry of [...(isArray(old) ? old : []), loser]) {
    if (!history.some((item) => isDeepStrictEqual(item, entry)))
      history.push(entry);
  }
  provenance.previousFindings = history;
}

// Stopped scans can retain independently valid findings. New completed scans
// must instead repair every invalid record before crossing the seal boundary.
export async function recoverUnsealedFindings(
  scan: Parameters<typeof validateFindingRows>[0] & { scope: ScanScope },
  findings: Pick<FindingsDocument, "scanId"> & { findings: unknown[] },
  dir: string,
  warnings: string[],
  {
    schemaDirectory = join(defaultPluginRoot(), "schemas"),
    findingScope,
    beforeReconciliation,
  }: Pick<FinalizationOptions, "schemaDirectory" | "findingScope"> & {
    beforeReconciliation?: boolean;
  } = {},
  onDiscard?: (value: unknown) => void,
) {
  if (findings.scanId !== scan.id)
    throw new SealedContractError(
      "findings.scanId: must match manifest scan id",
    );
  if (!Array.isArray(findings.findings))
    throw new SealedContractError("findings.findings: expected an array");
  const schema: unknown = JSON.parse(
    await readFile(join(schemaDirectory, "findings.schema.json"), "utf8"),
  );
  const ajv = new Ajv2020({ strict: false });
  if (!isRecord(schema) && typeof schema !== "boolean")
    throw new SealedContractError("Invalid finding schema");
  ajv.addSchema(schema, "findings");
  function validator<T>(path: string): ValidateFunction<T> {
    const rule = ajv.getSchema<T>("findings#/properties/findings/items" + path);
    if (!rule) throw new SealedContractError("Missing finding schema: " + path);
    return rule;
  }
  const valid = validator<Finding>("");
  const evidence = validator<FindingCodeEvidence>(
    "/properties/codeEvidence/items",
  );
  const optional = ["writeup", "remediationTests", "preventiveControls"].map(
    (field) => [field, validator("/properties/" + field)] as const,
  );
  const root = openScanReadRoot(dir, true);
  const discarded: string[] = [];
  const candidates: Finding[] = [];
  const seen = new Set<string>();
  const kept = new Map<string, Finding>();
  const owners = new Map<string, string>();
  const diff = findingScope && "has" in findingScope ? findingScope : undefined;
  try {
    for (const [index, row] of findings.findings.entries()) {
      let value: Finding;
      const n = index + 1;
      const notes: string[] = [];
      try {
        if (!isRecord(row)) throw new Error("expected an object");
        // A file-authored draft may omit identity. Validate with a derived
        // identity, but let the reconciled batch assign sibling instances.
        const derive = beforeReconciliation && row.identity === undefined;
        if (derive) row.identity = buildFindings([row])[0].identity;
        salvageEvidence(row, evidence, notes);
        const changed: string[] = [];
        normalize(row, changed);
        const canonical = deriveFindingIdentity(
          scan.id,
          scan.target.targetId,
          row.ruleId,
          row.identity,
        );
        Object.assign(row, canonical);
        for (const [field, check] of optional) {
          if (!(field in row)) continue;
          try {
            if (!check(row[field]))
              throw new Error(ajv.errorsText(check.errors));
            if (
              field === "writeup" &&
              isRecord(row.writeup) &&
              typeof row.writeup.reportPath === "string"
            ) {
              const path = portableRelativePath(
                row.writeup.reportPath,
                "writeup.reportPath",
              );
              if (owners.has(path) && owners.get(path) !== canonical.findingId)
                throw new Error("duplicate report path");
              if (!root.hasFile(path))
                throw new Error("expected a file inside the scan directory");
            }
          } catch (error) {
            delete row[field];
            notes.push(
              `Skipped malformed ${field} for finding ${n}: ${(error as Error).message}.`,
            );
          }
        }
        validateParsedJson(row, "finding");
        if (!valid(row)) throw new Error(ajv.errorsText(valid.errors));
        value = row;
        validateFindingRows(scan, [value], "tracking");
        if (beforeReconciliation) validateFindingSemantics([value]);
        if (derive) Reflect.deleteProperty(row, "identity");
        if (changed.length)
          notes.push(
            `Recovered finding ${n}: normalized ${changed.join(", ")}.`,
          );
      } catch (error) {
        const warning = `Skipped malformed finding ${n}: ${(error as Error).message}.`;
        warnings.push(warning);
        discarded.push(warning);
        onDiscard?.(row);
        continue;
      }
      // Check each valid row before a duplicate can become retained history.
      if (
        diff &&
        !findingsWithinScope([value], {
          includePaths: diff,
          excludePaths: scan.scope.excludePaths,
        }).length
      )
        throw new SealedContractError(
          "The stopped scan contains findings outside the registered diff.",
        );
      if (beforeReconciliation) {
        if (isDuplicateUnidentifiedFinding(value, seen)) {
          warnings.push(
            `Skipped malformed finding ${n}: duplicate logical finding.`,
          );
          continue;
        }
        candidates.push(value);
        warnings.push(...notes);
        continue;
      }
      const previous = kept.get(value.findingId);
      if (previous) {
        const replace = stronger(value, previous);
        retainHistory(replace ? value : previous, replace ? previous : value);
        if (!replace) {
          warnings.push(
            `Skipped malformed finding ${n}: duplicate logical finding.`,
          );
          continue;
        }
        if (previous.writeup) owners.delete(previous.writeup.reportPath);
        warnings.push(
          `Recovered finding ${n}: retained stronger duplicate logical finding.`,
        );
      }
      kept.set(value.findingId, value);
      if (value.writeup) owners.set(value.writeup.reportPath, value.findingId);
      warnings.push(...notes);
    }
    findings.findings = beforeReconciliation ? candidates : [...kept.values()];
    return discarded;
  } finally {
    root.close();
  }
}
