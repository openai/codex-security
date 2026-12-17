import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import Ajv2020, { type ValidateFunction } from "ajv/dist/2020.js";
import {
  buildFindings,
  findingsWithinScope,
  isDuplicateUnidentifiedFinding,
  validateFindingSemantics,
  type ScanDraftInput,
} from "../artifact-scan-draft";
import type { FinalizationOptions } from "../scan-finalization";
import {
  deriveFindingIdentity,
  hasRequiredFindingText,
  portableRelativePath,
  safeRelativePath,
  SealedContractError,
} from "../contract-values";
import { normalizePersistedFindingDetails } from "../finding-normalization";
import type { Finding, FindingsDocument, ScanManifest } from "../models";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import { defaultPluginRoot } from "../helpers/helper-files";
import { validateFindingRows } from "../sealed-contract";
import { validateParsedJson } from "../validate-json";
import { stripScanText } from "./scan-text";

type Fields = Record<string, unknown>;
const slug = /^[a-z0-9][a-z0-9._/-]*$/u;

function normalize(row: Fields) {
  const changed: string[] = [];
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
    if (typeof raw !== "string" || !hasRequiredFindingText(raw))
      throw new Error(key + ": expected a non-empty string");
    if (slug.test(raw)) continue;
    const value = raw
      .toLowerCase()
      .replace(/[^a-z0-9._/-]+/gu, "-")
      .replace(/^[._/-]+|[._/-]+$/gu, "");
    if (!slug.test(value))
      throw new Error(key + ": expected a stable lowercase semantic slug");
    owner[key] = value;
    changed.push(label);
  }
  if (isRecord(row.severity)) {
    const changes = row.severity.changeConditions;
    if (
      Array.isArray(changes) &&
      changes.length &&
      changes.every(hasRequiredFindingText)
    ) {
      row.severity.changeConditions = changes.map(stripScanText).join(" ");
      changed.push("severity change conditions");
    }
  }
  return changed;
}

function salvageEvidence(
  row: Fields,
  valid: ValidateFunction,
  warnings: string[],
) {
  if (!("codeEvidence" in row)) return;
  const evidence = row.codeEvidence;
  const entries = new Map<string, Fields | null>();
  if (!Array.isArray(evidence))
    warnings.push("Skipped malformed codeEvidence: expected an array.");
  else
    for (const [i, item] of evidence.entries()) {
      try {
        if (
          !isRecord(item) ||
          !valid(item) ||
          !hasRequiredFindingText(item.code) ||
          typeof item.id !== "string"
        )
          throw new Error("Invalid evidence row");
        validateParsedJson(item, "codeEvidence");
        safeRelativePath(item.path as string, "evidence path");
        if (entries.has(item.id)) {
          // Conflicting excerpts cannot both support the same evidence reference.
          if (!isDeepStrictEqual(entries.get(item.id), item))
            entries.set(item.id, null);
          throw new Error("duplicate code-evidence id");
        }
        entries.set(item.id, item);
      } catch (error) {
        warnings.push(
          "Skipped malformed codeEvidence: row " +
            (i + 1) +
            ": " +
            (error as Error).message +
            ".",
        );
      }
    }
  const kept = [...entries.values()].filter(isRecord);
  if (kept.length || (Array.isArray(evidence) && !evidence.length))
    row.codeEvidence = kept;
  else delete row.codeEvidence;
}

function evidenceStrength(row: Fields) {
  const ids = new Set<string>(),
    codes = new Set<string>();
  let count = 0;
  function accept(item: unknown, embedded: boolean) {
    if (
      !isRecord(item) ||
      !hasRequiredFindingText(item.code) ||
      (embedded && codes.has(item.code))
    )
      return;
    if (hasRequiredFindingText(item.id)) {
      if (ids.has(item.id)) return;
      ids.add(item.id);
    }
    codes.add(item.code);
    count++;
  }
  for (const section of [row, row.rootCause, row.root_cause]) {
    if (!isRecord(section)) continue;
    for (const key of ["codeEvidence", "code_evidence"]) {
      const rows = section[key];
      if (Array.isArray(rows))
        for (const item of rows) accept(item, section !== row);
    }
    if (section !== row) accept({ code: section.code }, true);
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
  const history = Array.isArray(provenance.previousFindings)
    ? provenance.previousFindings
    : [];
  for (const entry of [...(Array.isArray(old) ? old : []), loser]) {
    if (!history.some((item) => isDeepStrictEqual(item, entry)))
      history.push(entry);
  }
  provenance.previousFindings = history;
}

// Stopped scans can retain independently valid findings. New completed scans
// must instead repair every invalid record before crossing the seal boundary.
export async function recoverUnsealedFindings(
  scan: ScanManifest["scan"],
  findings: FindingsDocument,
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
  const schema = JSON.parse(
    await readFile(join(schemaDirectory, "findings.schema.json"), "utf8"),
  );
  const ajv = new Ajv2020({ strict: false });
  ajv.addSchema(schema, "findings");
  function validator(path: string) {
    const rule = ajv.getSchema("findings#/properties/findings/items" + path);
    if (!rule) throw new SealedContractError("Missing finding schema: " + path);
    return rule;
  }
  const valid = validator("");
  const evidence = validator("/properties/codeEvidence/items");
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
    for (const [index, value] of findings.findings.entries()) {
      const n = index + 1;
      const notes: string[] = [];
      try {
        if (!isRecord(value)) throw new Error("expected an object");
        const row: Fields = value;
        // A file-authored draft may omit identity. Validate with a derived
        // identity, but let the reconciled batch assign sibling instances.
        const derive = beforeReconciliation && row.identity === undefined;
        if (derive) row.identity = buildFindings([row])[0].identity;
        salvageEvidence(row, evidence, notes);
        const changed = normalize(row);
        const canonical = deriveFindingIdentity(
          scan.id,
          scan.target.targetId,
          value.ruleId,
          value.identity,
        );
        Object.assign(row, canonical);
        for (const [field, check] of optional) {
          if (!(field in row)) continue;
          try {
            if (!check(row[field]))
              throw new Error(ajv.errorsText(check.errors));
            if (field === "writeup" && value.writeup) {
              const path = portableRelativePath(
                value.writeup.reportPath,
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
        validateFindingRows(scan, [value], "tracking");
        if (beforeReconciliation)
          validateFindingSemantics([row] as ScanDraftInput["findings"]);
        if (derive) delete row.identity;
        if (changed.length)
          notes.push(
            `Recovered finding ${n}: normalized ${changed.join(", ")}.`,
          );
      } catch (error) {
        const warning = `Skipped malformed finding ${n}: ${(error as Error).message}.`;
        warnings.push(warning);
        discarded.push(warning);
        onDiscard?.(value);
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
