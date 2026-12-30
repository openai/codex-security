import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import Ajv2020, { type ValidateFunction } from "ajv/dist/2020.js";
import {
  buildFindings,
  type CanonicalDraft,
  findingsWithinScope,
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
  unidentifiedDuplicateCheck,
} from "../finding-normalization";
import type { Finding, FindingsDocument, ScanScope } from "../models";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import { defaultPluginRoot } from "../helpers/helper-files";
import { validateFindingRows } from "../sealed-contract";
import { validateParsedJson } from "../validate-json";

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
  function identifier(owner: Fields, key: string, label: string) {
    const raw = owner[key];
    if (!nonblank(raw)) throw new Error(key + ": expected a non-empty string");
    if (slug.test(raw)) return raw;
    const value = semanticIdentifier(raw, "", "recovery");
    if (!slug.test(value))
      throw new Error(key + ": expected a stable lowercase semantic slug");
    owner[key] = value;
    changed.push(label);
    return value;
  }
  const ruleId = identifier(row, "ruleId", "rule identifier");
  const anchor = identifier(identity, "anchor", "semantic anchor");
  if ("instance" in identity) identifier(identity, "instance", "instance");
  if (recoverChangeConditions(row)) changed.push("severity change conditions");
  return { changed, ruleId, identity: Object.assign(identity, { anchor }) };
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
  const history = Array.isArray(provenance.previousFindings)
    ? provenance.previousFindings
    : [];
  for (const entry of [...(Array.isArray(old) ? old : []), loser]) {
    if (!history.some((item) => isDeepStrictEqual(item, entry)))
      history.push(entry);
  }
  provenance.previousFindings = history;
}

// A worker can leave invalid rows in an otherwise complete document.
export type UnsealedFindingsDocument = Omit<FindingsDocument, "findings"> & {
  findings: unknown[];
};

// Stopped scans can retain independently valid findings. New completed scans
// must instead repair every invalid record before crossing the seal boundary.
export async function recoverUnsealedFindings(
  scan: Parameters<typeof validateFindingRows>[0] & { scope: ScanScope },
  input:
    | { document: UnsealedFindingsDocument }
    | { draft: { scanId: string; findings: unknown } },
  dir: string,
  warnings: string[],
  {
    schemaDirectory = join(defaultPluginRoot(), "schemas"),
    findingScope,
  }: Pick<FinalizationOptions, "schemaDirectory" | "findingScope"> = {},
  onDiscard?: (value: unknown) => void,
) {
  const beforeReconciliation = "draft" in input;
  const findings = beforeReconciliation ? input.draft : input.document;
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
  const candidates: CanonicalDraft["findings"] = [];
  const isDuplicate = beforeReconciliation
    ? unidentifiedDuplicateCheck(findings.findings)
    : undefined;
  const kept = new Map<string, Finding>();
  const owners = new Map<string, string>();
  const diff = findingScope && "has" in findingScope ? findingScope : undefined;
  try {
    const rows: unknown[] = findings.findings;
    for (const [index, row] of rows.entries()) {
      const n = index + 1;
      const notes: string[] = [];
      let derive: boolean;
      try {
        if (!isRecord(row)) throw new Error("expected an object");
        // A file-authored draft may omit identity. Validate with a derived
        // identity, but let the reconciled batch assign sibling instances.
        derive = beforeReconciliation && row.identity === undefined;
        if (derive) row.identity = buildFindings([row])[0].identity;
        salvageEvidence(row, evidence, notes);
        const { changed, ruleId, identity } = normalize(row);
        const canonical = deriveFindingIdentity(
          scan.id,
          scan.target.targetId,
          ruleId,
          identity,
        );
        Object.assign(row, canonical);
        for (const [field, check] of optional) {
          if (!(field in row)) continue;
          try {
            if (!check(row[field]))
              throw new Error(ajv.errorsText(check.errors));
            if (field === "writeup") {
              if (
                !isRecord(row.writeup) ||
                typeof row.writeup.reportPath !== "string"
              )
                throw new Error("expected writeup.reportPath");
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
        validateFindingRows(scan, [row], "tracking");
        if (beforeReconciliation) validateFindingSemantics([row]);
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
      const value = row;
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
        let candidate: CanonicalDraft["findings"][number] = value;
        if (derive) {
          const { identity: _identity, ...unidentified } = value;
          candidate = unidentified;
        }
        if (isDuplicate?.(candidate)) {
          warnings.push(
            `Skipped malformed finding ${n}: duplicate logical finding.`,
          );
          continue;
        }
        candidates.push(candidate);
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
    if (beforeReconciliation) input.draft.findings = candidates;
    else input.document.findings = [...kept.values()];
    return discarded;
  } finally {
    root.close();
  }
}
