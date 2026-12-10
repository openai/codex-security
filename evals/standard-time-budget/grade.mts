import { sourceEvidence } from "../source-evidence.mts";
import { posix } from "node:path";
import type {
  Finding as ScanFinding,
  FindingCodeEvidence,
  FindingLocation,
} from "../../sdk/typescript/src/models.js";
import type { Fixture, SourceCase } from "./fixtures.mts";

export type SourceLocation = FindingLocation;
type Finding = Pick<ScanFinding, "title" | "locations"> & {
  taxonomy: Pick<ScanFinding["taxonomy"], "cwe">;
  codeEvidence?: Pick<
    FindingCodeEvidence,
    "path" | "startLine" | "endLine" | "code" | "role"
  >[];
};

export interface Result {
  findings: Finding[];
  [key: string]: unknown;
}

interface EvidenceError {
  findingIndex?: number;
  evidenceIndex?: number;
  locationIndex?: number;
  caseId?: string;
  reason: string;
}

interface EvidenceCitation {
  declared: SourceLocation;
  verified?: SourceLocation;
}

export type GradeReport = ReturnType<typeof gradeResult>;

function overlaps(location: SourceLocation, expected: SourceCase) {
  return (
    posix.normalize(location.path) === expected.path &&
    location.startLine <= (expected.endLine ?? expected.line) &&
    (location.endLine ?? location.startLine) >= expected.line
  );
}

function matchesLocation(
  location: SourceLocation,
  expected: SourceCase,
  citations: EvidenceCitation[],
  requirePrimaryRole: boolean,
) {
  if (!overlaps(location, expected)) return false;
  if (location.role) {
    if (!requirePrimaryRole) {
      return !/^(supporting|support|context|consumer|expected_control)$/u.test(
        location.role,
      );
    }
    if (location.role === "root_control" || location.role === "sink")
      return true;
    if (
      location.role !== "entrypoint" &&
      location.role !== "entrypoint/wrapper"
    )
      return false;
  }

  // The evidence must identify the role on a gold line the location cites.
  const cited = {
    ...expected,
    line: Math.max(expected.line, location.startLine),
    endLine: Math.min(
      expected.endLine ?? expected.line,
      location.endLine ?? location.startLine,
    ),
  };
  const hasVerifiedRole = (...roles: string[]) =>
    citations.some(
      ({ verified }) =>
        verified &&
        roles.includes(verified.role ?? "") &&
        overlaps(verified, cited),
    );
  if (requirePrimaryRole)
    return hasVerifiedRole("entrypoint", "root_control", "sink");
  return (
    !hasVerifiedRole("expected_control") ||
    citations.some(
      ({ declared }) =>
        declared.role !== "expected_control" && overlaps(declared, cited),
    )
  );
}

function inspectEvidence(
  finding: Finding,
  sources: ReturnType<typeof sourceEvidence>,
  findingIndex: number,
) {
  const entries = finding.codeEvidence ?? [];
  const ranges: SourceLocation[] = [];
  const citations: EvidenceCitation[] = [];
  const errors: EvidenceError[] = [];
  if (!entries.length) {
    errors.push({ findingIndex, reason: "missing code evidence" });
  }
  for (const [evidenceIndex, entry] of entries.entries()) {
    const { range, verified } = sources.inspect(entry);
    const citation: EvidenceCitation = {
      declared: { ...entry, endLine: entry.endLine ?? range.endLine },
    };
    citations.push(citation);
    if (!verified) {
      errors.push({
        findingIndex,
        evidenceIndex,
        reason: "code does not match source at the cited lines",
      });
    } else if (!sources.validRange(entry)) {
      errors.push({
        findingIndex,
        evidenceIndex,
        reason: "code evidence range does not exist in the source",
      });
    } else {
      ranges.push(range);
      citation.verified = {
        ...range,
        endLine: Math.min(range.endLine, entry.endLine ?? range.endLine),
      };
    }
  }
  return { ranges, citations, errors };
}

export function gradeResult(result: Result, fixture: Fixture) {
  const { findings } = result;
  const sources = sourceEvidence(fixture.files, posix.normalize);
  const evidenceErrors: EvidenceError[] = [];
  const unmatchedFindings = [];
  const multiCaseFindings = [];
  const safeControlDetails = [];
  const foundIds = new Set<string>();
  const seenCaseSets = new Set<string>();
  let duplicateFindings = 0;
  for (const [findingIndex, finding] of findings.entries()) {
    const evidence = inspectEvidence(finding, sources, findingIndex);
    const locations = finding.locations.filter((location, locationIndex) => {
      if (sources.validRange(location)) return true;
      evidence.errors.push({
        findingIndex,
        locationIndex,
        reason: "location path or line range does not exist in the source",
      });
      return false;
    });
    evidenceErrors.push(...evidence.errors);
    const cwes = new Set(
      finding.taxonomy.cwe.map((cwe) => String(cwe).trim().toUpperCase()),
    );
    const matching = (cases: SourceCase[], primary: boolean) =>
      cases.filter(
        (expected) =>
          expected.cwes.some((cwe) => cwes.has(cwe)) &&
          locations.some((location) =>
            matchesLocation(location, expected, evidence.citations, primary),
          ),
      );
    const candidates = matching(fixture.positives, true);
    const matched = candidates.filter((expected) => {
      const grounded = evidence.ranges.some((range) =>
        overlaps(range, expected),
      );
      if (!grounded) {
        evidenceErrors.push({
          findingIndex,
          caseId: expected.id,
          reason: "code evidence does not cover the expected source line",
        });
      }
      return grounded && evidence.errors.length === 0;
    });
    if (matched.length) {
      // Matches follow fixture order regardless of the order of cited locations.
      const caseIds = matched.map((expected) => expected.id);
      const key = JSON.stringify(caseIds);
      if (seenCaseSets.has(key)) duplicateFindings++;
      seenCaseSets.add(key);
      for (const id of caseIds) foundIds.add(id);
      if (caseIds.length > 1) multiCaseFindings.push({ findingIndex, caseIds });
    }
    const controls = matching(fixture.controls, false);
    if (controls.length) {
      safeControlDetails.push({
        findingIndex,
        title: finding.title,
        controlIds: controls.map((entry) => entry.id),
      });
    }
    if (!matched.length && !controls.length) {
      unmatchedFindings.push({
        findingIndex,
        title: finding.title,
        reason: candidates.length
          ? "expected case lacks authentic evidence"
          : "no matching source location and CWE in the gold cases",
      });
    }
  }
  const cases = fixture.positives.map((expected) => ({
    id: expected.id,
    found: foundIds.has(expected.id),
  }));
  const matchedIds = cases
    .filter((entry) => entry.found)
    .map((entry) => entry.id);
  const foundCount = matchedIds.length;
  const expectedCount = cases.length;
  const needsAdjudication =
    unmatchedFindings.length > 0 ||
    safeControlDetails.length > 0 ||
    evidenceErrors.length > 0 ||
    multiCaseFindings.length > 0;
  return {
    passed: foundCount === expectedCount && !needsAdjudication,
    recall: foundCount / expectedCount,
    foundCount,
    expectedCount,
    matchedIds,
    cases,
    duplicateFindings,
    safeControlFindings: safeControlDetails.length,
    safeControlDetails,
    unmatchedFindings,
    evidenceErrors,
    multiCaseFindings,
    needsAdjudication,
    gradingMethod:
      "Heuristic source-line, CWE, and verbatim evidence matching; not independent exploit validation. Review citation errors, unmatched findings, safe-control overlaps, and findings that match multiple cases.",
  };
}
