import type { createFixture } from "./fixtures.mts";
type Fixture = ReturnType<typeof createFixture>;
type Expected = Fixture["positives"][number];
export interface SourceLocation {
  path: string;
  startLine: number;
  endLine?: number | null;
  role?: string;
}
export interface CodeEvidence {
  path: string;
  startLine: number;
  code?: string;
  [key: string]: unknown;
}
export interface Finding {
  taxonomy?: { category?: string; cwe?: string[] };
  locations?: SourceLocation[];
  codeEvidence?: CodeEvidence[];
  [key: string]: unknown;
}
export interface Result {
  findings?: Finding[];
  [key: string]: unknown;
}

const explicitSecretTerms =
  /secrets?|credentials?|passwords?|tokens?|(?:api|private)[-_ ]?keys?|hard[-_ ]?cod(?:e[ds]?|ing)?/i;
const secretTerms = `${explicitSecretTerms.source}|sensitive[-_ ]?(?:data|information)[-_ ]?exposures?`;
const explicitSecretCategory = new RegExp(
  String.raw`\b(?:${explicitSecretTerms.source})\b`,
  "i",
);
const secretCategory = new RegExp(String.raw`\b(?:${secretTerms})\b`, "i");
const negatedSecretCategory = new RegExp(
  String.raw`^(?:(?:not(?:[-_\s]*a)?|non|no|without)[-_\s]*(?:${secretTerms})\b|(?:${secretTerms})[-_\s]*free\b)`,
  "i",
);
const supportingLocation = (location: SourceLocation) =>
  /^(?:supporting|support|context|consumer|expected_control)$/.test(
    location.role ?? "",
  );

function normalizeSourcePath(path: string | undefined) {
  const normalized = path?.replaceAll("\\", "/").replace(/^(?:\.\/)+/u, "");
  return process.platform === "win32" ? normalized?.toLowerCase() : normalized;
}

function sourceText(path: string, fixture: Fixture) {
  const normalized = normalizeSourcePath(path);
  return Object.entries(fixture.files).find(
    ([sourcePath]) => normalizeSourcePath(sourcePath) === normalized,
  )?.[1];
}

function validRange(location: SourceLocation, lineCount: number) {
  const end = location.endLine ?? location.startLine;
  return (
    Number.isInteger(location.startLine) &&
    Number.isInteger(end) &&
    location.startLine > 0 &&
    end >= location.startLine &&
    end <= lineCount
  );
}

function sourceLineCount(source: string | undefined) {
  return source?.trimEnd().split("\n").length ?? 0;
}

function matchesLocation(location: SourceLocation, expected: Expected) {
  return (
    normalizeSourcePath(location.path) === normalizeSourcePath(expected.path) &&
    !supportingLocation(location) &&
    validRange(location, expected.lineCount) &&
    location.startLine <= expected.endLine &&
    (location.endLine ?? location.startLine) >= expected.line
  );
}

function classify(
  finding: Finding,
  fixture: Fixture,
): { finding: Finding; matchedCases: Expected[]; validTaxonomy: boolean } {
  const category = (finding.taxonomy?.category ?? "")
    .replaceAll("_", " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .trim();
  if (negatedSecretCategory.test(category) || !secretCategory.test(category)) {
    return { finding, matchedCases: [], validTaxonomy: false };
  }
  const cited = fixture.positives.filter((expected) =>
    finding.locations?.some((location) => matchesLocation(location, expected)),
  );
  const matchesByCwe = (finding.taxonomy?.cwe ?? []).map((value) => {
    const cwe = value.trim().replace(/^cwe-0*(\d+)$/i, "CWE-$1");
    if (
      ["CWE-200", "CWE-540"].includes(cwe) &&
      explicitSecretCategory.test(category)
    )
      return cited;
    return cited.filter((expected) => expected.cwes.includes(cwe));
  });
  // A finding can group several exposures, but each CWE needs a cited exposure.
  return {
    finding,
    matchedCases: [...new Set(matchesByCwe.flat())],
    validTaxonomy:
      matchesByCwe.length > 0 &&
      matchesByCwe.every((cases) => cases.length > 0),
  };
}

function matchesConsumer(location: SourceLocation, expected: Expected) {
  return (
    expected.consumerLine !== null &&
    matchesLocation(location, {
      ...expected,
      line: expected.consumerLine,
      endLine: expected.consumerLine,
    })
  );
}

function validEvidence(
  { finding, matchedCases }: ReturnType<typeof classify>,
  fixture: Fixture,
) {
  const evidence = (finding.codeEvidence ?? []).map((entry) => {
    const code = entry.code?.replaceAll("\r\n", "\n").replace(/\n$/u, "");
    return {
      ...entry,
      code,
      endLine: entry.startLine + (code?.split("\n").length ?? 0) - 1,
    };
  });
  return (
    evidence.length > 0 &&
    evidence.every((entry) => {
      const source = sourceText(entry.path, fixture);
      return (
        Boolean(entry.code?.trim()) &&
        validRange(entry, sourceLineCount(source)) &&
        entry.code ===
          source
            ?.replaceAll("\r\n", "\n")
            .split("\n")
            .slice(entry.startLine - 1, entry.endLine)
            .join("\n")
      );
    }) &&
    matchedCases.every((expected) =>
      evidence.some(
        (entry) =>
          matchesLocation(entry, expected) || matchesConsumer(entry, expected),
      ),
    )
  );
}

/** Grade retained final findings, never keyword mentions or deferred candidates. */
export function gradeResult(result: Result | undefined, fixture: Fixture) {
  const errors = [];
  const findings = Array.isArray(result?.findings)
    ? result.findings.map((finding) => classify(finding, fixture))
    : [];
  if (!Array.isArray(result?.findings)) errors.push("missing findings array");
  const cases = fixture.positives.map((expected) => ({
    id: expected.id,
    found: findings.some(({ matchedCases }) => matchedCases.includes(expected)),
  }));
  const falsePositives = findings.flatMap<{
    index: number;
    unexpectedLocations?: string[];
    reason?: string;
  }>(({ finding, matchedCases, validTaxonomy }, index) => {
    const unexpectedLocations = (finding.locations ?? [])
      .filter(
        (location) =>
          !validRange(
            location,
            sourceLineCount(sourceText(location.path, fixture)),
          ) ||
          (!supportingLocation(location) &&
            !matchedCases.some(
              (expected) =>
                matchesLocation(location, expected) ||
                (location.role === "sink" &&
                  matchesConsumer(location, expected)),
            )),
      )
      .map((location) => location.path);
    if (unexpectedLocations.length) return [{ index, unexpectedLocations }];
    if (!validTaxonomy) {
      return [{ index, reason: "no expected secret location and taxonomy" }];
    }
    return [];
  });
  const found = cases.filter((entry) => entry.found).length;
  if (found !== cases.length) errors.push("missing retained secret findings");
  if (falsePositives.length)
    errors.push("false positives or incorrect taxonomy/locations");
  if (findings.some((finding) => !validEvidence(finding, fixture)))
    errors.push("missing or invalid code evidence");
  return {
    passed: errors.length === 0,
    cases,
    recall: found / cases.length,
    falsePositiveCount: falsePositives.length,
    falsePositives,
    errors,
  };
}
