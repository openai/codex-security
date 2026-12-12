import type { ScaResult } from "../../src/sca-types.js";

export function syntheticDependencyResult(
  status: ScaResult["status"] = "completed",
  outputDir = "/synthetic/output",
): ScaResult {
  return {
    schemaVersion: "sca/v0",
    status,
    startedAt: "2026-09-01T00:00:00Z",
    completedAt: "2026-09-01T00:01:00Z",
    repository: {
      path: "/synthetic/repository",
      revision: "synthetic-revision",
      dirty: false,
    },
    scanner: {
      name: "osv-scanner",
      version: "2.6.0",
      argv: ["scan", "source"],
      startedAt: "2026-09-01T00:00:00Z",
      completedAt: "2026-09-01T00:00:30Z",
      exitCode: 0,
      rawOutputPath: `${outputDir}/osv.json`,
      stderrPath: `${outputDir}/osv.stderr`,
      advisoryMode: "online",
      advisorySnapshotId: null,
    },
    coverage: {
      status: status === "completed" ? "complete" : status,
      inputs: [
        {
          path: "package-lock.json",
          sha256: "synthetic-digest",
          format: "npm",
          status: "scanned",
          reason: null,
        },
      ],
      configFiles: [],
      limitations: [],
      unresolvedPackages: 0,
    },
    components: [
      {
        id: "component-1",
        name: "synthetic-package",
        version: "1.0.0",
        ecosystem: "npm",
        sourcePath: "package-lock.json",
        dependencyGroups: [],
      },
    ],
    matches: [],
    assessments: [],
    diagnostics: [],
    model: { model: null, skillDigest: null, threadId: null, costUsd: null },
    outputDir,
  };
}
