import { expect, test } from "bun:test";
import { inspectPath } from "../src/validation/report/path.js";
import { prepareDependencyReport } from "../src/validation/report/model.js";
import {
  report,
  repositoryReport,
  reviewed,
} from "./support/dependency-report-fixtures.js";

test("missing and unreviewed citations leave every frame unselectable", () => {
  const path = "src/handler-1.ts";
  const use = reviewed(1, {
    // Only line 2 was reviewed.
    evidence: [{ path, startLine: 1, endLine: 2, supports: [] }],
    trace: [
      {
        kind: "source",
        label: "Missing",
        site: { path: "different.ts", line: 2 },
      },
      { kind: "handoff", label: "Unreviewed", site: { path, line: 1 } },
      { kind: "gap", label: "Producer unknown" },
    ],
  });
  const finding = prepareDependencyReport(repositoryReport(report([use])))
    .sections[0]!.prepared!.findings[0]!;
  const result = inspectPath(finding);
  expect(result.frames.map((f) => f.role)).toEqual(["gap", "gap", "gap"]);
  expect(result.initialIndex).toBe(-1);
});
