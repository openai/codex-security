import { expect, test } from "bun:test";
import { inspectPath } from "../src/exploitability/report/path.js";
import { prepareDependencyReport } from "../src/exploitability/report/model.js";
import {
  report,
  repositoryReport,
  reviewed,
  sourceRef,
} from "./support/dependency-report-fixtures.js";

test("a missing or unreviewed source step is a gap, not a selectable call", () => {
  const line = 2;
  const use = reviewed(1, {
    decidingEvidence: [sourceRef("src/handler-1.ts", line)],
    trace: [
      {
        kind: "source",
        label: "Missing",
        site: { path: "different.ts", line },
      },
      { kind: "gap", label: "Producer unknown" },
    ],
  });
  const finding = prepareDependencyReport(repositoryReport(report([use])))
    .sections[0]!.prepared!.findings[0]!;
  const result = inspectPath(finding);
  expect(result.frames.map((f) => f.role)).toEqual(["gap", "gap"]);
  expect(result.initialIndex).toBe(-1);
});
