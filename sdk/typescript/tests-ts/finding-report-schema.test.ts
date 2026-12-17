import { Ajv2020 } from "ajv/dist/2020.js";
import { expect, test } from "bun:test";
import { z } from "zod";
import {
  checkReportSchema,
  findingAssessmentSchema,
  firstPartyReportSchema,
} from "../src/exploitability/report/schema.js";

test("first-party verdict requirements agree across model answers and published reports", () => {
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  const acceptsReport = ajv.compile(
    z.toJSONSchema(checkReportSchema, { reused: "ref" }),
  );
  const acceptsAnswer = ajv.compile(z.toJSONSchema(findingAssessmentSchema));
  const citation = {
    path: "routes.ts",
    startLine: 4,
    endLine: 6,
    reason: "Document lookup",
  };
  const open = ["Which policy applies?"];
  const coverage = ["Checked the document handler"];
  const reason = "Checked the owner policy";
  for (const [verdict, questions, evidence, valid] of [
    ["potentially_exploitable", [], [citation], true],
    ["potentially_exploitable", open, [], false],
    ["ruled_out", [], [citation], true],
    ["ruled_out", open, [], false],
    ["unknown", open, [], true],
    ["unknown", [], [citation], false],
    ["exploitable", [], [citation], false],
  ] as const) {
    const result = { verdict, questions, reason };
    const answer = { index: 0, ...result, coverage, evidence };
    const report = {
      schemaVersion: 4,
      subject: { kind: "findings" },
      target: { repository: "demo", sha: "a".repeat(40) },
      status: "complete",
      vulnerabilities: [
        {
          kind: "finding",
          id: "F-1",
          title: "Document access",
          status: "complete",
          result: {
            ...result,
            findingRefs: [],
            review: { status: "not_reviewed" },
          },
          coverage,
          evidence,
        },
      ],
    };
    expect(findingAssessmentSchema.safeParse(answer).success, verdict).toBe(
      valid,
    );
    expect(acceptsAnswer(answer), verdict).toBe(valid);
    expect(firstPartyReportSchema.safeParse(report).success, verdict).toBe(
      valid,
    );
    expect(acceptsReport(report), verdict).toBe(valid);
  }
});
