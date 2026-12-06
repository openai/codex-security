import { expect, test } from "bun:test";
import { initGitFixture } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { approvedReview } from "./support/dependency-review-fixture.js";
import { defaultDependencyCallerScope } from "../src/exploitability/caller-scope.js";
import { runReviewedDependencyCheck } from "../src/exploitability/analyzers/repository/check.js";

test.each([
  ["default", undefined],
  [
    "explicit",
    "Only production services. Independent tests are outside scope.",
  ],
] as const)(
  "a %s production scope excludes the only manifest under tests",
  async (_, scope) => {
    await using repo = await scopedTemporaryDirectory("scope-check-");
    initGitFixture(repo.path, {
      "tests/package.json": JSON.stringify({
        dependencies: { "fixture-parser": "1.0.0" },
      }),
    });
    let reviewed = false;
    const result = await runReviewedDependencyCheck(
      {
        subject: "npm:fixture-parser",
        vulnDescription: "A caller must pass untrusted data to parse.",
        scope,
        ...(scope && {
          sources: [],
          sinks: [{ function: "parse" }],
          excludePaths: ["examples"],
        }),
        directory: repo.path,
        signal: new AbortController().signal,
      },
      {
        runAgent: async ({ prompt, onCoordinatorAnswer }) => {
          const input = JSON.parse(prompt.split("\n\n").at(-1)!);
          if (!input.claims) {
            expect(input.callerScope.toLowerCase()).toContain("production");
            expect(input.scopes).toMatchObject([
              { component: "fixture-parser" },
            ]);
            const answer = JSON.stringify({
              uses: [],
              limitations: [
                "The dependency is declared only for independent tests.",
              ],
            });
            expect(await onCoordinatorAnswer!(answer)).toBeUndefined();
            return answer;
          }
          reviewed = true;
          return approvedReview(input.claims);
        },
      },
    );
    expect(reviewed).toBe(true);
    const vulnerability = result.vulnerabilities[0]!;
    expect(vulnerability.findings).toHaveLength(0);
    const coverage = vulnerability.analyses.find(
      (a) => a.analyzer === "repository",
    )!.coverage!;
    if (scope) {
      const [boundary] = coverage.assumptions;
      expect(boundary).toContain(scope);
      expect(boundary).toContain("source boundary: []");
      expect(boundary).toContain('sink boundary: [{"function":"parse"}]');
      expect(boundary).toContain('broad source searches: ["examples"]');
      expect(coverage.limitations).toContain(
        "The dependency is declared only for independent tests.",
      );
    } else expect(coverage.assumptions).toEqual([defaultDependencyCallerScope]);
  },
);
