import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defaultDependencyCallerScope } from "../src/exploitability/caller-scope.js";
import { runReviewedDependencyCheck } from "../src/exploitability/analyzers/repository/check.js";

test("a production-only investigation can close a checkout with a test-only manifest", async () => {
  const directory = await mkdtemp(join(tmpdir(), "scope-check-"));
  try {
    await mkdir(join(directory, "tests"));
    await writeFile(
      join(directory, "tests/package.json"),
      JSON.stringify({ dependencies: { "fixture-parser": "1.0.0" } }),
    );
    const git = (...args: string[]) =>
      execFileSync("git", ["-C", directory, ...args]);
    git("init", "-q");
    git("add", ".");
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "-qm",
      "Fixture",
    );
    for (const scope of [
      undefined,
      "Only production services. Independent tests are outside scope.",
    ]) {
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
          directory,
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
            return JSON.stringify({
              decisions: input.claims.map(
                (claim: { id: string; revision: number; hash: string }) => ({
                  id: claim.id,
                  revision: claim.revision,
                  hash: claim.hash,
                  approved: true,
                  evidenceKeys: [],
                  reason:
                    "Checked the only manifest against the caller boundary.",
                }),
              ),
            });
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
      } else
        expect(coverage.assumptions).toEqual([defaultDependencyCallerScope]);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
