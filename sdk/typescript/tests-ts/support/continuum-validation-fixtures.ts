import {
  ContinuumValidationProvider,
  type ContinuumValidationOptions,
  type ContinuumAwsLauncher,
} from "../../src/continuum-validation-provider.js";
import { readFileSync } from "node:fs";
import { beforeEach, afterEach } from "bun:test";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { createTemporaryDirectories } from "./temporary-directories.js";

export function continuumTestRepository() {
  const dirs = createTemporaryDirectories(true);
  const context = { repositoryPath: "" };
  let saved: string | undefined;
  beforeEach(async () => {
    saved = process.env["CODEX_SECURITY_STATE_DIR"];
    const home = await dirs.create("continuum-validation-");
    context.repositoryPath = join(home, "repo");
    process.env["CODEX_SECURITY_STATE_DIR"] = join(home, "state");
    execFileSync("git", ["init", "-q", context.repositoryPath]);
    execFileSync(
      "git",
      ["remote", "add", "origin", "https://github.com/example/project"],
      { cwd: context.repositoryPath },
    );
  });
  afterEach(async () => {
    if (saved === undefined) delete process.env["CODEX_SECURITY_STATE_DIR"];
    else process.env["CODEX_SECURITY_STATE_DIR"] = saved;
    await dirs.cleanup();
  });
  return context;
}

function arn(environmentId: string) {
  return (
    "arn:aws:continuum:us-east-1:123456789012:environments/" + environmentId
  );
}

export function registeredSource(
  op: string,
  environmentId = "environment1",
  repository = "example/project",
) {
  if (op === "get-environment")
    return {
      environmentArn: arn(environmentId),
      configuration: {
        codeConfiguration: {
          sourceConfiguration: {
            repositorySources: [{ integrationId: "integration", repository }],
          },
        },
      },
    };
  if (op === "get-integration") return { integrationType: "GITHUB" };
}

export function creation(findingId: string, environmentId = "environment1") {
  return {
    findingId,
    findingArn: arn(environmentId) + "/code-findings/" + findingId,
  };
}

export function requestBody(args: readonly string[]): string {
  const file = args[1]!;
  if (args[0] !== "--cli-input-json" || !file.startsWith("file://"))
    throw new Error("Expected a request file");
  return readFileSync(file.slice("file://".length), "utf8");
}

export const recorded = JSON.parse(
  readFileSync(
    new URL("../fixtures/continuum-recorded-shape.json", import.meta.url),
    "utf8",
  ),
);
const findingId = recorded.issue.findingIds[0] as string;
export const submittedFinding = {
  ...recorded.findings[findingId],
  severity: { level: "high" },
  occurrenceId: "occ_demo",
};
export const submissionTime = "2026-11-06T15:20:00.000Z";

export function transport(fixture = recorded): ContinuumAwsLauncher {
  const source = recorded.environmentId;
  return async (operation, args) => {
    const reply = registeredSource(operation, source);
    if (reply) return reply;
    const id = args.at(-1)!;
    if (operation === "create-code-finding") return creation(findingId, source);
    if (operation === "get-code-finding" && fixture.findings[id])
      return {
        ...fixture.findings[id],
        source: "Codex Security",
        sourceFindingId: submittedFinding.occurrenceId,
      };
    if (operation === "get-code-issue") return structuredClone(fixture.issue);
    if (operation === "list-code-issue-artifacts")
      return structuredClone(fixture.artifactLists[id]);
    if (operation === "get-code-issue-artifact")
      return structuredClone(fixture.artifacts[id]);
    throw new Error(`Unexpected AWS operation ${operation} ${args.join(" ")}`);
  };
}

export function provider(
  launcher = transport(),
  options: Partial<ContinuumValidationOptions> = {},
) {
  let now = Date.parse(submissionTime);
  return new ContinuumValidationProvider({
    environmentId: recorded.environmentId,
    launcher,
    waitMinutes: 1,
    now: () => new Date(now),
    delay: async (ms) => {
      now += ms;
    },
    ...options,
  });
}

export function declinedValidation(itemId: string) {
  return {
    disposition: "not_applicable" as const,
    report: "Synthetic decline",
    provenance: { provider: "continuum", providerVersion: "1" },
    record: {
      provider: "continuum",
      itemId,
      ...creation("f", "synthetic"),
      submittedAt: "2026-01-01T00:00:00Z",
      verdict: "DISCARDED",
      statusMessage: "Synthetic provider declined validation",
      severityBefore: "high",
      severityAfter: "high",
      reasons: [],
      claimMatch: "unknown" as const,
      freshness: { stale: false, reasons: [] },
    },
  };
}
