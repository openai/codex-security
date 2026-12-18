import { copyCompletedScan } from "./plugin-root.js";
import { hash } from "node:crypto";
import type { JsonObject } from "../src/index.js";
import { git } from "./git-fixture.js";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { ContinuumValidationProvider } from "../src/continuum-validation-provider.js";
import { exportEnvironment, runRepositoryCommand } from "../src/cli.js";
import type { Finding, FindingsDocument, ScanManifest } from "../src/models.js";
import { dependencies, completePatch } from "./cli-fixtures.js";
import { copyRegisteredDraft } from "./support/workbench-fixtures.js";
import { readJson, writeJson } from "./support/json.js";
import { expectCliExit } from "./support/cli-expect.js";
import {
  mockTenzai,
  mockContinuum,
  declinedValidation,
  runtimeAssessment,
  tenzai,
} from "./support/validation-provider.js";
import {
  creation,
  registeredSource,
} from "./support/continuum-validation-fixtures.js";
import { setFindingIdentity } from "./support/finding-identity.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";

function createRepository(repository: string, slug: string) {
  git(dirname(repository), "init", "-q", repository);
  git(repository, "commit", "--allow-empty", "--no-gpg-sign", "-qm", slug);
  git(repository, "remote", "add", "origin", `https://github.com/${slug}`);
  return git(repository, "rev-parse", "HEAD");
}

const temporaryDirectory = useTestDirectory(
  afterEach,
  "saved-finding-evidence-",
);
async function savedEvidence(git = false) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  const environment = {
    ...exportEnvironment(),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const workbench = workbenchCommand(environment);
  await mkdir(join(repository, "src"), { recursive: true });
  const revision = git
    ? createRepository(repository, "example/repo")
    : undefined;
  await mkdir(scanDir, { mode: 0o700 });
  const registered = await workbench(
    scanRegistrationArguments(repository, scanDir),
  );
  const scanId = registered["scanId"] as string;
  await copyRegisteredDraft(scanDir, scanId, {
    kind: revision ? "git_worktree" : "directory_snapshot",
    displayName: "repository",
    targetId: registered["targetId"]!,
    ...(revision ? { revision } : {}),
  });
  const findingsPath = join(scanDir, "findings.json");
  const manifest = await readJson<ScanManifest>(
    join(scanDir, "scan-manifest.json"),
  );
  const document = await readJson<FindingsDocument>(findingsPath);
  const finding = document.findings[0]!;
  const slug = "synthetic".repeat(28);
  const reportPath = `findings/${slug}/${slug}.md`;
  finding.codeEvidence = Array.from({ length: 9 }, (_, index) => ({
    id: `evidence-${index}`,
    label: `Synthetic evidence ${index}`,
    path: "src/extract.py",
    startLine: index + 1,
    code: `synthetic_source_${index}();\n`.repeat(200),
    explanation: "Synthetic source-to-sink evidence.",
  }));
  finding.validation = {
    summary: "Synthetic validation evidence.",
    counterEvidence: ["A mitigation remains unverified. ".repeat(300)],
  };
  finding.writeup = { reportPath };
  Object.assign(finding, {
    createdAt: "2000-01-01T00:00:00Z",
    remediationState: { status: "fixed" },
    validationAssessments: [{ provider: "tenzai", verdict: "REFUTED" }],
    continuumAssessment: { verdict: "EXPLOITABLE", provider: "continuum" },
    matches: [{ occurrenceId: "stale-occurrence" }],
    knownSince: "2000-01-01T00:00:00Z",
    knownScanIds: ["stale-scan"],
    related: [{ occurrenceId: "stale-related-occurrence" }],
    sourceExcerpt: "Stale source excerpt.",
    artifactPaths: ["stale-report.md"],
  });
  const closed = structuredClone(finding);
  closed.identity.anchor = "closed-synthetic-finding";
  delete closed.writeup;
  document.findings.push(closed);
  document.findings.forEach((item) => setFindingIdentity(manifest.scan, item));
  await mkdir(dirname(join(scanDir, reportPath)), { recursive: true });
  await writeFile(join(scanDir, reportPath), "# Synthetic finding report\n");
  await writeJson(findingsPath, document);
  await workbench(["complete-scan", "--scan-id", scanId]);
  const canonical = await readJson<FindingsDocument>(findingsPath);
  expect(canonical.findings).toHaveLength(2);
  const occurrenceId = canonical.findings[1]!.occurrenceId;
  const deps = dependencies({ onWorkbench: workbench });
  deps.createSecurity = () => {
    throw new Error("Triage started Codex");
  };
  const note = "--dry-run is an option in the sample.";
  const { stdout } = await expectCliExit(
    0,
    [
      "findings",
      "false-positive",
      occurrenceId,
      "--reason",
      `  ${note}  `,
      "--json",
    ],
    deps,
  );
  expect(JSON.parse(stdout).scan.findings).toContainEqual(
    expect.objectContaining({
      occurrenceId,
      triage: expect.objectContaining({
        status: "closed",
        closeReason: "false_positive",
        note,
      }),
    }),
  );
  const config = join(root, "project.json");
  const validation = {
    provider: "continuum",
    continuum: { environment_id: "synthetic" },
    tenzai,
  };
  await writeJson(config, { scan: { validation } });
  const validate = ["validate", "--scan", scanId, "-c", config];
  const state = environment.CODEX_SECURITY_STATE_DIR;
  function saved(options: Parameters<typeof dependencies>[0] = {}) {
    const current = dependencies({
      onWorkbench: workbench,
      environment: { CODEX_SECURITY_STATE_DIR: state },
      ...options,
    });
    delete current.readSavedFindings;
    return current;
  }
  return {
    root,
    repository,
    scanDir,
    scanId,
    workbench,
    canonical,
    validate,
    state,
    saved,
  };
}

test("saved validation polls receipts after edits but cannot upload for a replacement checkout", async () => {
  const fixture = await savedEvidence(true);
  let source = "example/repo";
  const calls: string[] = [];
  const receipt = creation("f", "synthetic");
  const provider = new ContinuumValidationProvider({
    environmentId: "synthetic",
    launcher: async (op) => {
      const setup = registeredSource(op, "synthetic", source);
      if (setup) return setup;
      calls.push(op);
      if (op === "create-code-finding") return receipt;
      if (op === "get-code-finding") return { ...receipt, status: "DISCARDED" };
      throw new Error(`Unexpected operation ${op}`);
    },
  });
  const run = provider.validateBatch.bind(provider);
  using _batch = spyOn(
    ContinuumValidationProvider.prototype,
    "validateBatch",
  ).mockImplementation(run);
  const current = fixture.saved();
  const previous = process.env["CODEX_SECURITY_STATE_DIR"];
  process.env["CODEX_SECURITY_STATE_DIR"] = fixture.state;
  try {
    await expectCliExit(0, [...fixture.validate, "--json"], current);
    await writeFile(join(fixture.repository, "changed.txt"), "local edit");
    await expectCliExit(
      0,
      [...fixture.validate, "--json", "--auth", "auto"],
      current,
    );
    expect(calls).toEqual([
      "create-code-finding",
      "get-code-finding",
      "get-code-finding",
    ]);

    await rename(fixture.repository, join(fixture.root, "original"));
    source = "example/replacement";
    createRepository(fixture.repository, source);
    calls.length = 0;
    for (const format of ["json", "jsonl"]) {
      const { stdout } = await expectCliExit(
        1,
        [...fixture.validate, "--format", format, "--full-output"],
        current,
      );
      const result = JSON.parse(stdout);
      expect(result.ok).toBe(false);
      expect(result.data.items[0].unavailable).toMatch(
        /checkout path was replaced/,
      );
    }
    expect(calls).toEqual([]);
  } finally {
    if (previous === undefined) delete process.env["CODEX_SECURITY_STATE_DIR"];
    else process.env["CODEX_SECURITY_STATE_DIR"] = previous;
  }
});

test("saved patch and verification tasks receive complete sealed evidence and live workbench state", async () => {
  const fixture = await savedEvidence();
  const { repository, scanId, saved, state } = fixture;
  const full = fixture.canonical.findings[0]!;
  expect(full.codeEvidence).toHaveLength(9);
  const preview = await fixture.workbench(["get-scan", "--scan-id", scanId]);
  const previewFinding = (
    preview["scan"] as { findings: Finding[] }
  ).findings.find((finding) => finding.occurrenceId === full.occurrenceId)!;
  expect(previewFinding.codeEvidence).toHaveLength(4);
  expect(previewFinding.writeup).toEqual(full.writeup);
  expect(previewFinding["artifactPaths"]).toEqual([full.writeup!.reportPath]);

  const result = declinedValidation(full.occurrenceId);
  const assessment = result.record;
  using batch = mockContinuum(result);
  // A failed save reports the error and still returns the provider result.
  const args = [...fixture.validate, "--json"];
  for (const directory of [repository, state]) {
    const current = saved({
      environment: { CODEX_SECURITY_STATE_DIR: directory },
    });
    const { stdout, stderr } = await expectCliExit(0, args, current);
    expect(JSON.parse(stdout).items).toEqual([assessment]);
    expect(stderr.includes("Could not save validation")).toBe(
      directory === repository,
    );
    expect(batch.mock.calls.at(-1)![0][0]).not.toHaveProperty(
      "continuumAssessment",
    );
  }
  using runtime = mockTenzai(runtimeAssessment(full.occurrenceId));
  await expectCliExit(
    0,
    [...args, "--provider", "tenzai", full.occurrenceId],
    saved(),
  );
  expect(runtime.mock.calls[0]![0][0]).not.toHaveProperty(
    "validationAssessments",
  );
  const history = await expectCliExit(
    0,
    ["validate", "--scan", scanId, "--history", "--json"],
    saved(),
  );
  expect(JSON.parse(history.stdout).items).toMatchObject([
    {
      itemId: full.occurrenceId,
      history: [
        { provider: "continuum", verdict: assessment.verdict },
        { provider: "tenzai", verdict: "CONFIRMED" },
      ],
    },
  ]);
  expect(runtime).toHaveBeenCalledTimes(1);
  expect(batch).toHaveBeenCalledTimes(2);
  // A model-writable projection cannot replace the host conclusion.
  await writeJson(join(fixture.scanDir, "validation.json"), {
    schemaVersion: 1,
    items: [{ ...assessment, verdict: "EXPLOITABLE" }],
  });
  for (const command of ["patch", "verify-fix"]) {
    const received: Finding[] = [];
    const current = saved({
      onRepositoryCommand: runRepositoryCommand,
      onCodex: async (_args, output) => {
        expect(output!.appServer!.directory).toBe(repository);
        if (command === "patch") {
          await writeFile(join(repository, "src", "extract.py"), "fixed");
          received.push(completePatch(output, { files: ["src/extract.py"] }));
        } else {
          received.push(
            ...JSON.parse(output!.appServer!.prompt.split("\n").at(-1)!),
          );
          const result = {
            id: full.occurrenceId,
            status: "fixed",
            evidence: "Verified fix.",
          };
          output!.stdout.write(JSON.stringify({ results: [result] }));
        }
        return 0;
      },
    });
    if (command === "patch") {
      const closed = await expectCliExit(
        2,
        ["patch", fixture.canonical.findings[1]!.occurrenceId],
        current,
      );
      expect(closed.stderr).toContain("requested open finding was not found");
      expect(received).toHaveLength(0);
    }
    const selection =
      command === "patch" ? [full.occurrenceId] : ["--scan", scanId];
    await expectCliExit(0, [command, ...selection, "--json"], current);
    expect(received).toHaveLength(1);
    expect(received[0]!.codeEvidence).toHaveLength(9);
    expect(received[0]).not.toHaveProperty("continuumAssessment");
    expect(received[0]!["validationAssessments"]).toEqual([
      {
        itemId: full.occurrenceId,
        provider: "continuum",
        verdict: assessment.verdict,
        claimMatch: "unknown",
        freshness: { stale: false },
      },
      {
        provider: "tenzai",
        itemId: full.occurrenceId,
        verdict: "CONFIRMED",
        terminalStatus: "SUCCESS",
        resultScope: "deployment",
        claimMatch: "unknown",
        freshness: { stale: false, validatedAt: "2026-01-02T00:00:00Z" },
      },
    ]);
    expect(received[0]).toMatchObject({
      occurrenceId: full.occurrenceId,
      findingId: full.findingId,
      remediationTests: full.remediationTests,
      codeEvidence: full.codeEvidence,
      validation: full.validation,
      writeup: full.writeup,
      triage: { status: "open" },
    });
    for (const key of [
      "createdAt",
      "remediationState",
      "matches",
      "knownSince",
      "knownScanIds",
      "related",
      "sourceExcerpt",
      "artifactPaths",
    ]) {
      expect(received[0]![key]).toEqual(previewFinding[key]);
    }
  }
});

test("patch rechecks files against the workbench's identity and digest before starting Codex", async () => {
  const root = await temporaryDirectory();
  await mkdir(join(root, "src"));
  const source = join(root, "src", "extract.py");
  const scanDir = await copyCompletedScan(root);
  const manifest = join(scanDir, "scan-manifest.json");
  const original = await readFile(manifest);
  const findingsPath = join(scanDir, "findings.json");
  const { scanId, findings } = await readJson<{
    scanId: string;
    findings: JsonObject[];
  }>(findingsPath);
  // The workbench validated these bytes before the SDK opened its descriptors.
  const scan = {
    scanId,
    findings,
    scanDir,
    targetPath: root,
    sealManifestDigest: "sha256:" + hash("sha256", original),
  };
  const current = dependencies({
    onWorkbench: () => ({ scan }),
    onRepositoryCommand: runRepositoryCommand,
    onCodex: async (_args, output) => {
      await writeFile(source, "fixed");
      completePatch(output, { files: ["src/extract.py"] });
      return 0;
    },
  });
  delete current.readSavedFindings;
  const args = () => ["patch", "--scan", scan.scanId];
  await expectCliExit(0, args(), current);
  const onCodex = mock(async () => 0);
  current.runCodex = onCodex;
  async function reject(message: string) {
    const { stderr } = await expectCliExit(2, args(), current);
    expect(onCodex).not.toHaveBeenCalled();
    expect(stderr).toContain(message);
  }
  scan.scanId = "another-scan";
  await reject("do not match selected scan");
  scan.scanId = scanId;
  await writeFile(manifest, original.toString() + "\n");
  await reject("manifest changed");
  await writeFile(manifest, original);
  await rm(findingsPath);
  await reject("findings.json");
});
