import { copyCompletedScan } from "./plugin-root.js";
import { hash } from "node:crypto";
import type { JsonObject } from "../src/index.js";
import { git } from "./git-fixture.js";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { ContinuumValidationProvider } from "../src/continuum-validation-provider.js";
import { exportEnvironment, runRepositoryCommand } from "../src/cli.js";
import type { Finding, FindingsDocument } from "../src/models.js";
import { runWorkbench } from "../src/runtime.js";
import { dependencies, completePatch } from "./cli-fixtures.js";
import { confirmedGroup } from "./support/finding-matches.js";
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
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";

function createRepository(repository: string, slug: string) {
  git(dirname(repository), "init", "-q", repository);
  git(repository, "commit", "--allow-empty", "--no-gpg-sign", "-qm", slug);
  git(repository, "remote", "add", "origin", `https://github.com/${slug}`);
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
  if (git) createRepository(repository, "example/repo");
  await mkdir(scanDir, { mode: 0o700 });
  const registered = await workbench(
    scanRegistrationArguments(repository, scanDir),
  );
  const scanId = registered["scanId"] as string;
  await copyRegisteredDraft(scanDir, scanId, {
    kind: git ? "git_worktree" : "directory_snapshot",
  });
  const findingsPath = join(scanDir, "findings.json");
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
  closed.title = "before\u009d0;test\u009cafter";
  delete closed.writeup;
  document.findings.push(closed);
  await mkdir(dirname(join(scanDir, reportPath)), { recursive: true });
  await writeFile(join(scanDir, reportPath), "# Synthetic finding report\n");
  await writeJson(findingsPath, document);
  await workbench(["complete-scan", "--scan-id", scanId]);
  const canonical = await readJson<FindingsDocument>(findingsPath);
  expect(canonical.findings).toHaveLength(2);
  const occurrenceId = canonical.findings[1]!.occurrenceId;
  const onWorkbench = mock(workbench);
  const deps = dependencies({ onWorkbench });
  deps.createSecurity = () => {
    throw new Error("Triage started Codex");
  };
  const note = "--dry-run";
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
  expect(onWorkbench).toHaveBeenCalledTimes(1);
  expect(stdout).not.toMatch(/[\u007f-\u009f]/u);
  expect(JSON.parse(stdout).scan.findings).toContainEqual(
    expect.objectContaining({
      occurrenceId,
      title: closed.title,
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
    const closedId = fixture.canonical.findings[1]!.occurrenceId;
    const closed = await expectCliExit(
      2,
      [command, full.occurrenceId, closedId],
      current,
    );
    expect(closed.stderr).toContain(closedId);
    expect(closed.stderr).not.toContain(full.occurrenceId);
    expect(received).toHaveLength(0);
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
    onCodex: (_args, output) => {
      completePatch(output);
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
  scan.findings = [{ ...findings[0]!, findingId: "csf_" + "0".repeat(24) }];
  await reject("missing from the saved scan artifacts");
  scan.findings = findings;
  scan.scanId = "another-scan";
  await reject("do not match selected scan");
  scan.scanId = scanId;
  await writeFile(manifest, original.toString() + "\n");
  await reject("manifest changed");
  await writeFile(manifest, original);
  await rm(findingsPath);
  await reject("findings.json");
});

test("patch limits the global lookup to the requested finding", async () => {
  await patchAfterClose(false);
});

test("patch reads both pages and rejects the whole request if one selected finding closes", async () => {
  await patchAfterClose(true);
});

async function runSavedPatch(
  fixture: Awaited<ReturnType<typeof savedEvidence>>,
  ids: string[],
  onWorkbench: (args: readonly string[], input?: string) => Promise<JsonObject>,
  rejectedId?: string,
) {
  const received: string[] = [];
  const current = fixture.saved({
    onWorkbench,
    onRepositoryCommand: runRepositoryCommand,
    onCodex: async (_args, output) => {
      await writeFile(join(fixture.repository, "src", "extract.py"), "fixed");
      received.push(
        completePatch(output, { files: ["src/extract.py"] }).occurrenceId,
      );
      return 0;
    },
  });
  const { stderr } = await expectCliExit(
    rejectedId ? 2 : 0,
    ["patch", ...ids, "--json"],
    current,
  );
  if (rejectedId) {
    expect(stderr).toContain(rejectedId);
    for (const id of ids) {
      if (id !== rejectedId) expect(stderr).not.toContain(id);
    }
  }
  return received;
}

async function patchAfterClose(requestBoth: boolean) {
  const fixture = await savedEvidence();
  const { workbench } = fixture;
  await workbench([
    "set-finding-triage",
    "--occurrence-id",
    fixture.canonical.findings[1]!.occurrenceId,
    "--status",
    "open",
  ]);
  const page = await workbench(["list-global-findings", "--status", "open"]);
  const [first, second] = page["findings"] as { occurrenceId: string }[];
  const requested = requestBoth ? [first!, second!] : [second!];
  let globalCalls = 0;
  const received = await runSavedPatch(
    fixture,
    requested.map((finding) => finding.occurrenceId),
    async (args, input) => {
      if (args[0] !== "list-global-findings") return workbench(args, input);
      globalCalls++;
      const result = await workbench([...args, "--limit", "1"], input);
      expect(result["findings"]).toEqual(requested);
      if (!args.includes("--offset")) {
        await workbench([
          "set-finding-triage",
          "--occurrence-id",
          first!.occurrenceId,
          "--status",
          "closed",
          "--close-reason",
          "false_positive",
          "--note",
          "Reviewed the first finding.",
        ]);
      }
      return result;
    },
    requestBoth ? first!.occurrenceId : undefined,
  );
  expect(globalCalls).toBe(1);
  expect(received).toEqual(requestBoth ? [] : [second!.occurrenceId]);
}

test("patch finds a saved ID on the second page of an older external workbench", async () => {
  await patchWithExternalPages(false);
});

test("patch stops both external lookups after confirming a recurring ID on page one", async () => {
  await patchWithExternalPages(true);
});

async function patchWithExternalPages(recurring: boolean) {
  const fixture = await savedEvidence();
  const finding = fixture.canonical.findings[0]!;
  const scripts = join(fixture.root, "mcp");
  await mkdir(scripts);
  await writeFile(
    join(scripts, "helpers.mjs"),
    `import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const { args, streamFindingPages, findingIdentifiers } = JSON.parse(readFileSync(0, "utf8"));
assert.equal(streamFindingPages, undefined);
assert.equal(findingIdentifiers, undefined);
assert.deepEqual(args.slice(0, 3), ["list-global-findings", "--status", "open"]);
const finding = JSON.parse(readFileSync(new URL("finding.json", import.meta.url), "utf8"));
if (finding.occurrenceCount === 2) {
  assert.equal(args.length, 3);
  console.log(JSON.stringify({findings: [finding], nextOffset: 1}));
} else if (args.length === 3) {
  console.log(JSON.stringify({findings: [{occurrenceId: "occ_unrelated"}], nextOffset: 1}));
} else {
  assert.deepEqual(args.slice(3), ["--offset", "1"]);
  console.log(JSON.stringify({findings: [finding]}));
}
`,
  );
  await writeJson(join(scripts, "finding.json"), {
    occurrenceId: finding.occurrenceId,
    scanId: fixture.scanId,
    ...(recurring ? { occurrenceCount: 2 } : {}),
  });
  let globalCalls = 0;
  const received = await runSavedPatch(
    fixture,
    [finding.occurrenceId],
    async (args, input) => {
      if (args[0] !== "list-global-findings")
        return fixture.workbench(args, input);
      globalCalls++;
      return runWorkbench(
        {
          pluginRoot: fixture.root,
          environment: { PATH: process.env["PATH"] },
        },
        args,
        input,
      );
    },
  );
  expect(globalCalls).toBe(2);
  expect(received).toEqual([finding.occurrenceId]);
}

test("global ID lookup keeps closed findings out of mixed selections", async () => {
  const { workbench, canonical } = await savedEvidence();
  const [open, closed] = canonical.findings;
  const result = await workbench([
    "list-global-findings",
    "--all-pages",
    "--status",
    "open",
    "--identifier",
    open!.findingId,
    "--identifier",
    closed!.occurrenceId,
  ]);
  expect(result["findings"]).toEqual([
    expect.objectContaining({ occurrenceId: open!.occurrenceId }),
  ]);
});

test("patch skips a recurring finding dismissed on an older occurrence after selection", () =>
  patchAfterDismissal(false));
test("patch skips a finding linked to a dismissal after selection", () =>
  patchAfterDismissal(true));

async function patchAfterDismissal(linked: boolean) {
  const fixture = await savedEvidence();
  const { root, repository, workbench } = fixture;
  const older = fixture.canonical.findings[linked ? 1 : 0]!;
  const scanDir = join(root, "rescan");
  await mkdir(scanDir, { mode: 0o700 });
  const registered = await workbench(
    scanRegistrationArguments(repository, scanDir),
  );
  const scanId = registered["scanId"] as string;
  await copyRegisteredDraft(scanDir, scanId);
  const path = join(scanDir, "findings.json");
  const document = await readJson<FindingsDocument>(path);
  document.findings[0]!.identity = linked
    ? { anchor: "moved-control" }
    : older.identity;
  await writeJson(path, document);
  await workbench(["complete-scan", "--scan-id", scanId]);
  const newer = (await readJson<FindingsDocument>(path)).findings[0]!;
  expect(newer.occurrenceId).not.toBe(older.occurrenceId);

  let dismissed = false;
  const received = await runSavedPatch(
    fixture,
    [newer.findingId],
    async (args, input) => {
      const result = await workbench(args, input);
      if (args[0] === "list-global-findings" && !dismissed) {
        expect(result["findings"]).toEqual([
          expect.objectContaining({
            scanId,
            occurrenceCount: linked ? 1 : 2,
          }),
        ]);
        if (linked) {
          const match = confirmedGroup(
            [older.occurrenceId],
            [newer.occurrenceId],
            "Same control",
          );
          await workbench([
            "save-scan-comparison",
            "--before-scan-id",
            fixture.scanId,
            "--after-scan-id",
            scanId,
            "--matches-json",
            JSON.stringify({ matches: [match], uncertain: [] }),
          ]);
        } else
          await workbench([
            "set-finding-triage",
            "--occurrence-id",
            older.occurrenceId,
            "--status",
            "closed",
            "--close-reason",
            "false_positive",
            "--note",
            "Reviewed the earlier occurrence.",
          ]);
        dismissed = true;
      }
      return result;
    },
    newer.findingId,
  );
  expect(dismissed).toBe(true);
  expect(received).toEqual([]);

  await workbench([
    "set-finding-triage",
    "--occurrence-id",
    older.occurrenceId,
    "--status",
    "open",
  ]);
  expect(await runSavedPatch(fixture, [newer.findingId], workbench)).toEqual([
    newer.occurrenceId,
  ]);
}
