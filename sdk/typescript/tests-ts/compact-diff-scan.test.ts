import { nodeCommand, writeSource } from "./support/shell.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { git } from "./git-fixture.js";
import { startMcpClient } from "../../../plugins/codex-security/mcp-app/tests/support/mcp-client.js";
import { execFileSync } from "node:child_process";
import { hash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { parseJsonLines, readJson } from "./support/json.js";
import { loadContract, type FindingsDocument } from "../src/index.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { readReviewState } from "./support/review-state.js";

type JsonObject = Record<string, unknown>;

const temporaryRoots = createTemporaryDirectoriesSync(true);

afterEach(temporaryRoots.cleanup);

function createRepository(): { root: string; repository: string } {
  const root = temporaryRoots.create("codex-security-diff-");
  const repository = join(root, "repository");
  mkdirSync(repository);
  git(repository, "init", "-q");
  git(repository, "config", "--local", "core.autocrlf", "false");
  return { root, repository };
}

function commit(repository: string, message: string, link?: string) {
  if (link) writeSource(repository, link, "handler.py");
  git(repository, "add", ".");
  if (link) {
    const blob = git(repository, "hash-object", link);
    git(repository, "update-index", "--cacheinfo", `120000,${blob},${link}`);
  }
  git(repository, "commit", "-qm", message);
  return git(repository, "rev-parse", "HEAD");
}

test("bundled helpers use the selected revisions for file types, deletions and source previews", () => {
  const { root, repository } = createRepository();
  writeSource(repository, "src/guard.py", "allowed = True\n");
  writeSource(repository, "src/handler.py", "value = 'base'\n");
  writeSource(repository, "src/untouched.py", "unchanged = True\n");
  const base = commit(repository, "base", "src/deleted-link.py");
  rmSync(join(repository, "src/deleted-link.py"));
  rmSync(join(repository, "src/guard.py"));
  const binary = Buffer.from([0, 255, 1]);
  writeSource(repository, "src/handler.py", "value = 'selected'\n");
  writeSource(repository, "src/new 丁.py", "created = True\n");
  writeSource(repository, "src/binary.py", binary);
  writeSource(repository, "tests/example.py", "test_setup = True\n");
  const head = commit(repository, "head", "src/added-link.py");
  writeSource(repository, "src/handler.py", binary);
  git(repository, "add", "src/handler.py");
  git(repository, "commit", "-qm", "different checkout");
  function run(command: string, flags: string[]) {
    const out = join(root, command);
    execFileSync(
      nodeCommand().command,
      [
        join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
        command,
        "--repo",
        repository,
        ...flags,
        "--out",
        out,
      ],
      { env: { ...process.env, PYTHONUTF8: "0" } },
    );
    return readFileSync(out, "utf8");
  }
  const inventory = run("generate-in-scope-files", [
    "--scope",
    ".",
    "--diff-base",
    base,
    "--diff-head",
    head,
  ]);
  expect(inventory.trimEnd().split("\n")).toEqual([
    "src/guard.py",
    "src/handler.py",
    "src/new 丁.py",
    "tests/example.py",
  ]);
  const rank = run("make-diff-rank-input", [
    "--base",
    base,
    "--head",
    head,
    "--mode",
    "revisions",
  ]);
  const { preview } = parseJsonLines(rank).find(
    (row) => row.path === "src/handler.py",
  );
  expect(preview).toContain("value = 'selected'");
  expect(preview).not.toContain("'base'");
});

const owner = "compact-diff-owner";
async function startMcp(root: string) {
  mkdirSync(join(root, "scans"));
  mkdirSync(join(root, "state"));
  const client = await startMcpClient(
    {
      command: nodeCommand().command,
      args: [join(PLUGIN_ROOT, "mcp", "server.mjs"), "--stdio"],
      env: {
        ...process.env,
        CODEX_SECURITY_SCAN_ROOT: join(root, "scans"),
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
        PYTHONDONTWRITEBYTECODE: "1",
      } as Record<string, string>,
    },
    "compact-diff-test",
  );

  const tool = (name: string, args: JsonObject) =>
    client.callTool({
      name,
      arguments: args,
      _meta: { "openai/threadId": owner },
    });
  const call = async (name: string, args: JsonObject) => {
    const result = await tool(name, args);
    expect(result["isError"], JSON.stringify(result)).not.toBe(true);
    return result["structuredContent"] as JsonObject;
  };
  async function setup(selection: JsonObject) {
    const opened = await call("open_codex_security_workspace", selection);
    const { id: sessionId, userContext } = opened["workspace"] as JsonObject;
    const saved = await call("submit_codex_security_setup", {
      ...selection,
      sessionId,
    });
    return { sessionId, userContext, saved: saved["workspace"] as JsonObject };
  }
  return { tool, call, setup, [Symbol.asyncDispose]: () => client.close() };
}

test("streams oversized option-like user context through the MCP workbench", async () => {
  const { root, repository } = createRepository();
  writeSource(repository, "src/handler.py", "value = 1\n");
  await using client = await startMcp(root);
  const userContext = `--${"é".repeat(64 * 1_024)}`;
  const selection = {
    mode: "standard",
    targetPath: repository,
    scope: ".",
    userContext,
  };
  const setup = await client.setup(selection);
  expect(setup.userContext).toBe(userContext);
  expect(setup.saved["userContext"]).toBe(userContext);
  const started = await client.tool(
    "start_codex_security_prompt_only_scan",
    selection,
  );
  expect(started).toMatchObject({
    structuredContent: { scan: { userContext } },
  });
  const instructions = (started["content"] as { text: string }[])[0]!.text;
  expect(instructions).toContain("complete_codex_security_scan");
  expect(instructions).not.toContain("get_codex_security_completed_scan");
  const {
    scan: { scanId },
  } = started["structuredContent"] as { scan: { scanId: string } };
  expect(
    await client.call("update_codex_security_scan_context", {
      scanId,
      userContext: "",
    }),
  ).toMatchObject({ scan: { userContext: null } });
}, 30_000);

const canonicalModel = {
  summary: "A local handler processes selected input (src/handler.py:1).",
  assets: ["Integrity of the selected result."],
  trustBoundaries: [
    "Caller input reaches the handler without authority over private state (src/handler.py:1).",
  ],
  attackerCapabilities: [
    "A caller can choose input but cannot choose another user's state.",
  ],
  securityObjectives: ["Keep each result bound to its selected input."],
  assumptions: ["A shared-service deployment has not been established."],
};
const markdownFact =
  "Selected input stays separate from private state (src/handler.py:1).";
const canonicalMarkdown = `# Canonical threat model\n\n## Assumptions\n\n${markdownFact}\n`;
const openQuestions = [
  {
    question: "Does a supported embedding share this worker across callers?",
    followUpPrompt:
      "Confirm the deployment's ownership and isolation controls.",
  },
];
const coverageNote =
  "The handler does not grant access to another caller's state (src/handler.py:1).";
const archiveWrite =
  "destination = output_dir / entry.name\ndestination.write_bytes(entry.content)";
const finding = {
  ruleId: "path-traversal.archive-extraction",
  title: "Unsafe archive extraction",
  summary: "An untrusted archive entry reaches a filesystem write.",
  severity: { level: "high" },
  confidence: {
    level: "high",
    rationale: "Source evidence establishes reachability.",
  },
  taxonomy: { category: "path-traversal", cwe: ["CWE-22"] },
  locations: [{ path: "src/handler.py", startLine: 2, endLine: 3 }],
  codeEvidence: [
    {
      id: "archive-write",
      label: "Unchecked archive destination",
      path: "src/handler.py",
      startLine: 2,
      endLine: 3,
      code: archiveWrite,
      explanation: "The entry name reaches the write without containment.",
    },
  ],
  rootCause: "The extractor does not check the joined destination path.",
  validation: {
    method: "source review",
    summary: "An archive entry can escape the extraction root.",
    evidence: ["The write uses the entry name without a containment check."],
  },
  attackPath: {
    dataflow: "archive entry name -> destination path -> filesystem write",
  },
  remediation: "Validate each output path before writing.",
  provenance: { source: "local_plugin" },
};

function authored(anchor: string, instance: string) {
  return { ...finding, identity: { anchor, instance } };
}
function tagged(candidateId: string, reportId: string) {
  return { ...finding, extensions: { candidateId, reportId } };
}

test.each(["object", "Markdown"])(
  "MCP seals the selected diff with its canonical %s model",
  async (format) => {
    const { root, repository } = createRepository();
    writeSource(repository, "src/guard.py", "allowed = True\n");
    writeSource(repository, "src/handler.py", "value = 1\n");
    const baseRevision = commit(repository, "base");
    rmSync(join(repository, "src/guard.py"));
    writeSource(repository, "src/handler.py", `value = 2\n${archiveWrite}\n`);
    const headRevision = commit(repository, "changed");
    await using client = await startMcp(root);
    const { call, tool } = client;
    const selection = {
      targetPath: repository,
      scope: ".",
      mode: "diff",
      diffTarget: { kind: "range", baseRevision, headRevision },
    };
    const { sessionId } = await client.setup(selection);
    const started = await call("start_codex_security_scan", { sessionId });
    const {
      results: { scanId },
    } = started["workspace"] as { results: { scanId: string } };
    const claim = { scanId, claimToken: randomUUID() };
    await call("claim_codex_security_scan_handoff_delivery", claim);
    await call("attach_codex_security_scan_continuation_thread", {
      ...claim,
      threadId: owner,
    });
    const ref = { scanId, handoffClaimToken: claim.claimToken };
    const context = await call("get_codex_security_scan_context", ref);
    const { scanDir } = context["scan"] as { scanDir: string };
    const reviewState = {
      surfaces: [
        {
          label: "Changed files",
          disposition: "rejected",
          notes: coverageNote,
        },
      ],
      explicitExclusions: [],
      deferred: [],
      openQuestions,
    };
    const threatModel =
      format === "Markdown"
        ? { format: "markdown", content: canonicalMarkdown }
        : canonicalModel;
    const modelFacts =
      format === "Markdown"
        ? [canonicalMarkdown]
        : Object.values(canonicalModel).flat();
    const modelPath = join(scanDir, "threatmodel.md");
    const supplement = "Superseded supplemental model.";
    const path = join(scanDir, "artifacts", "01_context", "threat_model.md");
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, `# Saved threat model\n\n${supplement}\n`);
    const draft = "record_codex_security_scan_draft";
    const save = (findings: JsonObject[]) =>
      call(draft, { ...ref, findings, reviewState, threatModel });
    const identities = (document: FindingsDocument) =>
      document.findings.map(({ identity }) => identity);
    const savedIdentities = async () =>
      identities(
        await readJson<FindingsDocument>(join(scanDir, "findings.json")),
      );
    if (format === "object") {
      expect(
        await call("prepare_codex_security_review_items", ref),
      ).toMatchObject({ reviewItemsTotal: 2 });
      expect(
        (await call("list_codex_security_review_items", ref))["items"],
      ).toEqual([{ path: "src/guard.py" }, { path: "src/handler.py" }]);
      const invalid = await tool(draft, {
        ...ref,
        reviewState,
        findings: [
          {
            ...finding,
            rootCause: {
              summary: "An archive entry controls the output path.",
              evidenceRefs: ["missing"],
            },
          },
        ],
      });
      expect(invalid["isError"]).toBe(true);
      expect(JSON.stringify(invalid)).toContain("rootCause.evidenceRefs");
      await save([
        authored("duplicate", "dss-147-a"),
        tagged("duplicate", "DSS-147-A"),
      ]);
      expect(await savedIdentities()).toEqual([
        { anchor: "duplicate", instance: "dss-147-a" },
        { anchor: "duplicate", instance: "dss-147-a-2" },
      ]);
      await save([
        tagged("singleton", "DSS-144-A"),
        {
          ...authored("cross-rule", "shared-report"),
          ruleId: "path-traversal.archive-upload",
        },
        tagged("cross-rule", "shared-report"),
        tagged("cross-rule", "second-report"),
        authored("authored", "dss-147-a"),
        tagged("authored", "DSS-147-B"),
        {
          ...finding,
          extensions: { candidateId: "authored", ledgerRowId: "ledger-row-c" },
        },
      ]);
      expect(await savedIdentities()).toEqual([
        { anchor: "singleton", instance: "dss-144-a" },
        { anchor: "cross-rule", instance: "shared-report" },
        { anchor: "cross-rule", instance: "shared-report" },
        { anchor: "cross-rule", instance: "second-report" },
        { anchor: "authored", instance: "dss-147-a" },
        { anchor: "authored", instance: "dss-147-b" },
        { anchor: "authored", instance: "ledger-row-c" },
        { anchor: "duplicate", instance: "dss-147-a-2" },
      ]);
    } else await save([finding]);

    const pending = await savedIdentities();
    const provisionalModel = readFileSync(modelPath, "utf8");
    await call("complete_codex_security_scan", ref);
    const completed = await call("get_codex_security_completed_scan", ref);
    const digest = hash(
      "sha256",
      ["codex-security-diff/v1", "range", baseRevision, headRevision].join(
        "\0",
      ),
    );
    const scan = {
      threatModel,
      target: { snapshotDigest: `codex-security-snapshot/v1:sha256:${digest}` },
    };
    const contract = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    for (const result of [completed, contract]) {
      expect(result).toMatchObject({
        manifest: { scan },
        review: { excludedPaths: [] },
      });
      expect(identities(result["findings"] as FindingsDocument)).toEqual(
        pending,
      );
    }
    expect(completed).not.toHaveProperty("coverage");
    const state = await readReviewState(scanDir);
    expect(state).toMatchObject({ openQuestions });
    expect(state.surfaces[0]?.notes).toBe(coverageNote);
    const finalModel = readFileSync(modelPath, "utf8");
    if (format === "Markdown")
      for (const model of [provisionalModel, finalModel])
        expect(model.startsWith(canonicalMarkdown)).toBe(true);
    for (const text of [
      provisionalModel,
      finalModel,
      readFileSync(join(scanDir, "report.md"), "utf8"),
    ]) {
      for (const fact of modelFacts) expect(text).toContain(fact);
      expect(text).not.toContain(supplement);
      expect(text).not.toContain("# Saved threat model");
    }
  },
);
