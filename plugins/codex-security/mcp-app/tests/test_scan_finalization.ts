import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import {
  cp,
  mkdir,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { apiSurface, finding, scanId } from "./scan-draft-fixture.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { pluginRoot, isolatedScript } from "./workbench-command-fixture.ts";

const { prepareScanFinalization, writePreparedScanFinalization } =
  await importSource("src/scan-finalization.ts");
const linux = { skip: process.platform !== "linux" };
const receipt = "artifacts/receipt.txt";

async function fixture(t: TestContext, separate = false) {
  const temporary = createTemporaryDirectories(true);
  t.after(() => temporary.cleanup());
  const root = await temporary.create("seal-");
  const directory = join(root, "native");
  await mkdir(join(directory, "artifacts"), { recursive: true });
  const reviewState = {
    surfaces: [apiSurface("reported", [receipt])],
    explicitExclusions: [{ pattern: "docs/", reason: "Reference only" }],
    deferred: [{ id: "db", reason: "Review tests", paths: ["tests/db"] }],
    openQuestions: [
      " Where? ",
      "",
      { question: " Test? ", followUpPrompt: " " },
    ],
  };
  const scope = { includePaths: ["."], excludePaths: [] };
  const scan = {
    id: scanId,
    target: {
      kind: "git_revision",
      revision: "a".repeat(40),
      targetId: "example",
      displayName: "café/repo",
    },
    producer: { name: "codex-security-plugin", version: "1.0" },
    startedAt: "2026-05-31T18:00:00Z",
    completedAt: "2026-05-31T18:09:00Z",
    scope,
    mode: "repository",
    threatModel: { summary: "Protect café ☃", assets: ["Queue"] },
    extensions: {
      leadReview: {
        status: "completed",
        dependencies: { installed: 2, matched: 1, resolved: 1 },
      },
    },
    ...(separate ? { coverageRef: "coverage.json" } : { reviewState }),
  };
  const findings = {
    scanId,
    findings: [finding("in", "src/app.js"), finding("out", "outside.js")],
  };
  const lead = {
    report: "input.sarif",
    run: 0,
    result: 3,
    ruleId: "CVE-2099-1234",
  };
  Object.assign(findings.findings[0].provenance, {
    lead: {
      ...lead,
      chain: [{ ...lead, result: 4, ruleId: "CVE-2099-5678" }],
      cveIds: [lead.ruleId, "CVE-2099-5678"],
      chainDescription: "One leak enables a read.",
    },
  });
  await writeFile(
    join(directory, "scan-manifest.json"),
    JSON.stringify({ scan }),
  );
  await writeFile(
    join(directory, "findings.json"),
    JSON.stringify(findings).replace('"startLine":1', '"startLine":1.0'),
  );
  if (separate)
    await writeFile(
      join(directory, "coverage.json"),
      JSON.stringify({
        scanId,
        mode: scan.mode,
        inventoryStrategy: "repository",
        ...scope,
        ...reviewState,
      }),
    );
  await writeFile(join(directory, receipt), "Verified");
  await writeFile(join(directory, "report.html"), "Obsolete");
  const python = join(root, "python");
  await cp(directory, python, { recursive: true });
  return { root, directory, python };
}

async function snapshot(path: string) {
  const entries = await readdir(path, { recursive: true, withFileTypes: true });
  const files = new Map<string, string>();
  for (const e of entries)
    if (e.isFile()) {
      const name = join(e.parentPath, e.name);
      files.set(name.slice(path.length + 1), await readFile(name, "utf8"));
    }
  return files;
}

for (const separate of [false, true]) {
  test(
    "finalize and replay " +
      (separate ? "legacy coverage" : "inline review") +
      " match Python outputs",
    linux,
    async (t) => {
      const { directory, python } = await fixture(t, separate);
      for (const sealed of [false, true]) {
        const prepared = await prepareScanFinalization(directory, {
          pluginRoot,
        });
        assert.equal(prepared?.wasSealed, sealed);
        await writePreparedScanFinalization(prepared);
        await isolatedScript("finalize_scan_contract.py", "--scan-dir", python);
        const native = await snapshot(directory);
        const expected = await snapshot(python);
        assert.deepEqual(
          [...native.keys()].sort(),
          [...expected.keys()].sort(),
        );
        for (const [file, contents] of expected)
          assert.equal(native.get(file), contents, file);
      }
    },
  );
}

test(
  "scoping, changed receipts, and symlinked outputs fail safely",
  linux,
  async (t) => {
    const { directory, root } = await fixture(t);
    const before = await snapshot(directory);
    const prepared = await prepareScanFinalization(directory, {
      pluginRoot,
      findingScope: [["src", false]],
    });
    assert.equal(prepared.findings.findings.length, 1);
    assert.deepEqual(await snapshot(directory), before);
    await writeFile(join(directory, receipt), "changed");
    await assert.rejects(writePreparedScanFinalization(prepared));
    before.set(receipt, "changed");
    assert.deepEqual(await snapshot(directory), before);
    await symlink(join(root, "outside"), join(directory, "report.md"));
    await assert.rejects(
      prepareScanFinalization(directory, { pluginRoot }),
      /non-symlink/,
    );
    await rm(join(directory, "report.md"));
    assert.deepEqual(await snapshot(directory), before);
  },
);

test(
  "the bundled finalizer seals current drafts without Python",
  linux,
  async (t) => {
    const { directory } = await fixture(t);
    const helper = fileURLToPath(bundledMcpUrl("helpers"));
    execFileSync(
      process.execPath,
      [helper, "finalize-scan-contract", "--scan-dir", directory],
      {
        env: { ...process.env, PATH: "" },
      },
    );
    const files = await snapshot(directory);
    assert.ok(files.has("report.md"));
    assert.ok(files.has("threatmodel.md"));
    assert.ok(files.has("exports/results.sarif"));
    await isolatedScript("validate_scan_contract.py", "--scan-dir", directory);
  },
);

test(
  "workbench binding owns target coordinates and scoped writeup warnings",
  linux,
  async (t) => {
    const { directory, python } = await fixture(t);
    const binding = {
      scanId,
      status: "completed",
      coverageMode: "scoped_path",
      producer: { name: "codex-security-plugin", version: "2.0" },
      startedAt: "2026-06-01T18:00:00Z",
      completedAt: "2026-06-01T18:09:00Z",
      allowedTargetKinds: ["git_revision"],
      target: {
        targetId: "bound",
        displayName: "Bound",
        revision: "b".repeat(40),
      },
      scope: { includePaths: ["src"], excludePaths: ["src/deps"] },
    };
    for (const dir of [directory, python]) {
      const path = join(dir, "findings.json");
      const rows = ["outside.js", "src/app.js", "src/deps/v.js"].map(
        (name, i) => ({
          ...finding("issue" + i, name),
          writeup: { reportPath: "findings/issue" + i + "/issue" + i + ".md" },
        }),
      );
      await writeFile(path, JSON.stringify({ findings: rows }));
    }
    const options = {
      pluginRoot,
      completionBinding: binding,
      expectedCoverageMode: binding.coverageMode,
      findingScope: [["src", false]],
    };
    await assert.rejects(
      prepareScanFinalization(directory, options),
      /findings\[0\]\.writeup\.reportPath/u,
    );
    const prepared = await prepareScanFinalization(directory, {
      ...options,
      allowMissingWriteups: true,
    });
    assert.equal(prepared.findings.findings.length, 1);
    assert.equal(prepared.warnings.length, 1);
    await writePreparedScanFinalization(prepared);
    await isolatedScript(
      "-c",
      `
import json, os, sys
from pathlib import Path
sys.path.insert(0, os.getcwd())
import finalize_scan_contract as finalizer
prepared = finalizer._prepare_scan_finalization(
  Path(sys.argv[1]), completion_binding=json.loads(sys.argv[2]),
  expected_coverage_mode="scoped_path", finding_scope=[("src",False)], allow_missing_writeups=True
)
finalizer._write_prepared_scan_finalization(prepared)
`,
      python,
      JSON.stringify(binding),
    );
    assert.deepEqual(await snapshot(directory), await snapshot(python));
  },
);
