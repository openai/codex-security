import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, mock, onTestFinished } from "bun:test";
import { main } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import { initGitFixture } from "./git-fixture.js";
import { captureCli } from "./support/cli-run.js";
import { useTestPython } from "./support/python.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { seedAliasFindings } from "./support/workbench-command.js";
import { writeJson } from "./support/json.js";
import {
  completeFixtureScans,
  copyRegisteredDraft,
  registerFixtureScans,
} from "./support/workbench-fixtures.js";

const python = useTestPython();

async function bundledHistory(cwd: string, state: string, path = "") {
  const bundle = await mkdtemp(join(import.meta.dir, "..", ".scan-list-"));
  onTestFinished(() => rm(bundle, { recursive: true, force: true }));
  const cli = await buildNodeModule(
    join(import.meta.dir, "../src/cli.ts"),
    bundle,
  );
  const node = nodeCommand().command;
  return (...args: string[]) =>
    runCommand(node, [cli, ...args, "--json"], {
      cwd,
      timeout: 30_000,
      env: {
        PATH: path,
        PYTHON: join(state, "missing-python"),
        CODEX_SECURITY_STATE_DIR: state,
      },
    });
}

test.skipIf(process.platform === "win32")(
  "Node lists saved scans under an output root without Python or creating absent state",
  async () => {
    await using dir = await scopedTemporaryDirectory("scan-list-");
    const root = await realpath(dir.path);
    const state = join(root, "state");
    const history = await bundledHistory(root, state);
    const list = (...args: string[]) => history("scans", "list", ...args);

    const empty = await list("--scan-root", ".");
    expect(empty.status, empty.stderr).toBe(0);
    expect(JSON.parse(empty.stdout)).toEqual({ scans: [] });
    expect(existsSync(state)).toBe(false);

    const repository = join(root, "repo");
    const alias = join(root, "alias");
    await mkdir(repository);
    await symlink(repository, alias);
    const command = seedAliasFindings(python()!, state, repository, alias);
    await symlink(state, join(root, "outputs"));
    const saved = await list("--scan-root", "outputs/alias");
    expect(saved.status, saved.stderr).toBe(0);
    const expected = await command([
      "list-scans",
      "--scan-root",
      join(state, "alias"),
    ]);
    expect(expected["scans"]).toMatchObject([{ scanId: "alias" }]);
    expect(JSON.parse(saved.stdout)).toEqual(expected);

    const scoped = await list(repository, "--scan-root", state);
    expect(scoped.status).toBe(2);
    expect(scoped.stderr).toContain("missing-python");
  },
);

test.skipIf(process.platform !== "linux")(
  "Node shows and triages findings for the current Git checkout without Python",
  async () => {
    await using dir = await scopedTemporaryDirectory("scan-history-");
    const root = await realpath(dir.path);
    const state = join(root, "state");
    const repository = join(root, "repo");
    const other = join(root, "other");
    for (const target of [repository, other])
      initGitFixture(target, { "source.py": "value = 1\n" });
    const [local] = await registerFixtureScans(
      python()!,
      { CODEX_SECURITY_STATE_DIR: state, PATH: "/usr/bin" },
      [
        { target: repository, scanDir: join(root, "local-results") },
        { target: other, scanDir: join(root, "other-results") },
      ],
    );
    // Stop rerun at recipe lookup so the test never launches a scan.
    const db = new Database(join(state, "workbench.sqlite3"));
    try {
      db.exec(
        "UPDATE scans SET status = 'complete', completed_at = updated_at, recipe_json = NULL",
      );
    } finally {
      db.close();
    }

    const history = await bundledHistory(repository, state, "/usr/bin");
    const listed = await history("scans", "list");
    expect(listed.status, listed.stderr).toBe(0);
    expect(JSON.parse(listed.stdout).scans).toMatchObject([
      { scanId: local!.scanId, targetPath: repository, recipeAvailable: false },
    ]);

    const shown = await history("scans", "show", local!.scanId.slice(0, 12));
    expect(shown.status, shown.stderr).toBe(0);
    expect(JSON.parse(shown.stdout)).toMatchObject({
      scanId: local!.scanId,
      targetPath: repository,
      progress: { status: "complete" },
      findings: [],
    });

    const findings = await history("findings", "list");
    expect(findings.status, findings.stderr).toBe(0);
    expect(JSON.parse(findings.stdout)).toMatchObject({
      repository,
      findings: [],
    });

    const evidence = new Database(join(state, "workbench.sqlite3"));
    try {
      evidence.exec(`INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
        VALUES('finding','key','rule','anchor','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`);
      evidence
        .prepare(
          `INSERT INTO finding_occurrences
        (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
        VALUES ('review','finding',?,'title','summary','high','high','fix',
          '{"rootCause":{"summary":"test"}}','2026-01-01T00:00:00Z')`,
        )
        .run(local!.scanId);
    } finally {
      evidence.close();
    }
    const decision = await history(
      "findings",
      "false-positive",
      "review",
      "--reason",
      "Unreachable code",
    );
    expect(decision.status, decision.stderr).toBe(0);
    expect(JSON.parse(decision.stdout).scan.findings[0].triage).toMatchObject({
      status: "closed",
      closeReason: "false_positive",
      note: "Unreachable code",
    });

    const rerun = await history("scans", "rerun");
    expect(rerun.status, rerun.stderr).toBe(2);
    expect(rerun.stderr).toContain("does not have a saved launch recipe");
  },
);

test.skipIf(process.platform !== "linux")(
  "Node matches empty Git scans, saves a batch via stdin, and reads the comparison without Python",
  async () => {
    await using dir = await scopedTemporaryDirectory("scan-matching-");
    const root = await realpath(dir.path);
    const state = join(root, "state");
    const target = join(root, "repo");
    initGitFixture(target, { "source.py": "value=1\n" });
    const environment = { CODEX_SECURITY_STATE_DIR: state, PATH: "/usr/bin" };
    const scans = await registerFixtureScans(
      python()!,
      environment,
      [1, 2, 3].map((n) => ({ target, scanDir: join(root, "results-" + n) })),
    );
    for (const { scanId, scanDir } of scans) {
      await copyRegisteredDraft(scanDir, scanId, { kind: "git_revision" });
      await writeJson(join(scanDir, "findings.json"), { findings: [] });
    }
    await completeFixtureScans(python()!, environment, scans);
    const history = await bundledHistory(target, state, "/usr/bin");
    const match = await history("scans", "match", "--all");
    expect(match.status, match.stderr).toBe(0);
    expect(JSON.parse(match.stdout)).toMatchObject({
      scanCount: 3,
      matchedPairs: 3,
      skippedPairs: 0,
    });
    const again = await history("scans", "match", "--all");
    expect(again.status, again.stderr).toBe(0);
    expect(JSON.parse(again.stdout)).toMatchObject({
      matchedPairs: 0,
      skippedPairs: 3,
    });
    const beforeScanId = scans[0]!.scanId,
      afterScanId = scans[2]!.scanId;
    const compared = await history(
      "scans",
      "compare",
      beforeScanId,
      afterScanId,
    );
    expect(compared.status, compared.stderr).toBe(0);
    expect(JSON.parse(compared.stdout)).toMatchObject({
      beforeScanId,
      afterScanId,
      findings: [],
    });
  },
  60_000,
);

test.skipIf(process.platform !== "linux")(
  "Node exports a saved scan by prefix without Python and keeps canonical findings immutable",
  async () => {
    await using dir = await scopedTemporaryDirectory("saved-export-");
    const root = await realpath(dir.path);
    const state = join(root, "state"),
      target = join(root, "target");
    await mkdir(target);
    const environment = { CODEX_SECURITY_STATE_DIR: state };
    const scans = await registerFixtureScans(python()!, environment, [
      { target, scanDir: join(root, "results") },
    ]);
    const { scanId, scanDir } = scans[0]!;
    await copyRegisteredDraft(scanDir, scanId);
    await completeFixtureScans(python()!, environment, scans);
    const history = await bundledHistory(target, state);
    const run = (destination: string) =>
      history(
        "export",
        "--scan",
        scanId.slice(0, 12),
        "--export-format",
        "json",
        "--output",
        destination,
      );
    const source = join(scanDir, "findings.json");
    const contents = await readFile(source, "utf8");
    const actual = await run("-");
    expect(actual.status, actual.stderr).toBe(0);
    expect(actual.stdout).toBe(contents);
    const rejected = await run(source);
    expect(rejected.status, rejected.stderr).not.toBe(0);
    expect(rejected.stderr).toContain("cannot overwrite a scan artifact");
    const manifest = join(scanDir, "scan-manifest.json");
    await writeFile(manifest, (await readFile(manifest, "utf8")) + " ");
    const changed = await run("-");
    expect(changed.status, changed.stderr).not.toBe(0);
    expect(changed.stderr).toContain("changed after completion");
  },
  90_000,
);

test.skipIf(process.platform !== "win32")(
  "rejects an aliased Windows scan root before querying history",
  async () => {
    const root = await realpath(
      await mkdtemp(join(tmpdir(), "codex-security-history-root-alias-")),
    );
    try {
      const scanRoot = join(root, "history");
      const ambiguous = join(root, "history.");
      await Promise.all([mkdir(scanRoot), mkdir(ambiguous)]);
      expect(await realpath(scanRoot)).not.toBe(await realpath(ambiguous));
      const onWorkbench = mock(() => {
        return { scans: [] };
      });
      const stderr = captureCli(main, "stderr");

      expect(
        await stderr.run(
          ["scans", "list", "--scan-root", ambiguous],
          dependencies({
            currentDirectory: root,
            onWorkbench,
          }),
        ),
      ).toBe(2);
      expect(onWorkbench).toHaveBeenCalledTimes(0);
      expect(stderr.text()).toContain("Windows-ambiguous components");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  },
);
