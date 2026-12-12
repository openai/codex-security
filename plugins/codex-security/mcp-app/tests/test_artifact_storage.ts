import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  chmod,
  mkdir,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { userInfo } from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import {
  artifactFixture,
  owner,
  type ScanClaim,
} from "./artifact-server-fixture.ts";
import { buildTemporaryServer } from "./build-server.ts";
import { importSource } from "./import-module.ts";
import { reviewSurface, workerDraft } from "./scan-draft-fixture.ts";

const sourceServer = await buildTemporaryServer();
const save = "save_codex_security_artifact";
const read = "read_codex_security_artifact";
const start = "start_codex_security_standard_scan";
const draft = "record_codex_security_scan_draft";
const retained = { storage: "persistent" };
const temporary = { storage: "temporary" };
const content = "# Threat model\n\nExact café bytes and trailing spaces.  \n";
const file = "artifacts/01_context/threat_model.md";
const modelPath = "threatmodel.md";
const windows = process.platform === "win32";
const linkType = windows ? "junction" : "dir";
const unsafe = /Artifact storage must be outside the target repository/;
type Saved = { directory: string; path: string; relativePath: string };

async function running(t: TestContext) {
  const fixture = await artifactFixture(t, sourceServer);
  const tools = await fixture.connect();
  const { scanId, scanDir, handoffClaimToken } = await tools.call<ScanClaim>(
    start,
    { targetPath: fixture.repo },
  );
  return { ...fixture, tools, scanDir, claim: { scanId, handoffClaimToken } };
}

test("scan artifacts keep their own bytes across a changed root, a restart and temporary deletion", async (t) => {
  const { tools, root, repo, scratch, state, connect, scanDir, claim } =
    await running(t);
  assert.equal(path.dirname(scanDir), path.join(state, "scans", "repository"));
  const output = { ...claim, ...retained };
  const temp = { ...claim, ...temporary };
  const original = { ...output, path: file },
    copy = { ...temp, path: file };
  const { directory } = await tools.call<Saved>(save, temp);
  assert.equal(path.dirname(directory), scratch);
  const saved = await tools.call<Saved>(save, { ...original, content });
  assert.equal(saved.path, path.join(scanDir, file));
  await tools.call(save, { ...copy, content: "temporary\n" });
  await tools.reject(
    save,
    { ...original, handoffClaimToken: randomUUID(), content: "bad" },
    /different continuation/,
  );
  await tools.reject(
    save,
    { ...original, targetPath: repo, content: "bad" },
    /exactly one scanId or standalone targetPath/,
  );

  // The encoded result exceeds the ordinary 4 MiB workbench buffer.
  const binary = Buffer.alloc(
    3 * 1024 * 1024 + 1,
    Buffer.from([0, 1, 127, 128, 255]),
  );
  const sourcePath = path.join(directory, "--help");
  await writeFile(sourcePath, binary);
  const artifact = {
    ...output,
    path: "artifacts/02_discovery/validation_artifacts/example/poc.bin",
  };
  const imported = await tools.call<Saved>(save, { ...artifact, sourcePath });
  assert.equal(imported.relativePath, artifact.path);
  assert.equal(imported.path, path.join(scanDir, artifact.path));
  const outside = path.join(root, "outside.txt");
  await writeFile(outside, "outside");
  const link = path.join(directory, "link.txt");
  await symlink(outside, link, "file");
  await tools.reject(
    save,
    { ...original, sourcePath: outside },
    /inside.*temporary directory/,
  );
  await tools.reject(
    save,
    { ...original, sourcePath: link },
    /Saved artifact|inside.*temporary directory/,
  );
  assert.equal(await readFile(outside, "utf8"), "outside");
  assert.equal(await readFile(saved.path, "utf8"), content);

  await tools.close();
  const resumed = await connect({
    CODEX_SECURITY_SCAN_ROOT: path.join(root, "elsewhere"),
  });
  assert.equal((await resumed.call(read, copy)).content, "temporary\n");
  await rm(directory, { recursive: true });
  assert.equal((await resumed.call(read, original)).content, content);
  assert.deepEqual(await readFile(imported.path), binary);
  const { content: encoded } = await resumed.call(read, {
    ...artifact,
    encoding: "base64",
  });
  assert.ok(
    encoded === binary.toString("base64"),
    "binary artifact changed in transit",
  );
});
test("supplemental writes respect reserved files and a sealed scan awaiting acceptance", async (t) => {
  const { tools, workbench, scanDir, claim } = await running(t);
  const { scanId, handoffClaimToken } = claim;
  const at = (path: string) => ({ ...claim, ...retained, path });
  const credentials = ["--scan-id", scanId, "--claim-token", handoffClaimToken];
  const write = (output: string) =>
    workbench(
      ["save-scan-artifact", ...credentials, "--artifact-path", output],
      content,
    );
  const reserved = "artifacts/02_discovery/CANDIDATE_LEDGER.JSONL";
  for (const name of [reserved, reserved + "/note.txt"]) {
    assert.throws(() => write(name), /canonical artifacts/);
  }
  const backup = write(reserved + ".backup");
  assert.equal(await readFile(backup.path, "utf8"), content);
  for (const name of [
    reserved,
    reserved + "/note.txt",
    "artifacts/02_discovery/in_scope_files.txt/note.txt",
    "artifacts/01_context/false_positive_feedback.json/note.txt",
  ])
    await tools.reject(save, { ...at(name), content }, /canonical artifacts/);

  const proof = at(file);
  await tools.call(save, { ...proof, content });
  const provisional = {
    ...workerDraft([]),
    ...claim,
    complete: false,
    threatModel: { format: "markdown", origin: "provided", content },
  };
  await tools.call(draft, provisional);
  const inspect = () => tools.call<{ content: string }>(read, at(modelPath));
  assert.ok((await inspect()).content.startsWith(content));
  const exportTool = "export_codex_security_findings";
  const model = { scanId, artifact: "threat-model" };
  const result = await tools.call<{ export: { path: string; format: string } }>(
    exportTool,
    model,
  );
  const output = path.join(scanDir, "exports", modelPath);
  assert.equal(result.export.format, "md");
  assert.equal(result.export.path, output);
  assert.ok((await readFile(output, "utf8")).startsWith(content));
  await tools.reject(
    exportTool,
    { ...model, format: "sarif" },
    /model.*markdown|markdown.*model|format/i,
  );
  const final = "# Reviewed model\n\nRechecked the control.  \n";
  await tools.call(draft, {
    ...provisional,
    complete: true,
    threatModel: { ...provisional.threatModel, content: final },
    reviewState: {
      ...provisional.reviewState,
      surfaces: [
        reviewSurface("source", "Example source", "not_applicable", [file]),
      ],
    },
  });
  assert.ok((await inspect()).content.startsWith(final));

  const { createScanArtifactContext } = await importSource(
    "src/artifact-context.ts",
  );
  const { saveCodexSecurityArtifact } = await importSource(
    "src/artifact-storage.ts",
  );
  const admitted = await createScanArtifactContext(scanId, workbench, {
    requireRunning: true,
    requireClaim: true,
    handoffClaimToken,
  });
  workbench(["prepare-scan-completion", ...credentials]);
  const sealed = /sealed|stopped/;
  await assert.rejects(
    saveCodexSecurityArtifact(
      admitted,
      { ...at("artifacts/after-seal/proof.txt"), content },
      workbench,
    ),
    sealed,
  );
  await assert.rejects(stat(path.join(scanDir, "artifacts/after-seal")), {
    code: "ENOENT",
  });
  await tools.reject(
    save,
    { ...proof, content: "overwrite before acceptance" },
    sealed,
  );
  assert.equal(await readFile(path.join(scanDir, file), "utf8"), content);
  await tools.call("complete_codex_security_scan", claim);
  await tools.reject(
    save,
    { ...at("findings/late/late.md"), content: "late" },
    /not running/,
  );
  assert.equal((await tools.call(read, proof)).content, content);
});
test(
  "scan and temporary roots must resolve to UTF-8 paths",
  { skip: windows },
  async (t) => {
    const { root, repo, connect } = await artifactFixture(t, sourceServer);
    const directory = Buffer.concat([
      Buffer.from(root + "/scans-"),
      Buffer.from([0xff]),
    ]);
    try {
      await mkdir(directory);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EILSEQ")
        return t.skip("Filesystem rejects non-UTF-8 directory names");
      throw error;
    }
    const alias = path.join(root, "alias");
    await symlink(directory, alias);
    const tools = await connect({ CODEX_SECURITY_SCAN_ROOT: alias });
    const error = /scan artifact root.*UTF-8/i;
    await tools.reject(start, { targetPath: repo }, error);
    assert.deepEqual(await readdir(directory), []);
    const sibling = directory.toString();
    await assert.rejects(stat(sibling), { code: "ENOENT" });

    await mkdir(sibling);
    const temp = await connect({ TMPDIR: alias });
    await temp.reject(save, { targetPath: repo, ...temporary }, /utf-8/i);
    assert.deepEqual(await readdir(sibling), []);
  },
);

test("temporary storage cannot change the target through an alias", async (t) => {
  const { root, repo, connect } = await artifactFixture(t, sourceServer);
  const alias = path.join(root, "alias");
  await symlink(repo, alias, linkType);
  const tools = await connect({ TMPDIR: alias, TMP: alias, TEMP: alias });
  const before = await readdir(repo);
  const { scanId, handoffClaimToken } = await tools.call<ScanClaim>(start, {
    targetPath: repo,
  });
  for (const owner of [{ targetPath: repo }, { scanId, handoffClaimToken }]) {
    await tools.reject(
      save,
      { ...owner, ...temporary, path: "proof.txt", content },
      unsafe,
    );
  }
  assert.deepEqual(await readdir(repo), before);
});

test("standalone models and legacy files share a canonical collection across state aliases", async (t) => {
  const { repo, connect, root, state } = await artifactFixture(t, sourceServer);
  const tools = await connect();
  const target = { targetPath: repo };
  const stored = { ...target, ...retained };
  const model = { ...stored, path: modelPath };
  const { directory } = await tools.call<Saved>(save, { ...model, content });
  assert.equal(
    path.dirname(directory),
    path.join(state, "scans", "repository"),
  );
  const legacy = { ...stored, path: "threat_model.md" };
  const legacyText = "# Older model\n";
  await writeFile(path.join(directory, legacy.path), legacyText);
  const option = { ...target, ...temporary, path: "--help" };
  const source = await tools.call<Saved>(save, {
    ...option,
    content: "literal option",
  });
  const alias = path.join(root, "alias");
  await symlink(state, alias, linkType);
  await tools.close();
  const reopened = await connect({ CODEX_SECURITY_STATE_DIR: alias });
  assert.equal((await reopened.call(read, option)).content, "literal option");
  const imported = await reopened.call<Saved>(save, {
    ...stored,
    path: "artifacts/input.bin",
    sourcePath: source.path,
  });
  assert.equal(imported.directory, directory);
  assert.equal(await readFile(imported.path, "utf8"), "literal option");
  assert.equal((await reopened.call(read, model)).content, content);
  assert.equal((await reopened.call(read, legacy)).content, legacyText);
});
test("a legacy CLI scan requires its attached owner and keeps private evidence after output reuse", async (t) => {
  const { root, repo, connect, workbench } = await artifactFixture(
    t,
    sourceServer,
  );
  const tools = await connect();
  const output = path.join(root, "reused-output");
  await mkdir(output);
  const recipe = {
    config: {},
    mode: "standard",
    repository: repo,
    target: { kind: "repository", paths: [] },
  };
  function register(...options: string[]) {
    const { scanId } = workbench([
      "register-cli-scan",
      "--repository",
      repo,
      "--scan-dir",
      output,
      "--recipe-json",
      JSON.stringify(recipe),
      ...options,
    ]);
    return { scanId, ...temporary, path: "evidence.txt" };
  }
  function attach(id: string, thread: string) {
    workbench(["set-scan-thread", "--scan-id", id, "--thread-id", thread]);
  }
  const context = "get_codex_security_scan_context";
  const first = register();
  const { scanId } = first;
  await tools.reject(context, { scanId }, /owning Codex thread/);
  attach(scanId, owner);
  const loaded = await tools.call<{ scan: { continuationThreadId: string } }>(
    context,
    { scanId },
  );
  assert.equal(loaded.scan.continuationThreadId, owner);
  await tools.call(save, { ...first, content: "original" });
  const stop = "fail_codex_security_scan";
  const failure = { scanId, message: "scan stopped" };
  await tools.call(stop, failure);
  await tools.call(stop, failure);
  const second = register("--archive-existing");
  const next = "next-owner";
  attach(second.scanId, next);
  await tools.call(save, { ...second, content: "new" }, next);
  assert.equal((await tools.call(read, first)).content, "original");
  assert.equal((await tools.call(read, second, next)).content, "new");
});
test("standalone storage rejects a collection inside the target through its name or an aliased ancestor", async (t) => {
  const { repo, root, connect } = await artifactFixture(t, sourceServer);
  const location = { targetPath: repo, ...retained };
  const model = { ...location, path: modelPath };
  const tools = await connect();
  const { directory } = await tools.call<Saved>(save, location);
  const unsafeCollection = path.join(repo, path.basename(directory));
  const linkedRoot = path.join(root, "linked-scans");
  await mkdir(linkedRoot);
  const alias = path.join(linkedRoot, "repository");
  await symlink(repo, alias, linkType);
  const entries = await readdir(repo);
  for (const scanRoot of [
    root,
    linkedRoot,
    path.join(alias, "missing-scans"),
  ]) {
    const client = await connect({ CODEX_SECURITY_SCAN_ROOT: scanRoot });
    await client.reject(save, { ...model, content }, unsafe);
    await client.reject(save, location, unsafe);
    assert.deepEqual(await readdir(repo), entries);
    if (scanRoot !== path.join(alias, "missing-scans")) {
      const output = path.join(unsafeCollection, modelPath);
      await mkdir(unsafeCollection);
      await writeFile(output, content);
      await client.reject(read, model, unsafe);
      assert.equal(await readFile(output, "utf8"), content);
      await rm(unsafeCollection, { recursive: true });
    }
    await client.close();
  }
});
test("standalone collections stay under the selected scan root", async (t) => {
  const { root, repo, connect } = await artifactFixture(t, sourceServer);
  const scans = path.join(root, "scans");
  const other = path.join(root, "other");
  await mkdir(scans);
  await mkdir(other);
  await symlink(other, path.join(scans, "repository"), linkType);
  const tools = await connect({ CODEX_SECURITY_SCAN_ROOT: scans });
  const artifact = { targetPath: repo, ...retained, path: file };
  await tools.reject(save, { ...artifact, content }, /scan root/);
  await tools.reject(read, artifact, /scan root/);
  assert.deepEqual(await readdir(other), []);
});
test("temporary evidence survives a blocked persistent root and can be imported after repair", async (t) => {
  const { repo, root, connect } = await artifactFixture(t, sourceServer);
  const persistent = path.join(root, "persistent");
  const alias = path.join(root, "alias");
  await mkdir(persistent);
  await symlink(persistent, alias, linkType);
  const blocker = path.join(persistent, "blocked");
  await writeFile(blocker, "blocker");
  const scanRoot = (parent: string) => ({
    CODEX_SECURITY_SCAN_ROOT: path.join(parent, "blocked", "missing", "scans"),
  });
  const evidence = { targetPath: repo, ...temporary, path: "proof.txt" };
  const tools = await connect(scanRoot(alias));
  const saved = await tools.call<Saved>(save, { ...evidence, content });
  await tools.close();
  const restarted = await connect(scanRoot(persistent));
  assert.equal((await restarted.call(read, evidence)).content, content);
  assert.equal(await readFile(blocker, "utf8"), "blocker");
  await rm(blocker);
  assert.equal((await restarted.call(read, evidence)).content, content);
  await assert.rejects(stat(blocker), { code: "ENOENT" });
  const imported = await restarted.call<Saved>(save, {
    ...evidence,
    ...retained,
    path: "artifacts/proof.txt",
    sourcePath: saved.path,
  });
  assert.equal(await readFile(imported.path, "utf8"), content);
});
test(
  "standalone storage requires a lossless root for reads and writes",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { repo, root, connect } = await artifactFixture(t, sourceServer);
    const alias = path.join(root, "alias");
    const raw = Buffer.concat([Buffer.from(root + "/scans-"), Buffer.of(0xff)]);
    await mkdir(raw);
    await symlink(raw, alias);
    const tools = await connect({ CODEX_SECURITY_SCAN_ROOT: alias });
    const location = { targetPath: repo, ...retained, path: file };
    await tools.reject(save, { ...location, content }, /UTF-8/);
    await tools.reject(read, location, /UTF-8/);
    assert.deepEqual(await readdir(raw), []);
    await assert.rejects(stat(raw.toString()), { code: "ENOENT" });
  },
);
test("scan and standalone storage agree on named homes, relative settings and aliased roots", async (t) => {
  const { repo, root, connect } = await artifactFixture(t, sourceServer);
  const relative = path.join(root, "relative-settings");
  const name = path.relative(sourceServer.pluginRoot, relative);
  const alias = path.join(root, "alias");
  await mkdir(relative);
  await symlink(relative, alias, linkType);
  const scanRoot = windows ? "scans" : "scans ";
  function named(dir: string) {
    if (process.platform === "win32") return dir;
    const account = userInfo();
    return "~" + account.username + "/" + path.relative(account.homedir, dir);
  }
  const homeState = path.join("state", "plugins", "codex-security");
  const namedHome = path.join(root, "named-home");
  const namedState = path.join(root, "named-state");

  for (const { env, state, scans } of [
    {
      env: {
        CODEX_HOME: named(namedHome),
        CODEX_SECURITY_STATE_DIR: undefined,
        CODEX_SECURITY_SCAN_ROOT: path.join(name, "scans"),
      },
      state: path.join(namedHome, homeState),
      scans: path.join(relative, "scans"),
    },
    {
      env: {
        CODEX_HOME: path.join(name, "home"),
        CODEX_SECURITY_STATE_DIR: undefined,
      },
      state: path.join(relative, "home", homeState),
    },
    { env: { CODEX_SECURITY_STATE_DIR: named(namedState) }, state: namedState },
    {
      env: {
        CODEX_SECURITY_STATE_DIR: path.join(name, "selected-state"),
        CODEX_SECURITY_SCAN_ROOT: named(path.join(alias, "missing", scanRoot)),
      },
      state: path.join(relative, "selected-state"),
      scans: path.join(relative, "missing", scanRoot),
    },
  ]) {
    const tools = await connect(env);
    const target = { targetPath: repo };
    const { scanDir } = await tools.call<ScanClaim>(start, target);
    const saved = await tools.call<Saved>(save, { ...target, ...retained });
    const expected = path.join(
      scans ?? path.join(state, "scans"),
      "repository",
    );
    assert.equal(path.dirname(scanDir), expected);
    assert.equal(path.dirname(saved.directory), expected);
    assert.ok((await stat(path.join(state, "workbench.sqlite3"))).isFile());
    await tools.close();
  }
  if (!windows)
    await assert.rejects(stat(path.join(relative, "missing", "scans")), {
      code: "ENOENT",
    });
  const padded = await connect({
    CODEX_SECURITY_SCAN_ROOT: " " + path.join(alias, "padded", "scans") + " ",
  });
  const saved = await padded.call<Saved>(save, {
    targetPath: repo,
    ...retained,
  });
  assert.equal(
    path.dirname(saved.directory),
    path.join(relative, "padded", "scans", "repository"),
  );
});
for (const server of [sourceServer, undefined])
  test(
    `an unwritable default state reports the failing directory and leaves the checkout intact (${server ? "source" : "packaged"})`,
    { skip: windows || process.getuid?.() === 0 },
    async (t) => {
      const { root, repo, connect } = await artifactFixture(t, server);
      const home = path.join(root, "readonly-home");
      const dir = path.join(home, "state", "plugins", "codex-security");
      const alias = path.join(root, "repository-alias");
      await symlink(repo, alias, "dir");
      await mkdir(dir, { recursive: true });
      await chmod(dir, 0o500);
      try {
        const before = await readdir(repo);
        const tools = await connect({
          CODEX_HOME: home,
          CODEX_SECURITY_STATE_DIR: undefined,
          codex_security_state_dir: path.join(root, "ignored"),
          TMPDIR: alias,
        });
        const message = await tools.reject(
          save,
          {
            targetPath: repo,
            ...retained,
            path: "artifacts/standalone.md",
            content,
          },
          /EACCES: permission denied, mkdir/,
        );
        assert.ok(message.includes(path.join(dir, "scans")));
        assert.deepEqual(await readdir(dir), []);
        assert.deepEqual(await readdir(repo), before);
      } finally {
        await chmod(dir, 0o700);
      }
    },
  );
