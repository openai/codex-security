import { reviewSurface } from "./scan-draft-fixture.ts";
import { fixturePython as python } from "./support/python.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { promisify } from "node:util";
import { importModule } from "./import-module.ts";
import { applicationRoot } from "./build-server.ts";
import { storageFixture } from "./artifact-storage-fixture.ts";

const pluginRoot = path.dirname(applicationRoot);
const exec = promisify(execFile);
const {
  readCodexSecurityArtifact,
  saveCodexSecurityArtifact,
  standaloneArtifactContext,
  createScanArtifactContext,
} = await importModule({
  logLevel: "silent",
  stdin: {
    resolveDir: applicationRoot,
    contents: `
    export { readCodexSecurityArtifact, saveCodexSecurityArtifact, standaloneArtifactContext } from './src/artifact-storage.ts';
    export { createScanArtifactContext } from './src/artifact-context.ts';
  `,
  },
});

const { fixture, repository, environment, track, connect, call, cleanup } =
  await storageFixture({
    prefix: "codex-security-storage-regressions-",
    clientName: "artifact-regression-test",
    owner: "artifact-regression-owner",
  });
delete environment.PYTHONSAFEPATH;

async function workbench(
  args: string[],
  input?: string,
  prefix: string[] = [],
) {
  const command = [
    ...prefix,
    path.join(pluginRoot, "scripts/workbench_db.py"),
    ...args,
  ];
  const execution = exec(python, command, {
    cwd: pluginRoot,
    env: environment,
    maxBuffer: 4 * 1024 * 1024,
  });
  execution.child.stdin!.on("error", () => {});
  execution.child.stdin!.end(input);
  return JSON.parse((await execution).stdout);
}

function standaloneContext(label: string, storage = "persistent") {
  return standaloneArtifactContext(
    repository,
    workbench,
    true,
    path.join(fixture, label),
    storage,
  );
}

// Replace the pathname after Python opens the directory, using real I/O.
async function replaceAfterOpen(
  proof: string,
  label: string,
  operation: "read-parent" | "read-file" | "write-parent",
  outsideContents: string,
) {
  const outside = path.join(fixture, `outside-${label}`);
  const outsideProof = path.join(outside, "proof.bin");
  await fs.mkdir(outside);
  await fs.writeFile(outsideProof, outsideContents);
  const parent = path.dirname(proof);
  const moved = path.join(path.dirname(parent), "original");
  const target = operation === "read-file" ? proof : parent;
  const replacement = operation === "read-file" ? outsideProof : outside;
  const script = `
import os, runpy, sys

operation, target, replacement, moved = sys.argv[1:5]
sys.argv = sys.argv[5:]
sys.path.insert(0, os.path.dirname(sys.argv[0]))
import finalize_scan_contract as finalizer

original_open = finalizer._open_scan_local_directory

def open_then_replace(root_fd, parts, *, create, **options):
    descriptor = original_open(root_fd, parts, create=create, **options)
    if parts == ("artifacts", "nested") and (operation == "write-parent" or not create):
        if operation == "read-file":
            os.unlink(target)
        else:
            os.rename(target, moved)
        os.symlink(replacement, target)
    return descriptor

finalizer._open_scan_local_directory = open_then_replace
runpy.run_path(sys.argv[0], run_name="__main__")
`;
  const prefix = ["-c", script, operation, target, replacement, moved];
  return {
    moved,
    run: (args: string[], input?: string) => workbench(args, input, prefix),
    async assertReplacement() {
      assert.equal(await fs.readlink(target), replacement);
      assert.equal(await fs.readFile(outsideProof, "utf8"), outsideContents);
    },
  };
}

try {
  await test("standalone persistent storage rejects filesystem-root and contained targets", async () => {
    const scanRoot = path.join(repository, "root-target-scans");
    const entries = await fs.readdir(repository);
    for (const [targetPath, selectedRoot] of [
      [path.parse(repository).root, scanRoot],
      [repository, repository],
      [repository, scanRoot],
    ]) {
      for (const create of [true, false]) {
        await assert.rejects(
          standaloneArtifactContext(
            targetPath,
            workbench,
            create,
            selectedRoot,
            "persistent",
          ),
          /Artifact storage must be outside the target repository/,
        );
      }
    }
    await assert.rejects(fs.stat(scanRoot), { code: "ENOENT" });
    assert.deepEqual(await fs.readdir(repository), entries);
  });

  await test("filesystem-root targets retain temporary artifact storage", async () => {
    const scanRoot = path.join(fixture, "root-temporary-scans");
    const context = await standaloneArtifactContext(
      path.parse(repository).root,
      workbench,
      true,
      scanRoot,
      "temporary",
    );
    const saved = await saveCodexSecurityArtifact(
      context,
      { storage: "temporary", path: "notes.md", content: "temporary evidence" },
      workbench,
    );
    track(saved.directory);
    const read = await readCodexSecurityArtifact(
      context,
      { storage: "temporary", path: "notes.md", encoding: "utf8" },
      workbench,
    );
    assert.equal(read.content, "temporary evidence");
    await assert.rejects(fs.stat(scanRoot), { code: "ENOENT" });
  });

  await test("archived and replacement scans keep their own temporary evidence", async () => {
    await connect();
    const output = path.join(fixture, "reused-output");
    await fs.mkdir(output);
    const recipe = {
      config: {},
      mode: "standard",
      repository,
      target: { kind: "repository", paths: [] },
    };
    const register = async (owner: string, ...options: string[]) => {
      const { scanId } = await workbench([
        "register-cli-scan",
        "--repository",
        repository,
        "--scan-dir",
        output,
        "--recipe-json",
        JSON.stringify(recipe),
        ...options,
      ]);
      await workbench([
        "set-scan-thread",
        "--scan-id",
        scanId,
        "--thread-id",
        owner,
      ]);
      return { scanId, storage: "temporary", path: "evidence.txt" };
    };

    const first = await register("first-owner");
    const evidence = await call(
      "save_codex_security_artifact",
      { ...first, content: "first scan" },
      "first-owner",
    );
    track(evidence.directory);
    await workbench([
      "fail-scan",
      "--scan-id",
      first.scanId,
      "--message",
      "scan stopped",
    ]);
    const next = await register("next-owner", "--archive-existing");
    const replacement = await call(
      "save_codex_security_artifact",
      { ...next, content: "next scan" },
      "next-owner",
    );
    track(replacement.directory);
    assert.equal(await fs.readFile(evidence.path, "utf8"), "first scan");
    assert.equal(
      (await call("read_codex_security_artifact", first, "first-owner"))
        .content,
      "first scan",
    );
    assert.equal(
      (await call("read_codex_security_artifact", next, "next-owner")).content,
      "next scan",
    );
  });

  await test("option-shaped temporary artifact names survive save, read and import", async () => {
    const context = await standaloneContext("literal-name-scans");
    for (const name of ["--help", "-evidence=λ.txt"]) {
      const saved = await saveCodexSecurityArtifact(
        context,
        { storage: "temporary", path: name, content: "literal evidence\n" },
        workbench,
      );
      track(saved.directory);
      const read = await readCodexSecurityArtifact(
        context,
        { storage: "temporary", path: name, encoding: "utf8" },
        workbench,
      );
      assert.equal(read.content, "literal evidence\n");
      const retained = await saveCodexSecurityArtifact(
        context,
        {
          storage: "persistent",
          path: `artifacts/${name}`,
          sourcePath: saved.path,
        },
        workbench,
      );
      assert.equal(await fs.readFile(retained.path, "utf8"), read.content);
    }
  });

  await test("standalone persistent storage allows sibling-prefix directories", async () => {
    const scanRoot = repository + "-scans";
    const context = await standaloneArtifactContext(
      repository,
      workbench,
      true,
      scanRoot,
      "persistent",
    );
    const saved = await saveCodexSecurityArtifact(
      context,
      {
        storage: "persistent",
        path: "threatmodel.md",
        content: "retained evidence",
      },
      workbench,
    );
    assert.equal(path.dirname(path.dirname(saved.directory)), scanRoot);
    const readContext = await standaloneArtifactContext(
      repository,
      workbench,
      false,
      scanRoot,
      "persistent",
    );
    const read = await readCodexSecurityArtifact(
      readContext,
      { storage: "persistent", path: "threatmodel.md", encoding: "utf8" },
      workbench,
    );
    assert.equal(read.content, "retained evidence");
  });

  await test(
    "temporary artifact operations reject a collection owned by another user",
    { skip: typeof process.geteuid !== "function" },
    async (t) => {
      const context = await standaloneContext("temporary-owner");
      const saved = await saveCodexSecurityArtifact(
        context,
        { storage: "temporary", path: "proof.txt", content: "owned evidence" },
        workbench,
      );
      track(saved.directory);
      const lstat = fs.lstat;
      t.mock.method(
        fs,
        "lstat",
        async (...args: Parameters<typeof fs.lstat>) => {
          const metadata = await lstat(...args);
          return String(args[0]) === saved.directory
            ? Object.assign(Object.create(metadata), {
                uid: process.geteuid!() + 1,
              })
            : metadata;
        },
      );
      let calls = 0;
      const run = (...args: Parameters<typeof workbench>) => {
        calls += 1;
        return workbench(...args);
      };
      try {
        const operations = [
          () =>
            saveCodexSecurityArtifact(context, { storage: "temporary" }, run),
          () =>
            saveCodexSecurityArtifact(
              context,
              {
                storage: "temporary",
                path: "proof.txt",
                content: "replacement",
              },
              run,
            ),
          () =>
            readCodexSecurityArtifact(
              context,
              { storage: "temporary", path: "proof.txt", encoding: "utf8" },
              run,
            ),
          () =>
            saveCodexSecurityArtifact(
              context,
              {
                storage: "persistent",
                path: "artifacts/imported.txt",
                sourcePath: saved.path,
              },
              run,
            ),
        ];
        for (const operation of operations) {
          await assert.rejects(operation, /owned by the current user/);
          assert.equal(calls, 0);
        }
      } finally {
        t.mock.restoreAll();
      }
      assert.equal(await fs.readFile(saved.path, "utf8"), "owned evidence");
      await assert.rejects(
        fs.stat(path.join(context.root, "artifacts/imported.txt")),
        {
          code: "ENOENT",
        },
      );
      assert.equal(
        (
          await saveCodexSecurityArtifact(
            context,
            { storage: "temporary" },
            workbench,
          )
        ).directory,
        saved.directory,
      );
      assert.equal(
        (
          await readCodexSecurityArtifact(
            context,
            { storage: "temporary", path: "proof.txt", encoding: "utf8" },
            workbench,
          )
        ).content,
        "owned evidence",
      );
      const imported = await saveCodexSecurityArtifact(
        context,
        {
          storage: "persistent",
          path: "artifacts/imported.txt",
          sourcePath: saved.path,
        },
        workbench,
      );
      assert.equal(await fs.readFile(imported.path, "utf8"), "owned evidence");
    },
  );

  await test(
    "temporary collections use the effective filesystem identity",
    {
      skip:
        typeof process.getuid !== "function" ||
        typeof process.geteuid !== "function",
    },
    async (t) => {
      const context = await standaloneContext("effective-owner");
      const effectiveUid = process.geteuid!();
      t.mock.method(
        process as typeof process & { getuid: () => number },
        "getuid",
        () => effectiveUid + 1,
      );
      try {
        const saved = await saveCodexSecurityArtifact(
          context,
          {
            storage: "temporary",
            path: "proof.txt",
            content: "owned evidence",
          },
          workbench,
        );
        track(saved.directory);
        assert.equal((await fs.lstat(saved.directory)).uid, effectiveUid);
        const read = await readCodexSecurityArtifact(
          context,
          { storage: "temporary", path: "proof.txt", encoding: "utf8" },
          workbench,
        );
        assert.equal(read.content, "owned evidence");
      } finally {
        t.mock.restoreAll();
      }
    },
  );

  await test(
    "temporary collections check ownership of the selected path",
    { skip: typeof process.geteuid !== "function" },
    async (t) => {
      const context = await standaloneContext("selected-owner");
      const saved = await saveCodexSecurityArtifact(
        context,
        { storage: "temporary" },
        workbench,
      );
      track(saved.directory);
      const resolved = path.join(fixture, "resolved-owner");
      await fs.mkdir(resolved, { mode: 0o700 });
      const realpath = fs.realpath;
      const lstat = fs.lstat;
      t.mock.method(
        fs,
        "realpath",
        async (...args: Parameters<typeof fs.realpath>) =>
          String(args[0]) === saved.directory ? resolved : realpath(...args),
      );
      t.mock.method(
        fs,
        "lstat",
        async (...args: Parameters<typeof fs.lstat>) => {
          const metadata = await lstat(...args);
          return String(args[0]) === saved.directory
            ? Object.assign(Object.create(metadata), {
                uid: process.geteuid!() + 1,
              })
            : metadata;
        },
      );
      try {
        await assert.rejects(
          saveCodexSecurityArtifact(
            context,
            { storage: "temporary" },
            workbench,
          ),
          /owned by the current user/,
        );
      } finally {
        t.mock.restoreAll();
      }
      assert.deepEqual(await fs.readdir(resolved), []);
    },
  );

  await test("binary imports and readback preserve files larger than the workbench JSON buffer", async () => {
    await connect();
    const location = { targetPath: repository };
    const scratch = await call("save_codex_security_artifact", {
      ...location,
      storage: "temporary",
    });
    track(scratch.directory);
    const binary = Buffer.alloc(3 * 1024 * 1024 + 1, 0xa5);
    const sourcePath = path.join(scratch.directory, "large.bin");
    await fs.writeFile(sourcePath, binary);
    const saved = await call("save_codex_security_artifact", {
      ...location,
      storage: "persistent",
      path: "artifacts/large.bin",
      sourcePath,
    });
    assert.deepEqual(await fs.readFile(saved.path), binary);
    const read = await call("read_codex_security_artifact", {
      ...location,
      storage: "persistent",
      path: saved.relativePath,
      encoding: "base64",
    });
    assert.deepEqual(Buffer.from(read.content, "base64"), binary);
  });

  for (const reader of ["import", "temporary", "persistent"]) {
    for (const replacement of ["parent", "file"]) {
      await test(
        `${reader} reads stay bound when the ${replacement} is replaced`,
        { skip: process.platform === "win32" },
        async () => {
          const context = await standaloneContext(
            `read-${reader}-${replacement}`,
          );
          const storage = reader === "import" ? "temporary" : reader;
          const artifact = "artifacts/nested/proof.bin";
          const source = await saveCodexSecurityArtifact(
            context,
            { storage, path: artifact, content: "original evidence" },
            workbench,
          );
          if (storage === "temporary") track(source.directory);
          const { run, assertReplacement } = await replaceAfterOpen(
            source.path,
            `read-${reader}-${replacement}`,
            replacement === "parent" ? "read-parent" : "read-file",
            "unrelated outside bytes",
          );
          const read = async () => {
            if (reader === "import") {
              const saved = await saveCodexSecurityArtifact(
                context,
                {
                  storage: "persistent",
                  path: "artifacts/imported.bin",
                  sourcePath: source.path,
                },
                run,
              );
              return await fs.readFile(saved.path, "utf8");
            }
            return (
              await readCodexSecurityArtifact(
                context,
                { storage, path: artifact, encoding: "utf8" },
                run,
              )
            ).content;
          };
          if (replacement === "file")
            await assert.rejects(read, /expected a (?:regular|file inside)/);
          else assert.equal(await read(), "original evidence");
          await assertReplacement();
        },
      );
    }
  }

  await test("host-produced threat models are readable and standalone legacy documents remain intact", async () => {
    const modelRoot = path.join(fixture, "model-documents");
    await fs.mkdir(modelRoot, { mode: 0o700 });
    const content = "# Model\n\nExact paragraph.  \n";
    await fs.writeFile(path.join(modelRoot, "threatmodel.md"), content);
    const context = {
      root: modelRoot,
      repoRoot: repository,
      layout: "scan",
      scanId: "00000000-0000-4000-8000-000000000001",
    };
    const read = await readCodexSecurityArtifact(
      context,
      { storage: "persistent", path: "threatmodel.md", encoding: "utf8" },
      workbench,
    );
    assert.equal(read.content, content);
    await assert.rejects(
      saveCodexSecurityArtifact(
        context,
        { storage: "persistent", path: "threatmodel.md", content: "replaced" },
        workbench,
      ),
      /existing scan tools/,
    );
    const { scanId: _scanId, ...standalone } = context;
    const legacyContent = "# Legacy model\n\nRetained original.\n";
    const legacyPath = path.join(modelRoot, "threat_model.md");
    await fs.writeFile(legacyPath, legacyContent);
    const legacy = await readCodexSecurityArtifact(
      standalone,
      { storage: "persistent", path: "threat_model.md", encoding: "utf8" },
      workbench,
    );
    assert.equal(legacy.content, legacyContent);
    await saveCodexSecurityArtifact(
      standalone,
      { storage: "persistent", path: "threatmodel.md", content },
      workbench,
    );
    assert.equal(await fs.readFile(legacyPath, "utf8"), legacyContent);
  });

  for (const writer of ["mcp", "workbench"]) {
    await test(`${writer} rejects reserved artifact names and their descendants`, async () => {
      await connect();
      const { scanId, handoffClaimToken } = await call(
        "start_codex_security_standard_scan",
        { targetPath: repository },
      );
      for (const reserved of [
        "artifacts/02_discovery/candidate_ledger.jsonl",
        "artifacts/02_discovery/in_scope_files.txt",
        "artifacts/01_context/false_positive_feedback.json",
        "artifacts/deep_discovery",
      ]) {
        for (const suffix of ["/note.txt", ""]) {
          const artifact = reserved + suffix;
          await assert.rejects(
            () =>
              writer === "mcp"
                ? call("save_codex_security_artifact", {
                    scanId,
                    handoffClaimToken,
                    storage: "persistent",
                    path: artifact,
                    content: "reserved",
                  })
                : workbench(
                    [
                      "save-scan-artifact",
                      "--scan-id",
                      scanId,
                      "--claim-token",
                      handoffClaimToken,
                      "--artifact-path",
                      artifact,
                    ],
                    "reserved",
                  ),
            /canonical artifacts/,
          );
        }
        const artifact = reserved + ".backup";
        const saved =
          writer === "mcp"
            ? await call("save_codex_security_artifact", {
                scanId,
                handoffClaimToken,
                storage: "persistent",
                path: artifact,
                content: "allowed sibling",
              })
            : await workbench(
                [
                  "save-scan-artifact",
                  "--scan-id",
                  scanId,
                  "--claim-token",
                  handoffClaimToken,
                  "--artifact-path",
                  artifact,
                ],
                "allowed sibling",
              );
        assert.equal(await fs.readFile(saved.path, "utf8"), "allowed sibling");
      }
    });
  }

  for (const kind of ["missing", "blocked", "alias", "read-only"]) {
    await test(
      `standalone temporary storage works with persistent root: ${kind}`,
      { skip: kind === "read-only" && process.platform === "win32" },
      async () => {
        const parent = path.join(fixture, `temporary-${kind}`);
        let scanRoot = path.join(parent, "scans");
        if (kind === "blocked")
          await fs.writeFile(parent, "unavailable storage");
        if (kind === "alias" || kind === "read-only") await fs.mkdir(parent);
        if (kind === "alias") {
          const alias = path.join(fixture, "temporary-alias-link");
          await fs.symlink(
            parent,
            alias,
            process.platform === "win32" ? "junction" : "dir",
          );
          scanRoot = path.join(alias, "scans");
        }
        if (kind === "read-only") await fs.chmod(parent, 0o500);
        try {
          const overrides = { CODEX_SECURITY_SCAN_ROOT: scanRoot };
          await connect(overrides);
          const location = { targetPath: repository, storage: "temporary" };
          const { directory } = await call(
            "save_codex_security_artifact",
            location,
          );
          track(directory);
          assert.equal(path.dirname(directory), await fs.realpath(tmpdir()));
          const saved = await call("save_codex_security_artifact", {
            ...location,
            path: "note.txt",
            content: "temporary evidence\n",
          });
          assert.equal(saved.directory, directory);
          assert.equal(
            await fs.readFile(saved.path, "utf8"),
            "temporary evidence\n",
          );
          await connect(overrides);
          assert.equal(
            (
              await call("read_codex_security_artifact", {
                ...location,
                path: "note.txt",
              })
            ).content,
            "temporary evidence\n",
          );
          if (kind === "blocked") {
            assert.equal(
              await fs.readFile(parent, "utf8"),
              "unavailable storage",
            );
            await fs.unlink(parent);
          } else {
            await assert.rejects(fs.stat(scanRoot), { code: "ENOENT" });
          }
          if (kind === "read-only") await fs.chmod(parent, 0o700);
          const imported = await call("save_codex_security_artifact", {
            targetPath: repository,
            storage: "persistent",
            path: "artifacts/note.txt",
            sourcePath: saved.path,
          });
          assert.equal(
            await fs.readFile(imported.path, "utf8"),
            "temporary evidence\n",
          );
          assert.equal(
            (
              await call("read_codex_security_artifact", {
                ...location,
                path: "note.txt",
              })
            ).directory,
            directory,
          );
        } finally {
          if (kind === "read-only") await fs.chmod(parent, 0o700);
        }
      },
    );
  }

  await test("a save captured before sealing cannot create directories after sealing", async () => {
    await connect();
    const { scanId, scanDir, handoffClaimToken } = await call(
      "start_codex_security_standard_scan",
      { targetPath: repository },
    );
    const identity = { scanId, handoffClaimToken };
    const context = await createScanArtifactContext(scanId, workbench, {
      requireRunning: true,
      requireClaim: true,
      handoffClaimToken,
    });
    const scratch = await saveCodexSecurityArtifact(
      context,
      { ...identity, storage: "temporary" },
      workbench,
    );
    track(scratch.directory);
    await call("record_codex_security_scan_draft", {
      ...identity,
      findings: [],
      threatModel: { summary: "Synthetic test target" },
      reviewState: {
        surfaces: [reviewSurface("source", "Source", "not_applicable")],
        explicitExclusions: [],
        deferred: [],
      },
    });
    await workbench([
      "prepare-scan-completion",
      "--scan-id",
      scanId,
      "--claim-token",
      handoffClaimToken,
    ]);
    await assert.rejects(
      () =>
        saveCodexSecurityArtifact(
          context,
          {
            ...identity,
            storage: "persistent",
            path: "artifacts/after-seal/proof.txt",
            content: "rejected",
          },
          workbench,
        ),
      /sealed|stopped/,
    );
    await assert.rejects(fs.stat(path.join(scanDir, "artifacts/after-seal")), {
      code: "ENOENT",
    });
  });

  for (const storage of ["temporary", "persistent"]) {
    await test(
      `${storage} publication stays bound to its opened parent during replacement`,
      { skip: process.platform === "win32" },
      async () => {
        const context = await standaloneContext(`swap-${storage}`, storage);
        const location = { targetPath: repository, storage };
        const { directory } = await saveCodexSecurityArtifact(
          context,
          location,
          workbench,
        );
        if (storage === "temporary") track(directory);
        const parent = path.join(directory, "artifacts", "nested");
        await fs.mkdir(parent, { recursive: true });
        const { run, moved, assertReplacement } = await replaceAfterOpen(
          path.join(parent, "proof.bin"),
          storage,
          "write-parent",
          "outside remains unchanged",
        );
        await saveCodexSecurityArtifact(
          context,
          {
            ...location,
            path: "artifacts/nested/proof.bin",
            content: "new artifact",
          },
          run,
        );
        await assertReplacement();
        assert.equal(
          await fs.readFile(path.join(moved, "proof.bin"), "utf8"),
          "new artifact",
        );
      },
    );
  }

  for (const variable of [
    "CODEX_SECURITY_SCAN_ROOT",
    "CODEX_SECURITY_STATE_DIR",
    "CODEX_HOME",
  ]) {
    async function checkRoot(
      configured: string,
      destination: string,
      fallbackState: string,
      content: string,
    ) {
      track(path.resolve(pluginRoot, configured));
      const state =
        variable === "CODEX_HOME"
          ? path.join(destination, "state", "plugins", "codex-security")
          : variable === "CODEX_SECURITY_STATE_DIR"
            ? destination
            : fallbackState;
      const expected =
        variable === "CODEX_SECURITY_SCAN_ROOT"
          ? destination
          : path.join(state, "scans");
      await connect({
        CODEX_SECURITY_STATE_DIR: variable === "CODEX_HOME" ? undefined : state,
        [variable]: configured,
      });
      const { scanDir } = await call("start_codex_security_standard_scan", {
        targetPath: repository,
      });
      assert.ok(
        scanDir.startsWith(path.join(expected, "repository") + path.sep),
        scanDir,
      );
      assert.ok(
        (await fs.stat(path.join(state, "workbench.sqlite3"))).isFile(),
      );
      const location = {
        targetPath: repository,
        storage: "persistent",
        path: "threatmodel.md",
      };
      const saved = await call("save_codex_security_artifact", {
        ...location,
        content,
      });
      assert.ok(
        saved.directory.startsWith(expected + path.sep),
        saved.directory,
      );
      assert.equal(await fs.readFile(saved.path, "utf8"), content);
      return location;
    }

    await test(
      `${variable} expands named-user paths for scans and standalone artifacts`,
      { skip: process.platform === "win32" },
      async () => {
        const account = userInfo();
        const destination = path.join(fixture, `named-${variable}`);
        const configured = `~${account.username}/${path.relative(account.homedir, destination)}`;
        const content = "named-user root\n";
        const location = await checkRoot(
          configured,
          destination,
          path.join(fixture, `named-state-${variable}`),
          content,
        );
        assert.equal(
          (await call("read_codex_security_artifact", location)).content,
          content,
        );
      },
    );

    await test(`${variable} keeps the workbench base when MCP starts in another directory`, async () => {
      const relative = `.${path.basename(fixture)}-${variable}`;
      await checkRoot(
        relative,
        path.join(pluginRoot, relative),
        path.join(fixture, `state-${variable}`),
        "relative root",
      );
    });
  }
} finally {
  await cleanup();
}
