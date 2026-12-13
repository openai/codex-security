import { after, before, test } from "node:test";
import * as z from "zod/v4";
import { Ajv2020 } from "ajv/dist/2020.js";
import { readJson } from "./support/json.ts";
import assert from "node:assert/strict";
import nativeFs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import fs, {
  chmod,
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import path from "node:path";
import { importSource } from "./import-module.ts";

const io = await importSource("src/artifact-io.ts");
const contextApi = await importSource("src/artifact-context.ts");
const schemas = await importSource("src/artifact-contracts.ts");
const fixture = await temporaryDirectory("artifact-foundation-", true);

const context = {
  root: path.join(fixture, "scan"),
  repoRoot: path.join(fixture, "repository"),
  layout: "scan",
};
const components = ["artifacts", "02_discovery", "candidate_ledger.jsonl"];

after(() => rm(fixture, { force: true, recursive: true }));
before(async () => {
  await mkdir(context.root, { recursive: true });
  await mkdir(context.repoRoot, { recursive: true });
});

test("artifact paths stay inside the repository in native and exported schemas", async () => {
  const { repositoryPath, candidateId } =
    schemas.artifactSchemaDocuments["definitions/artifact-common"].$defs;
  const exported = await readJson(
    import.meta.dirname,
    "../../schemas/definitions/artifact-common.schema.json",
  );
  const validatePath = new Ajv2020({ strict: false }).compile(
    exported.$defs.repositoryPath,
  );
  for (const [value, valid] of [
    ["src/index.ts", true],
    ["./.hidden/scope with spaces/café.ts", true],
    ["\u2028", true],
    ["\u2029", true],
    ["/etc/passwd", false],
    ["../outside.ts", false],
    ["C:/outside.ts", false],
    ["\u2028/../outside.ts", false],
    ["\u2029/./outside.ts", false],
    ["\u2028\\outside.ts", false],
    ["\u2029//outside.ts", false],
    ["\u2028/", false],
    ["\u2029\0outside.ts", false],
    ["\u2028\u007foutside.ts", false],
  ] as const) {
    assert.equal(repositoryPath.safeParse(value).success, valid, value);
    assert.equal(validatePath(value), valid, value);
  }
  for (const value of [".", "..", "a/b", "a\\b", "a\0b"]) {
    assert.equal(candidateId.safeParse(value).success, false, value);
  }
});

test(async function testScanContext() {
  const { root, repoRoot } = context;
  const scanId = "61a20957-1be8-4ccf-8de8-eab4061e8cc3";
  const contract = { scope: { requiredIncludePaths: ["src"] } };
  const runWorkbench = async () => ({
    scan: {
      scanId,
      scanDir: root,
      targetPath: repoRoot,
      progress: { status: "running" },
      contract,
      handoffClaimToken: "fixture-claim",
    },
  });
  const bound = await contextApi.createScanArtifactContext(
    scanId,
    runWorkbench,
    {
      requireRunning: true,
      handoffClaimToken: "fixture-claim",
    },
  );
  assert.equal(bound.root, root);
  assert.equal(bound.repoRoot, repoRoot);
  assert.deepEqual(bound.targetContract, contract);

  await assert.rejects(
    contextApi.createScanArtifactContext(scanId, runWorkbench),
    /requires its current continuation claim/,
  );
  await assert.rejects(
    contextApi.createScanArtifactContext(scanId, runWorkbench, {
      handoffClaimToken: "different-claim",
    }),
    /different continuation/,
  );
  await assert.rejects(
    contextApi.createScanArtifactContext(
      scanId,
      async () => ({
        scan: {
          scanId,
          scanDir: root,
          targetPath: repoRoot,
          progress: { status: "completed" },
        },
      }),
      { requireRunning: true },
    ),
    /not running/,
  );
  await assert.rejects(
    contextApi.createScanArtifactContext(scanId, async () => ({
      scan: { scanId: "different", scanDir: root, targetPath: repoRoot },
    })),
    /requested scan identity/,
  );
});

test(async function testSafeJsonAndJsonl() {
  const destination = await io.artifactDestination(
    context,
    components,
    "discovery_candidates",
  );
  const rowSchema = z.looseObject({ candidate_id: z.string() });
  const read = () =>
    io.readArtifactJsonl(
      context,
      components,
      "discovery_candidates",
      rowSchema,
    );

  await writeFile(
    destination,
    '{"candidate_id":"one","extension":true}\r\n\n{"candidate_id":"two"}',
  );
  assert.deepEqual(await read(), [
    { candidate_id: "one", extension: true },
    { candidate_id: "two" },
  ]);
  await writeFile(destination, '{"candidate_id":"valid"}\nnot-json\n');
  await assert.rejects(read(), /row 2 is not valid JSON/);
  await writeFile(destination, '{"other":"missing"}\n');
  await assert.rejects(
    read(),
    /row 1 does not match its artifact schema: candidate_id:/,
  );

  const manifestComponents = ["scan-manifest.json"];
  const manifest = await io.artifactDestination(
    context,
    manifestComponents,
    "scan_manifest",
  );
  await io.replaceArtifactJson(manifest, {
    scanId: "fixture",
    extension: true,
  });
  assert.deepEqual(
    await io.readArtifactJsonObject(
      context,
      manifestComponents,
      "scan_manifest",
    ),
    { scanId: "fixture", extension: true },
  );
  if (process.platform !== "win32" && process.getuid?.() !== 0) {
    try {
      await chmod(destination, 0o000);
      for (const read of [
        io.readArtifactText,
        io.readArtifactTextWithMetadata,
      ]) {
        await assert.rejects(
          read(context, components, "discovery_candidates"),
          (error: Error & { cause?: NodeJS.ErrnoException }) => {
            assert.equal(error.cause?.code, "EACCES");
            assert.ok(error.message.includes("EACCES"));
            assert.ok(error.message.includes(destination));
            return true;
          },
        );
      }
    } finally {
      await chmod(destination, 0o600);
    }
  }
});

test("competing ledger replacements publish complete rows despite a stale lock", async () => {
  const destination = path.join(fixture, "ledger.jsonl");
  await writeFile(destination + ".lock", "");
  const ids = ["a", "b", "c"].map((id) => id.repeat(32_000));
  await Promise.all(
    ids.map((candidate_id) =>
      io.replaceArtifactJsonl(destination, [{ candidate_id }]),
    ),
  );
  const written = await readJson(destination);
  assert.ok(ids.includes(written.candidate_id));
  await io.replaceArtifactJsonl(destination, []);
  assert.equal(await readFile(destination, "utf8"), "");
  assert.deepEqual(
    (await readdir(fixture)).filter((name) => name.endsWith(".tmp")),
    [],
  );
});

test(async function testUnsafeArtifacts(t) {
  for (const components of [
    [],
    ["..", "outside.json"],
    [".", "outside.json"],
    ["artifacts/02_discovery", "candidate_ledger.jsonl"],
    ["artifacts", "..", "outside.json"],
    ["artifacts", "bad\0name"],
  ]) {
    await assert.rejects(
      io.artifactDestination(context, components, "discovery_candidates"),
      /fixed artifact destination|unsafe/,
    );
  }

  const outside = path.join(fixture, "outside");
  await mkdir(outside, { recursive: true });
  const outsideFile = path.join(outside, "candidate_ledger.jsonl");
  await writeFile(outsideFile, "outside remains unchanged\n");
  const symlinkPath = path.join(context.root, "linked");
  await symlink(outside, symlinkPath);
  await assert.rejects(
    io.artifactDestination(
      context,
      ["linked", "candidate_ledger.jsonl"],
      "discovery_candidates",
    ),
    /not a regular directory/,
  );

  assert.equal(
    await readFile(outsideFile, "utf8"),
    "outside remains unchanged\n",
  );
  const linkedFile = path.join(context.root, "linked.json");
  await symlink(outsideFile, linkedFile);
  await assert.rejects(
    io.artifactDestination(context, ["linked.json"], "scan_manifest"),
    /not a regular file/,
  );
  assert.equal(
    await readFile(outsideFile, "utf8"),
    "outside remains unchanged\n",
  );

  if (process.platform === "linux" || process.platform === "darwin") {
    const file = path.join(context.root, "swapped.json");
    await writeFile(file, "initial");
    const { openSync } = nativeFs;
    const swap = t.mock.method(
      nativeFs,
      "openSync",
      (...args: Parameters<typeof openSync>) => {
        if (path.basename(String(args[0])) === "swapped.json")
          nativeFs.renameSync(linkedFile, file);
        return openSync(...args);
      },
    );
    syncBuiltinESMExports();
    t.after(() => {
      swap.mock.restore();
      syncBuiltinESMExports();
    });
    await assert.rejects(
      io.readArtifactText(context, ["swapped.json"], "scan_manifest"),
      /cannot be read/,
    );
    assert.equal(await fs.readlink(file), outsideFile);

    const parent = path.join(context.root, "relinked");
    const name = path.basename(outsideFile);
    await mkdir(parent);
    await writeFile(path.join(parent, name), "inside");
    const { realpath } = fs;
    t.mock.method(fs, "realpath", async (value: string) => {
      const resolved = await realpath(value);
      if (resolved === path.join(parent, name)) {
        await fs.rename(parent, parent + ".old");
        await fs.symlink(outside, parent);
      }
      return resolved;
    });
    await assert.rejects(
      io.readArtifactText(context, ["relinked", name], "scan_manifest"),
      /cannot be read/,
    );
    assert.equal(await fs.readlink(parent), outside);
  }

  const linkedRoot = path.join(fixture, "linked-root");
  await symlink(context.root, linkedRoot);
  await assert.rejects(
    io.artifactDestination(
      { ...context, root: linkedRoot },
      ["scan_manifest.json"],
      "scan_manifest",
    ),
    /safe regular directory|escaped|context/i,
  );
});
