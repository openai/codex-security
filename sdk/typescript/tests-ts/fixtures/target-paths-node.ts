import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  mkdir,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir } from "node:os";
import { join, relative } from "node:path";
import { main } from "../../src/cli.js";
import { runComponentScans } from "../../src/component-scan.js";
import { runWorkbench } from "../../src/runtime.js";
import { runArtifactExport } from "../../src/artifact-export.js";
import { prepareNormalizedLocalImport } from "../../src/external-findings-local.js";
import { dependencies, fakeResult } from "../cli-fixtures.js";
import { copyCompletedScan } from "../plugin-root.js";
import { TestClient } from "../support/api-client.js";
import { createCliTest } from "../support/cli-run.js";
import { seedAliasFindings } from "../support/workbench-command.js";

// On POSIX, the parent of entry/link is physical after following the link.
// Keep a usable lexical sibling to detect callers that silently select it.
const root = process.argv[2]!;
const physical = join(root, "physical");
const child = join(physical, "child");
const entry = join(root, "entry");
const repository = join(physical, "repository");
const sibling = join(entry, "repository");
const selected = join(repository, "components");
const owner = join(root, "owner");
const requested = entry + "/link/../repository";
const alias = owner + "/tools/../alias";
const directory = (path: string) =>
  mkdir(path, { mode: 0o700, recursive: true });
const localClient = () =>
  TestClient.withDependencies({
    // The home-expansion cases unset HOME. Keep scan state in the fixture.
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    prepareRuntime: async () => {
      throw new Error("Runtime must not initialize");
    },
  });
await using client = localClient();
const preflight = {
  createSecurity: localClient,
  createPolicySecurity: localClient,
};
const deps = (options: Parameters<typeof dependencies>[0] = {}) =>
  dependencies({ currentDirectory: root, ...options });
async function cli(
  args: string[],
  overrides: Partial<ReturnType<typeof dependencies>> = {},
  {
    error,
    interactive = false,
  }: { error?: RegExp; interactive?: boolean } = {},
) {
  const { runCli, stderr, stdout } = createCliTest(main, {
    stderr: interactive,
  });
  const code = await runCli(args, { ...deps(), ...overrides });
  assert.equal(code, error ? 2 : 0, args.join(" ") + "\n" + stderr.text());
  if (error) assert.match(stderr.text(), error);
  return stdout.text();
}
const readJson = async (path: string) =>
  JSON.parse(await readFile(path, "utf8"));

await directory(join(sibling, "scope"));
await directory(child);
await directory(join(selected, "child"));
for (const path of [sibling, repository, selected])
  await writeFile(join(path, "app.ts"), "export {};");
await symlink(child, join(entry, "link"));
await symlink(join(selected, "child"), join(repository, "scope"));

let dependencyRepository: string | undefined;
await cli(
  ["scan", "dependencies", requested, "--json"],
  deps({
    onScanDependencies: async (options) => {
      dependencyRepository = await realpath(options.repositoryPath);
      throw new Error("Synthetic dependency boundary reached");
    },
  }),
  { error: /Synthetic dependency boundary reached/u },
);
assert.equal(dependencyRepository, repository);

const target = { kind: "paths", paths: ["components/app.ts"] };
for (const [path, mode] of [
  [requested, "standard"],
  ["entry/link/../repository", "deep"],
  ["~//entry/link/../repository", "standard"],
] as const) {
  const result = await client.preflight(path, {
    target: ["scope/../app.ts"],
    mode,
  });
  assert.equal(result.repository, repository);
  assert.deepEqual(result.target, target);
}
const dryRun = async (command: string, path: string) => {
  const result = await cli([command, path, "--dry-run", "--json"], preflight);
  assert.equal(JSON.parse(result).repository, repository);
};
await dryRun("scan", requested);
await directory(join(entry, "missing"));
await assert.rejects(
  client.preflight(entry + "/link/../missing"),
  /Repository is not a directory/,
);
await directory(join(root, "outside", "child"));
await writeFile(join(root, "outside", "app.ts"), "outside");
await symlink(join(root, "outside", "child"), join(repository, "outside"));
await assert.rejects(
  client.preflight(requested, {
    scanPromptFile: requested + "/outside/../app.ts",
  }),
  /directory links outside the selected repository/,
);
await assert.rejects(
  client.preflight(requested, {
    leadSources: [requested + "/outside/../app.ts"],
  }),
  /directory links outside the selected repository/,
);
await assert.rejects(
  client.preflight(repository, { target: ["outside/../app.ts"] }),
  /outside the repository/,
);

async function checkHomeExpansion() {
  const profile = join(root, "other-home");
  await directory(profile);
  // The SDK uses Node's homedir, and the CLI falls back to USERPROFILE.
  for (const [home, cliPath] of [
    [root, "~/entry/link/../repository"],
    [undefined, "~\\..\\entry\\link\\..\\repository"],
    ["", "~\\\\..\\entry\\link\\..\\repository"],
  ] as const) {
    process.env["USERPROFILE"] = profile;
    if (home === undefined) delete process.env["HOME"];
    else process.env["HOME"] = home;
    const base = homedir();
    const path = "~/" + relative(base || root, entry) + "/link/../repository";
    const result = await client.preflight(path, {
      target: [path + "/scope/../app.ts"],
    });
    assert.equal(result.repository, repository);
    assert.deepEqual(result.target, target);
    if (base === "") {
      await writeFile(join(root, "app.ts"), "caller");
      await assert.rejects(
        client.preflight(repository, { target: ["~/app.ts"] }),
        /outside the repository/,
      );
    }
    if (home === undefined) {
      let selected: string | undefined;
      process.env["USERPROFILE"] = root;
      await cli(
        ["scan", "~\\physical\\repository", "--validate", "--json"],
        deps({
          onTurn: (path) => {
            selected = path;
          },
        }),
      );
      assert.equal(selected, repository);
      process.env["USERPROFILE"] = profile;
    }
    await dryRun("policy", cliPath);
  }
  process.env["HOME"] = root;
  process.env["USERPROFILE"] = root;
}

async function checkScanLifecycle() {
  const literal = join(root, "physical\\repository");
  const link = join(entry, "temporary-link");
  await directory(literal);
  const backslash = "~\\physical\\repository";
  assert.equal((await client.preflight(backslash)).repository, literal);
  for (const [path, expected, interactive] of [
    [backslash, literal, true],
    [link + "/../repository", repository, true],
    [link + "/../repository", repository, false],
  ] as const) {
    if (path !== backslash) await symlink(child, link);
    const edited: string[] = [];
    const output = await cli(
      ["scan", path, ...(interactive ? [] : ["--json"])],
      {
        createSecurity: () => ({
          preflight: client.preflight.bind(client),
          validate: client.validate.bind(client),
          run: async (selected, options) => {
            assert.equal(
              (await client.preflight(selected, options)).repository,
              expected,
            );
            if (path !== backslash) await rm(link);
            return fakeResult(["high"]);
          },
          close: async () => {},
        }),
        confirmPatchReview: async () => true,
        patchEditor: async (selected) => {
          edited.push(selected);
          return null;
        },
      },
      { interactive },
    );
    assert.deepEqual(edited, interactive ? [expected] : []);
    if (!interactive)
      assert.equal(JSON.parse(output).manifest.scan.status, "completed");
  }
  await writeFile(join(repository, "prompt.md"), "physical");
  await writeFile(join(sibling, "prompt.md"), "sibling");
  let prompt: string | undefined;
  await cli(
    [
      "scan",
      requested,
      "--scan-prompt-file",
      requested + "/prompt.md",
      "--json",
    ],
    deps({
      onTurn: (_, options) => {
        prompt = options.scanPrompt;
      },
    }),
  );
  assert.equal(prompt, "physical");
}

async function checkOutputs() {
  const outputDir = requested + "/output";
  await assert.rejects(client.preflight(requested, { outputDir }), {
    name: "OutputInsideProtectedRootError",
  });
  await cli(
    ["scan", requested, "--dry-run", "--output-dir", outputDir, "--json"],
    preflight,
    { error: /outside the scanned directory/ },
  );
  const saved = join(physical, "saved-output");
  await directory(saved);
  await writeFile(join(saved, "prior-marker"), "existing output");
  await symlink(child, join(repository, "build"));
  await symlink(join(repository, "build"), join(owner, "linked-build"));
  await symlink(selected, join(owner, "selected"));
  const outside = {
    name: "OutputInsideProtectedRootError",
    protectedRoot: repository,
  };
  const state = join(physical, "workflow-output", "state");
  await using writer = TestClient.withDependencies({
    environment: {
      PATH: process.env["PATH"],
      HOME: root,
      CODEX_SECURITY_STATE_DIR: state,
    },
    runWorkbench,
  });
  for (const build of [
    repository + "/build",
    owner + "/alias/build",
    owner + "/linked-build",
  ]) {
    await assert.rejects(
      writer.run(selected, {
        mock: true,
        outputDir: build + "/../saved-output",
        archiveExisting: true,
      }),
      outside,
    );
  }
  assert.deepEqual(await readdir(saved), ["prior-marker"]);
  assert.equal(
    await readFile(join(saved, "prior-marker"), "utf8"),
    "existing output",
  );
  const workflow = (outputDir: string) =>
    writer.run(selected, { mock: true, workflowId: "guard", outputDir });
  await assert.rejects(
    workflow(join(owner, "selected", "scan-output")),
    outside,
  );
  await assert.rejects(
    workflow(entry + "/link/../workflow-output"),
    /Workflow state must be outside the sealed scan artifacts/,
  );
  assert.equal(existsSync(join(state, "workbench.sqlite3")), false);

  const plan = (outputDir: string) =>
    runComponentScans({
      repository: selected,
      outputDir,
      components: [{ name: "Source", paths: ["."] }],
      planOnly: true,
    });
  await assert.rejects(plan(owner + "/selected/../build/new-plan"), outside);
  const direct = await plan(repository + "/../plain-plan");
  assert.equal(
    direct.planPath,
    join(physical, "plain-plan", "components.json"),
  );
  assert.equal((await readJson(direct.planPath)).components[0].name, "Source");
  await cli([
    "scan-components",
    requested,
    "--component",
    "components",
    "--plan-only",
    "--output-dir",
    entry + "/link/../operator-plan",
    "--json",
  ]);
  assert.deepEqual(
    (await readJson(join(physical, "operator-plan", "components.json")))
      .components[0].paths,
    ["components"],
  );
}

async function checkPublication() {
  const published: string[] = [];
  await cli(
    [
      "publish",
      "scan",
      requested,
      "--scan-dir",
      repository,
      "--to",
      "cloud",
      "--dry-run",
    ],
    {
      publishScanToCloud: async (directory) => {
        published.push(directory);
        return { scanId: "scan-1", findingIds: [], findingCount: 0 };
      },
    },
  );
  assert.deepEqual(published, [repository]);
  const environment = {
    ...process.env,
    CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS: "1",
    CODEX_SECURITY_STATE_DIR: join(root, "imports"),
  };
  const source = deps({ environment });
  const imported = await cli(
    ["findings", "imported", requested, "--json"],
    source,
  );
  assert.equal(JSON.parse(imported).repository, repository);
  await writeFile(join(repository, "vendor.json"), "[]");
  await writeFile(join(sibling, "vendor.json"), "invalid sibling report");
  const publish = (path: string) => [
    "publish",
    "findings",
    requested + "/vendor.json",
    "--to",
    "local",
    "--repository",
    path,
    "--provider",
    "wiz",
    "--source-key",
    "fixture",
    "--dry-run",
    "--json",
  ];
  const result = await cli(publish(requested), source);
  assert.equal(JSON.parse(result).repository, repository);
  const error = /outside the protected scan root/;
  await cli(
    publish(alias),
    {
      ...source,
      environment: {
        ...environment,
        CODEX_SECURITY_STATE_DIR: join(owner, "state"),
      },
    },
    { error },
  );
  await assert.rejects(
    prepareNormalizedLocalImport(
      { read: 0, findings: [], excluded: [] },
      {
        repository: requested + "/components",
        provider: "wiz",
        sourceKey: "fixture",
      },
      {
        environment: {
          ...environment,
          CODEX_SECURITY_STATE_DIR: join(repository, "state"),
        },
      },
    ),
    error,
  );
}

async function checkExports(exportRoot: string) {
  const source = join(exportRoot, "source");
  const resolved = join(exportRoot, "physical");
  const child = join(resolved, "child");
  await directory(source);
  await directory(child);
  for (const dir of [resolved, repository]) {
    await directory(join(dir, "src"));
    await writeFile(
      join(dir, "src", "extract.py"),
      "\n".repeat(40) + "extract(member)\n",
    );
  }
  await symlink(child, join(source, "link"));
  const path = source + "/link/..";
  const scanDir = await copyCompletedScan(exportRoot);
  const fingerprint = (text: string) => {
    const [finding] = JSON.parse(text).runs[0].results;
    assert.equal(
      finding.partialFingerprints.primaryLocationLineHash,
      "68da6fe4396c35f9:1",
    );
  };
  if (process.platform === "linux" && existsSync("/proc/self/fd")) {
    await using handle = await open(child);
    const sarif = await runArtifactExport({
      scanDir,
      sourceRoot: "/proc/self/fd/" + handle.fd + "/..",
      format: "sarif",
      output: "-",
    });
    fingerprint(sarif!);
  }
  for (const [sourceRoot, tools] of [
    [alias, owner],
    [path, source],
    [path, resolved],
    [path, exportRoot],
  ] as const) {
    const python = join(tools, "fixture-python");
    await writeFile(python, '#!/bin/sh\n: > "$0-ran"\nexit 1\n', {
      mode: 0o755,
    });
    const result = await cli(
      [
        "export",
        scanDir,
        "--output",
        "-",
        "--source-root",
        sourceRoot,
        "--python",
        python,
      ],
      { exportFindings: runArtifactExport },
    );
    assert.equal(existsSync(python + "-ran"), false);
    fingerprint(result);
  }
}

await checkHomeExpansion();
await checkScanLifecycle();
const onWorkbench = seedAliasFindings(
  join(root, "history"),
  repository,
  sibling,
);
async function history(path = requested, error?: RegExp) {
  const text = await cli(
    ["findings", "list", path, "--json"],
    deps({ onWorkbench }),
    { error },
  );
  if (error) assert.equal(text, "");
  else
    assert.deepEqual(
      JSON.parse(text).findings.map((row: { scanId: string }) => row.scanId),
      ["canonical"],
    );
}
await history();
await directory(join(owner, "tools"));
for (const dir of [owner, repository])
  execFileSync("git", ["init", "--quiet", dir]);
await symlink(repository, join(owner, "alias"));
await history("owner/tools/../alias");
await checkOutputs();
await checkPublication();
await checkExports(process.argv[3]!);

await rm(repository, { recursive: true });
await history();
const unavailable = /Repository findings are unavailable/;
await rm(child, { recursive: true });
await history(requested, unavailable);
await rm(join(entry, "link"));
await history(requested, unavailable);
