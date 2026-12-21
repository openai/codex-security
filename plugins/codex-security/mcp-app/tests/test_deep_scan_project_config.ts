import assert from "node:assert/strict";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { join, sep } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { applicationRoot, buildServer } from "./build-server.ts";
import { test } from "node:test";
import * as z from "zod/v4";
import { asRecord, isRecord } from "../src/record.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import {
  installedPlugin,
  pipedWorkbench,
  serverPath,
} from "./support/commands.ts";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import type { readDeepScanProjectConfig as Reader } from "../src/deep-scan/project-config.js";

const { readDeepScanProjectConfig } = (await importSource(
  "src/deep-scan/project-config.ts",
)) as { readDeepScanProjectConfig: typeof Reader };

const tenzai = {
  application_id: "30000000-0000-4000-8000-000000000001",
  target_url: "https://staging.example.test/",
};
const validation = {
  provider: "continuum",
  continuum: { environment_id: "synthetic-environment" },
};

test("explicit BOM-prefixed JSON retains zero subagents, equivalent time limits and validation", async (t) => {
  const root = await temporaryDirectory("deep-project-config-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const path = join(root, "security.json");
  await writeFile(
    path,
    "\uFEFF" +
      JSON.stringify({
        scan: {
          mode: "deep",
          max_time_minutes: 30,
          deep: { max_time_hours: 0.5, subagents_per_worker: 0 },
          validation: { ...validation, tenzai },
        },
      }),
  );
  assert.equal(await readDeepScanProjectConfig(undefined, root), undefined);
  await mkdir(join(root, "nested"));
  assert.deepEqual(
    await readDeepScanProjectConfig("../security.json", join(root, "nested")),
    {
      path,
      settings: { maxTimeHours: 0.5, subagents: 0 },
      validation,
    },
  );
});

test("empty or partial settings do not apply defaults or authorize validation", async (t) => {
  const root = await temporaryDirectory("deep-project-config-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const path = join(root, "security.json");
  for (const input of [
    {},
    { scan: { deep: {}, validation: {} } },
    { scan: { validation: { continuum: validation.continuum, tenzai } } },
  ]) {
    await writeFile(path, JSON.stringify(input));
    assert.deepEqual(await readDeepScanProjectConfig(path, root), {
      path,
      settings: {},
    });
  }
});

await test("unsupported settings and contradictory time aliases fail before launch", async () => {
  const root = await temporaryDirectory("deep-project-rejections-");
  try {
    const path = join(root, "security.json");
    for (const [input, message] of [
      [{ scan: { deep: { workers: 0 } } }, /Invalid project configuration/],
      [{ scan: { deep: { unknown: 1 } } }, /Unknown key unknown/],
      [
        { scan: { max_time_minutes: 30, deep: { max_time_hours: 1 } } },
        /Conflicting/,
      ],
      [{ scan: { max_time_minutes: 5761 } }, /no greater than 5760/],
      [{ scan: { mode: "standard" } }, /scan.mode: deep/],
      [
        { validation: { scope: { instructions: "Check workers." } } },
        /Unsupported native Deep Scan project settings: validation/,
      ],
      [
        {
          codex: { model: "fixture" },
          scan: { knowledge_base: ["context.md"] },
        },
        /Unsupported.*codex, scan.knowledge_base/,
      ],
    ] as const) {
      await writeFile(path, JSON.stringify(input));
      await assert.rejects(readDeepScanProjectConfig(path, root), message);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test(
  "Deep Scan follows the configured home through a symlink and honors an explicit config",
  { skip: process.platform === "win32" },
  async (t) => {
    const { state, targetPath, writeConfig } = await createWorkbenchFixture(t);
    await writeConfig("[deep_scan]\nworkers=1\nmax_time_hours=0.5\n");
    const link = join(state, "../link");
    await symlink(join(state, "../codex-home/codex-security"), link);
    const explicit = join(state, "../override.toml");
    await writeFile(explicit, "[deep_scan]\nworkers=2\nmax_time_hours=1\n");
    const preview = (path?: string) =>
      pipedWorkbench(
        state,
        "inspect-setup",
        { targetPath, scope: ".", mode: "deep" },
        {
          ...process.env,
          CODEX_HOME: link + "/..",
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: path,
        },
      ).deepScanConfig.settings;
    const defaults = preview();
    assert.equal(defaults.workers, 1);
    assert.equal(defaults.maxTimeHours, 0.5);
    const overrides = preview(explicit);
    assert.equal(overrides.workers, 2);
    assert.equal(overrides.maxTimeHours, 1);
  },
);

test(
  "MCP keeps undecodable paths distinct from a literal replacement character",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { targetPath, state } = await createWorkbenchFixture(t);
    const prefix = join(state, "../config-");
    await writeFile(prefix + "\ufffd", "[deep_scan]\nworkers=3\n");
    for (const raw of [true, false]) {
      const client = startRpcServer({
        command: "/bin/sh",
        args: [
          "-c",
          'export CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH="$1$(printf %b "$2")"; exec "$3" "$4" --stdio',
          "profile",
          prefix,
          raw ? "\\0377" : "\ufffd",
          process.execPath,
          serverPath,
        ],
        env: { ...process.env, CODEX_SECURITY_STATE_DIR: state },
      });
      t.after(() => client.stop());
      await client.initialize("profile");
      const { result } = await client.callTool(2, {
        name: "inspect_codex_security_setup",
        arguments: { targetPath, mode: "deep", scope: "." },
        _meta: { "openai/threadId": "owner" },
      });
      if (raw) assert.match(result.content[0].text, /Unicode path/);
      else
        assert.equal(
          result.structuredContent.setup.deepScanConfig.settings.workers,
          3,
        );
    }
  },
);

await test("built MCP setup previews and saves the selected project before scan launch", async () => {
  const root = await temporaryDirectory("deep-project-mcp-", true);
  const bundle = join(root, "server.cjs");
  const targetPath = join(root, "repository");
  const projectConfigPath = join(targetPath, "selected.yaml");
  const legacyConfigPath = join(root, "defaults.toml");
  const workbenchCalls = join(root, "workbench-calls");
  const client = new Client({
    name: "deep-project-config-test",
    version: "1.0.0",
  });
  try {
    await mkdir(targetPath);
    await writeFile(
      join(targetPath, "fixture.py"),
      "console.log('fixture');\n",
    );
    await writeFile(
      projectConfigPath,
      "scan:\n  mode: deep\n  max_time_minutes: 30\n  deep:\n    workers: 2\n    subagents_per_worker: 1\n    stop_after_no_new: 3\n    max_discovery_runs: 4\n",
    );
    await writeFile(
      legacyConfigPath,
      "[deep_scan]\nworkers=7\nmax_time_hours=4\n",
    );
    await buildServer(bundle, {
      alias: {
        "#validation-runtime": join(
          applicationRoot,
          "../../../sdk/typescript/src/plugin-validation.ts",
        ),
      },
      banner: {
        js: `require("node:diagnostics_channel").subscribe("child_process", ({ process: child }) => {
          child.once("spawn", () => {
            if (child.spawnargs.some(arg => arg.endsWith("helpers.mjs")))
              require("node:fs").appendFileSync(${JSON.stringify(workbenchCalls)}, "call\\n");
          });
        });`,
      },
    });
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [bundle, "--stdio"],
        env: {
          ...process.env,
          HOME: root,
          USERPROFILE: root,
          CODEX_HOME: join(root, "home"),
          CODEX_SECURITY_PLUGIN_ROOT: installedPlugin,
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
          CODEX_SECURITY_SCAN_ROOT: join(root, "scans"),
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: legacyConfigPath,
        } as Record<string, string>,
      }),
    );
    const request = (name: string, arguments_: Record<string, unknown>) =>
      client.callTool({
        name,
        arguments: arguments_,
        _meta: { "openai/threadId": "project-owner" },
      });
    const reject = async (
      name: string,
      args: Record<string, unknown>,
      pattern: RegExp,
    ) => {
      const result = await request(name, args);
      assert.equal(result.isError, true);
      assert.match(JSON.stringify(result.content), pattern);
    };
    const call = async (name: string, args: Record<string, unknown>) => {
      const result = await request(name, args);
      assert.notEqual(result.isError, true, JSON.stringify(result.content));
      assert.ok(isRecord(result.structuredContent));
      return result.structuredContent;
    };
    const inspect = async (args: Record<string, unknown>) => {
      const { setup } = await call("inspect_codex_security_setup", args);
      assert.ok(isRecord(setup));
      return setup;
    };
    const workspaceResponse = async (
      name: string,
      args: Record<string, unknown>,
    ) => {
      const { workspace } = await call(name, args);
      return z.looseObject({ id: z.string() }).parse(workspace);
    };
    const scanId = z.object({ scanId: z.string() });
    const selection = {
      targetPath,
      scope: ".",
      mode: "deep",
      projectConfigPath: "selected.yaml",
    };
    const preview = (await inspect(selection)).deepScanConfig;
    assert.ok(isRecord(preview) && isRecord(preview.settings));
    assert.equal(await readFile(workbenchCalls, "utf8"), "call\n");
    assert.equal(preview.settings.maxTimeHours, 0.5);
    assert.equal(preview.settings.workers, 2);
    assert.equal(preview.settings.subagents, 1);
    assert.equal(preview.settings.stopAfterNoNew, 3);
    assert.equal(preview.settings.maxDiscoveryRuns, 4);
    assert.equal(asRecord(preview.sources)?.workers, "project");
    assert.equal(preview.projectConfigPath, projectConfigPath);
    const homeTarget = await inspect({
      ...selection,
      targetPath: "~/repository",
    });
    assert.deepEqual(homeTarget.deepScanConfig, preview);
    await reject(
      "inspect_codex_security_setup",
      {
        ...selection,
        targetPath: "repository",
        projectConfigPath: "missing.yaml",
      },
      /absolute local directory/,
    );
    if (process.platform === "win32" && /^[A-Za-z]:/.test(targetPath)) {
      selection.projectConfigPath = `${targetPath.slice(0, 2)}selected.yaml`;
      const driveRelative = await inspect(selection);
      assert.deepEqual(driveRelative.deepScanConfig, preview);
    } else if (process.platform !== "win32") {
      const homeConfigPath = "~\\repository\\selected.yaml";
      const homeConfig = await inspect({
        ...selection,
        projectConfigPath: homeConfigPath,
      });
      assert.deepEqual(homeConfig.deepScanConfig, preview);
      await mkdir(join(targetPath, "subdirectory"));
      await symlink(join(targetPath, "subdirectory"), join(root, "link"));
      await writeFile(
        join(root, "selected.yaml"),
        "scan: {deep: {workers: 7}}",
      );
      selection.targetPath = `${join(root, "link")}${sep}..`;
      const throughLink = await inspect(selection);
      assert.equal(asRecord(throughLink.target)?.targetPath, targetPath);
      assert.deepEqual(throughLink.deepScanConfig, preview);
      selection.projectConfigPath = homeConfigPath;
    }
    const workspace = await workspaceResponse("open_codex_security_workspace", {
      targetPath,
      mode: "deep",
    });
    const saved = await workspaceResponse("submit_codex_security_setup", {
      ...selection,
      sessionId: workspace.id,
    });
    assert.equal(saved.targetPath, targetPath);
    assert.deepEqual(saved.deepScanConfig, preview);
    await rm(projectConfigPath);
    await writeFile(legacyConfigPath, "invalid TOML");
    const started = await workspaceResponse("start_codex_security_scan", {
      sessionId: workspace.id,
    });
    assert.deepEqual(started.deepScanConfig, preview);

    const validationPath = join(root, "validation.json");
    const writeSelection = () =>
      writeFile(
        validationPath,
        JSON.stringify({ scan: { mode: "standard", validation } }),
      );
    const standard = {
      targetPath,
      scope: ".",
      mode: "standard",
      projectConfigPath: validationPath,
    };
    const configPath = (scanId: string) =>
      join(root, "state", "validation-providers", scanId + ".json");
    const assertBound = async (scanId: string) =>
      assert.deepEqual(
        JSON.parse(await readFile(configPath(scanId), "utf8")),
        validation,
      );

    await writeFile(
      validationPath,
      JSON.stringify({ scan: { validation, max_time_minutes: 30 } }),
    );
    await reject(
      "inspect_codex_security_setup",
      standard,
      /scan.max_time_minutes/,
    );
    // Manual providers alone never authorize automatic submission.
    await writeFile(
      validationPath,
      JSON.stringify({
        scan: { validation: { continuum: validation.continuum, tenzai } },
      }),
    );
    const manual = await inspect(standard);
    assert.equal(manual.validationProvider, undefined);
    await writeSelection();
    const setup = await inspect(standard);
    assert.equal(setup.validationProvider, validation.provider);
    assert.match(
      z.string().parse(setup.validationNotice),
      /synthetic-environment.*omit/,
    );
    assert.equal(setup.deepScanConfig, undefined);
    const session = await workspaceResponse("open_codex_security_workspace", {
      targetPath,
      mode: "standard",
    });
    const sessionId = session.id;
    await workspaceResponse("submit_codex_security_setup", {
      ...standard,
      sessionId,
    });
    await rm(validationPath);
    const launched = await workspaceResponse("start_codex_security_scan", {
      sessionId,
    });
    await assertBound(scanId.parse(launched.results).scanId);
    assert.equal(launched.validationProviderConfiguration, undefined);

    const tool = "start_codex_security_standard_scan";
    const args = { targetPath, projectConfigPath: validationPath };
    const promptTool = "start_codex_security_prompt_only_scan";
    await reject(tool, args, /ENOENT.*validation\.json/);
    await writeFile(
      validationPath,
      JSON.stringify({ scan: { validation, exclude_paths: ["fixture.py"] } }),
    );
    await reject(promptTool, standard, /scan.exclude_paths/);
    for (const [name, input] of [
      [tool, args],
      [promptTool, standard],
    ] as const) {
      await writeSelection();
      const created = await call(name, input);
      const createdId = scanId.parse(created.scan).scanId;
      assert.equal(created.startDisposition, "created");
      assert.equal(created.validationProviderConfiguration, undefined);
      await assertBound(createdId);
      await rm(validationPath);
      await rm(configPath(createdId));
      const joined = await call(name, input);
      const joinedId = scanId.parse(joined.scan).scanId;
      assert.equal(joined.startDisposition, "joined");
      assert.equal(joinedId, createdId);
      await assertBound(joinedId);
    }

    const optInPath = join(root, "share.json");
    await writeFile(
      optInPath,
      JSON.stringify({
        scan: {
          validation: {
            provider: "continuum",
            continuum: {
              ...validation.continuum,
              include_local_validation: true,
            },
          },
        },
      }),
    );
    await writeSelection();
    const target = { targetPath, userContext: "check rejoin sharing" };
    const optedIn = await call(tool, {
      ...target,
      projectConfigPath: optInPath,
    });
    const conflict = await request(tool, {
      ...target,
      projectConfigPath: validationPath,
    });
    assert.equal(
      scanId.parse(conflict.structuredContent).scanId,
      scanId.parse(optedIn).scanId,
    );
    assert.match(
      JSON.stringify(conflict.content),
      /Automatic Continuum validation is disabled/,
    );
    assert.doesNotMatch(
      JSON.stringify(conflict.content),
      /Submissions include/,
    );
  } finally {
    await client.close();
    await rm(root, { recursive: true, force: true });
  }
});
