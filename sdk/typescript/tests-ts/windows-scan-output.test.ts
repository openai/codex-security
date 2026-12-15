import { execFile } from "node:child_process";
import {
  cp,
  lstat,
  mkdir,
  readdir,
  readFile,
  realpath,
  symlink,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";
import { afterEach, expect, test } from "bun:test";
import { loadContract } from "../src/contract.js";
import { exportHackerOneReports } from "../src/hackerone-reports.js";
import { runMultiscan } from "../src/multiscan.js";
import * as runtime from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  client,
  completeRun,
  createMultiscanFixtures,
  options,
} from "./support/multiscan.js";

const { temporaryDirectory, repositoryFixture, cleanup } =
  createMultiscanFixtures();
afterEach(cleanup);
const exec = promisify(execFile);
const windowsTest = test.skipIf(process.platform !== "win32");
const example = join(PLUGIN_ROOT, "examples", "completed-scan");

const system = join(process.env["SystemRoot"] ?? "C:\\Windows", "System32");
const powershell = join(system, "WindowsPowerShell", "v1.0");

windowsTest(
  "a selected registration script keeps its ordinary entrypoint and stdin",
  async () => {
    const pluginRoot = await temporaryDirectory();
    const scripts = join(pluginRoot, "scripts");
    await mkdir(scripts);
    await writeFile(
      join(scripts, "workbench_db.py"),
      [
        "import json, sys",
        "if __name__ == '__main__':",
        "    print(json.dumps({'args': sys.argv[1:], 'fd': sys.stdin.fileno(), 'input': sys.stdin.buffer.read().decode('utf-8')}))",
      ].join("\n"),
    );
    const args = ["register-cli-scan", "--plugin-option", "出力\0line\ntwo"];
    const input = "\ncafé\r\nlast";
    expect(
      await runtime.runWorkbench(
        {
          python: await runtime.resolvePluginPython(),
          pluginRoot,
          environment: { SystemRoot: process.env["SystemRoot"] },
          signal: new AbortController().signal,
        },
        args,
        input,
      ),
    ).toEqual({ args, fd: 0, input });
  },
);

async function icacls(path: string, ...args: string[]): Promise<void> {
  await exec(join(system, "icacls.exe"), [path, ...args]);
}

async function sharedRoot(): Promise<string> {
  const root = await temporaryDirectory();
  await icacls(root, "/grant", "*S-1-1-0:(OI)(CI)R");
  return root;
}

async function runPowerShell(script: string, environment: NodeJS.ProcessEnv) {
  const { stdout } = await exec(
    join(powershell, "powershell.exe"),
    [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64"),
    ],
    {
      env: {
        ...Object.fromEntries(
          Object.entries({ ...process.env, ...environment }).filter(
            ([name]) => name.toUpperCase() !== "PSMODULEPATH",
          ),
        ),
        PSModulePath: join(powershell, "Modules"),
      },
    },
  );
  return stdout.trim();
}

windowsTest(
  "pins the system PowerShell modules for case-variant environment keys",
  async () => {
    const alternate = await temporaryDirectory();
    const result = await runPowerShell(
      [
        "$ErrorActionPreference = 'Stop'",
        "$null = Microsoft.PowerShell.Security\\Get-Acl -LiteralPath $env:CODEX_SECURITY_TEST_MODULES",
        "($env:PSModulePath -split ';') -notcontains $env:CODEX_SECURITY_TEST_MODULES",
      ].join("; "),
      { PSMODULEPATH: alternate, CODEX_SECURITY_TEST_MODULES: alternate },
    );
    expect(result).toBe("True");
  },
);

function inspectAcl(path: string, expression: string): Promise<string> {
  return runPowerShell(
    `$ErrorActionPreference = 'Stop'; $acl = Microsoft.PowerShell.Security\\Get-Acl -LiteralPath $env:CODEX_SECURITY_TEST_ACL_PATH; ${expression}`,
    { CODEX_SECURITY_TEST_ACL_PATH: path },
  );
}

async function descriptor(path: string): Promise<string> {
  return inspectAcl(path, "$acl.Sddl");
}

async function accessRules(path: string): Promise<string> {
  return inspectAcl(
    path,
    "[pscustomobject]@{ protected = $acl.AreAccessRulesProtected; entries = @($acl.Access | Select-Object FileSystemRights, AccessControlType, IdentityReference, IsInherited, InheritanceFlags, PropagationFlags) } | ConvertTo-Json -Depth 4 -Compress",
  );
}

async function createMultiscanCampaign(output: string): Promise<void> {
  const { paths } = await repositoryFixture("campaign-source");
  const result = await runMultiscan(
    options({ ...paths, output }, client(completeRun), { maxAttempts: 1 }),
  );
  expect(result).toMatchObject({ completed: 1, failed: 0 });
}

async function createDirectPluginOutput(scanRoot: string): Promise<{
  scanDir: string;
  targetRoot: string;
  targetRootAcl: string;
  stateDir: string;
}> {
  const { source } = await repositoryFixture("direct-plugin-source");
  const stateDir = join(await temporaryDirectory(), "state");
  const targetRoot = join(scanRoot, basename(source.path));
  await mkdir(targetRoot);
  const targetRootAcl = await descriptor(targetRoot);
  const result = await runtime.runWorkbench(
    {
      python: await runtime.resolvePluginPython(),
      pluginRoot: PLUGIN_ROOT,
      environment: {
        PATH: process.env["PATH"],
        SystemRoot: process.env["SystemRoot"],
        CODEX_SECURITY_STATE_DIR: stateDir,
      },
    },
    [
      "start-headless-standard-scan",
      "--thread-id",
      "windows-acl-test-thread",
      "--target-path",
      source.path,
      "--scope",
      ".",
      "--scan-root",
      scanRoot,
    ],
  );
  const scan = result["scan"] as { scanDir?: unknown } | undefined;
  const scanDir = scan?.scanDir;
  expect(typeof scanDir).toBe("string");
  const resolvedScanDir = await realpath(scanDir as string);
  expect(dirname(resolvedScanDir)).toBe(await realpath(targetRoot));
  return { scanDir: resolvedScanDir, targetRoot, targetRootAcl, stateDir };
}

async function archiveSdkOutput(output: string, root: string): Promise<string> {
  let archive: string | undefined;
  await runtime.prepareOutputDir(
    output,
    "fixture",
    root,
    undefined,
    true,
    (path) => {
      archive = path;
    },
  );
  expect(archive).toBeDefined();
  return archive!;
}

async function archiveWorkbenchOutput(
  output: string,
  root: string,
): Promise<string> {
  const python = await runtime.resolvePluginPython();
  const result = await exec(
    python,
    [
      "-I",
      "-B",
      "-c",
      [
        "import argparse, json, sqlite3, sys",
        "from pathlib import Path",
        "sys.path.insert(0, sys.argv[1])",
        "from workbench_scan_start import archive_scan",
        "connection = sqlite3.connect(':memory:')",
        "connection.execute('CREATE TABLE scans (id TEXT, status TEXT, scan_dir TEXT)')",
        "args = argparse.Namespace(archived_scan_dir=None, archive_existing=True)",
        "with archive_scan(connection, args, Path(sys.argv[2]), '2026-10-08T00:00:00Z', lambda path: path.resolve()) as archive:",
        "    print(json.dumps(str(archive)))",
      ].join("\n"),
      join(PLUGIN_ROOT, "scripts"),
      output,
    ],
    {
      env: {
        PATH: process.env["PATH"],
        SystemRoot: process.env["SystemRoot"],
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
    },
  );
  return JSON.parse(result.stdout) as string;
}

windowsTest(
  "Windows homes inherit permissions and credentials remain accessible with an unreadable plugin cache",
  async () => {
    const state = await sharedRoot();
    const environment = { CODEX_SECURITY_STATE_DIR: state };
    const home = await runtime.prepareCodexSecurityCredentialHome(environment);
    const auth = join(home, "auth.json");
    await writeFile(auth, '{"token":"synthetic"}\n');
    const workspace = await runtime.createIsolatedHome(state);
    for (const path of [home, auth, workspace]) {
      expect(await descriptor(path)).toContain(";;;WD)");
    }

    const initial = await descriptor(auth);
    const cache = join(home, "plugins", "cache");
    await mkdir(cache, { recursive: true });
    await writeFile(join(cache, "entry"), "cached\n");
    await icacls(cache, "/deny", "*S-1-1-0:(RD)");
    try {
      await expect(readdir(cache)).rejects.toThrow();
      expect(
        await runtime.prepareCodexSecurityCredentialHome(environment),
      ).toBe(home);
      expect(await runtime.codexSecurityHasStoredFileCredentials(home)).toBe(
        true,
      );
      expect(await descriptor(auth)).toBe(initial);
    } finally {
      await icacls(cache, "/remove:d", "*S-1-1-0");
    }
  },
);

windowsTest(
  "new Windows SDK outputs inherit permissions from their parent",
  async () => {
    const root = await sharedRoot();
    const before = await descriptor(root);
    expect(before).toContain(";;;WD)");
    const explicit = join(root, "new parent", "scan");
    expect(await runtime.prepareOutputDir(explicit, "fixture")).toBe(
      await realpath(explicit),
    );
    const generated = await runtime.prepareOutputDir(
      undefined,
      "fixture",
      root,
    );
    const campaign = join(root, "campaign");
    await createMultiscanCampaign(campaign);
    const direct = await createDirectPluginOutput(root);
    const home = await runtime.prepareCodexSecurityCredentialHome({
      CODEX_SECURITY_STATE_DIR: direct.stateDir,
    });
    expect(home).toBe(await realpath(join(direct.stateDir, "codex-home")));
    expect(direct.targetRootAcl).toContain(";;;WD)");
    expect(await descriptor(direct.targetRoot)).toBe(direct.targetRootAcl);
    for (const output of [
      join(root, "new parent"),
      explicit,
      generated,
      campaign,
      join(campaign, "artifacts"),
      join(campaign, "checkouts"),
    ]) {
      const acl = await descriptor(output);
      expect(acl).toContain(";;;WD)");
    }
    expect(await descriptor(root)).toBe(before);
  },
);

windowsTest.each([204, 233])(
  "generated Windows output supports a %i-character repository name",
  async (length) => {
    const root = await sharedRoot();
    const output = await runtime.prepareOutputDir(
      undefined,
      "r".repeat(length),
      root,
    );
    expect((await lstat(output)).isDirectory()).toBe(true);
    expect(basename(output).length).toBeLessThanOrEqual(255);
    expect(basename(output)).toMatch(
      /-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    );
  },
);

windowsTest(
  "fresh SDK output keeps its identity through workbench registration",
  async () => {
    const root = await sharedRoot();
    const repository = join(root, "repository");
    await mkdir(repository);
    await writeFile(join(repository, "source.txt"), "Synthetic repository");
    const output = await runtime.prepareScanRegistrationOutput(
      undefined,
      "repository",
      root,
    );
    const before = await lstat(output, { bigint: true });
    const originalAcl = await descriptor(output);
    const registered = await runtime.runWorkbench(
      {
        python: await runtime.resolvePluginPython(),
        pluginRoot: PLUGIN_ROOT,
        environment: {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
        },
      },
      [
        "register-cli-scan",
        "--repository",
        repository,
        "--scan-dir",
        output,
        "--registration-json-stdin",
      ],
      JSON.stringify({
        recipe: {
          config: {},
          mode: "standard",
          repository,
          target: { kind: "repository", paths: [] },
        },
      }),
    );
    expect(registered["scanDir"]).toBe(await realpath(output));
    const after = await lstat(output, { bigint: true });
    expect([after.dev, after.ino]).toEqual([before.dev, before.ino]);
    expect(originalAcl).toContain(";;;WD)");
    expect(await descriptor(output)).toBe(originalAcl);
  },
);

windowsTest.each(
  [190, 204, 233].flatMap((length) =>
    ["SDK", "workbench"].map((archiver) => [archiver, length] as const),
  ),
)(
  "generated Windows output remains archivable through %s for a %i-character repository name",
  async (archiver, length) => {
    const root = await sharedRoot();
    const output = await runtime.prepareOutputDir(
      undefined,
      "r".repeat(length),
      root,
    );
    await writeFile(
      join(output, "retained.txt"),
      "Synthetic retained scan data",
    );
    const original = await descriptor(output);
    const archive =
      archiver === "SDK"
        ? await archiveSdkOutput(output, root)
        : await archiveWorkbenchOutput(output, root);
    expect(basename(archive).length).toBeLessThanOrEqual(255);
    expect(await readFile(join(archive, "retained.txt"), "utf8")).toBe(
      "Synthetic retained scan data",
    );
    expect(await descriptor(archive)).toBe(original);
  },
);

windowsTest("existing Windows scan ACLs are preserved", async () => {
  const root = await temporaryDirectory();
  const output = join(root, "scan");
  await mkdir(output);
  // Built-in Users exists on every Windows host; only this fixture gets the grant.
  await icacls(
    output,
    "/grant",
    "*S-1-5-32-545:(AD)",
    "*S-1-5-32-545:(OI)(CI)(IO)M",
  );
  const before = await descriptor(output);
  const permissions = await accessRules(output);
  expect(before).toContain(";;;BU)");
  expect(await runtime.prepareOutputDir(output, "fixture")).toBe(
    await realpath(output),
  );
  expect(await descriptor(output)).toBe(before);
  await cp(example, output, { recursive: true });
  expect(
    await runtime.prepareScanRegistrationOutput(
      output,
      "fixture",
      root,
      undefined,
      true,
    ),
  ).toBe(await realpath(output));
  await loadContract(output, { pluginRoot: PLUGIN_ROOT });
  expect(await descriptor(output)).toBe(before);
  const archive = await archiveWorkbenchOutput(output, root);
  expect(await descriptor(archive)).toBe(before);
  const sibling = join(root, "fresh");
  await mkdir(sibling);
  const inheritedPermissions = await accessRules(sibling);
  expect(await accessRules(output)).toBe(inheritedPermissions);
  await icacls(root, "/grant", "*S-1-1-0:(OI)(CI)R");
  for (const path of [archive, output]) {
    expect(await descriptor(path)).toContain(";;;WD)");
  }
  await icacls(root, "/remove:g", "*S-1-1-0");
  expect(await accessRules(archive)).toBe(permissions);
  expect(await accessRules(output)).toBe(inheritedPermissions);
});

windowsTest(
  "existing Windows multiscan campaign ACLs are preserved",
  async () => {
    const root = await temporaryDirectory();
    const output = join(root, "campaign");
    await mkdir(output);
    await icacls(
      output,
      "/grant",
      "*S-1-5-32-545:(AD)",
      "*S-1-5-32-545:(OI)(CI)(IO)M",
    );
    const permissions = await accessRules(output);
    await createMultiscanCampaign(output);
    expect(await accessRules(output)).toBe(permissions);
  },
);

windowsTest(
  "resumes a campaign whose retained artifacts keep it nonempty",
  async () => {
    const { paths } = await repositoryFixture("retained-campaign-source");
    const configured = options(paths, client(completeRun), { maxAttempts: 1 });
    await expect(runMultiscan(configured)).resolves.toMatchObject({
      completed: 1,
    });
    await icacls(paths.output, "/grant", "*S-1-1-0:(WA)");
    const before = await descriptor(paths.output);
    await expect(runMultiscan(configured)).resolves.toMatchObject({
      skipped: 1,
      failed: 0,
    });
    expect(await descriptor(paths.output)).toBe(before);
  },
);

windowsTest(
  "archiving Windows output preserves old ACLs and inherits permissions for the replacement",
  async () => {
    const root = await sharedRoot();
    const output = join(root, "scan");
    await mkdir(output);
    await writeFile(join(output, "retained.txt"), "Synthetic retained data");
    const original = await descriptor(output);
    const archive = await archiveSdkOutput(output, root);
    expect(await descriptor(archive)).toBe(original);
    expect(await readFile(join(archive, "retained.txt"), "utf8")).toBe(
      "Synthetic retained data",
    );
    expect(await descriptor(output)).toContain(";;;WD)");
  },
);

windowsTest(
  "new Windows output creation accepts parent aliases and leaves rejected locations absent",
  async () => {
    const root = await temporaryDirectory();
    const destination = join(root, "destination");
    const alias = join(root, "alias");
    await mkdir(destination);
    await symlink(destination, alias, "junction");
    const prepared = await runtime.prepareOutputDir(
      join(alias, "scan"),
      "fixture",
    );
    expect(prepared).toBe(await realpath(join(destination, "scan")));
    const rejected = join(alias, "rejected");
    const failure = new Error("Synthetic rejected location");
    await expect(
      runtime.prepareOutputDir(rejected, "fixture", root, () => {
        throw failure;
      }),
    ).rejects.toBe(failure);
    await expect(lstat(rejected)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

windowsTest(
  "HackerOne export keeps its private ACL in a shared-readable parent",
  async () => {
    const root = await sharedRoot();
    const before = await descriptor(root);
    const output = join(root, "reports.json");
    await exportHackerOneReports({
      programId: "11",
      reportIds: "7101",
      output,
      environment: {
        HACKERONE_API_USERNAME: "example",
        HACKERONE_API_TOKEN: "synthetic",
      },
      fetch: async () =>
        Response.json({
          data: {
            id: "7101",
            type: "report",
            attributes: { title: "Example title", state: "triaged" },
            relationships: { program: { data: { id: "11", type: "program" } } },
          },
        }),
    });
    expect(await descriptor(output)).not.toContain(";;;WD)");
    expect(await descriptor(root)).toBe(before);
  },
);
