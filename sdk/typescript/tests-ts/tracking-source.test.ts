import { spawnSync } from "node:child_process";
import {
  appendFile,
  chmod,
  copyFile,
  cp,
  mkdir,
  readFile,
  rename,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { loadContract } from "../src/contract.js";
import type { FindingsDocument } from "../src/models.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  trackingFixture,
  validateTrackingSource,
} from "./support/tracking-fixture.js";
import { readJson, writeJson } from "./support/json.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { windowsHelperFixture } from "./windows-helper-command.js";

const node = Bun.which("node")!;
const { temporaryDirectory, cleanup } =
  createApiTestFixtures("tracking-source-");
afterEach(cleanup);
const fixture = async (count = 1) =>
  trackingFixture(await temporaryDirectory(), count);
type Fixture = Awaited<ReturnType<typeof fixture>>;
const sdk = (f: Fixture, pluginRoot = PLUGIN_ROOT) =>
  loadContract(f.scanDir, { pluginRoot });

function run(
  f: Pick<Fixture, "scanDir" | "root">,
  args: string[] = [],
  pluginRoot = PLUGIN_ROOT,
) {
  return spawnSync(
    node,
    [
      join(pluginRoot, "mcp", "helpers.mjs"),
      "validate-tracking-source",
      f.scanDir,
      ...args,
    ],
    {
      cwd: f.root,
      encoding: "utf8",
      env: { ...process.env, HOME: f.root, USERPROFILE: f.root },
    },
  );
}

function expectIds(result: ReturnType<typeof run>, ids: string[]) {
  expect(result.status, result.stderr).toBe(0);
  expect(result.stderr).toBe("");
  expect(result.stdout).toBe(ids.map((id) => id + "\n").join(""));
}

function expectError(result: ReturnType<typeof run>, detail: string) {
  expect(result.status).toBe(2);
  expect(result.stdout).toBe("");
  expect(result.stderr).toStartWith("tracking source preflight failed:");
  expect(result.stderr).toContain(detail);
  expect(result.stderr).not.toContain("\u001b");
}

test("tracking lists findings in source order through a home-relative path and leaves the scan intact", async () => {
  const f = await fixture(25);
  const paths = [
    "scan-manifest.json",
    "findings.json",
    "coverage.json",
    "report.md",
  ];
  const snapshot = () =>
    Promise.all(paths.map((name) => readFile(join(f.scanDir, name))));
  const before = await snapshot();
  const result = run({ ...f, scanDir: join("~", basename(f.scanDir)) });
  expectIds(
    result,
    f.findings.findings.map((row) => row.findingId),
  );
  expect(await snapshot()).toEqual(before);
  expectIds(run(await fixture(0)), []);
});

test("tracking selects by ID or primary fingerprint and refuses conflicting or missing selectors", async () => {
  const f = await fixture(3);
  const selected = f.findings.findings[1]!;
  const byId = ["--finding-id", selected.findingId];
  const byFingerprint = ["--fingerprint", selected.fingerprints.primary];
  expectIds(run(f, byId), [selected.findingId]);
  expectIds(run(f, byFingerprint), [selected.findingId]);
  expectError(run(f, [...byId, ...byFingerprint]), "use only one of");
  expectError(
    run(f, ["--fingerprint", "missing"]),
    "did not resolve exactly one finding",
  );
  expect(
    await validateTrackingSource(f.scanDir, { findingId: selected.findingId }),
  ).toEqual([selected]);
});

test("selection validates every finding before emitting a match", async () => {
  const f = await fixture(2);
  const selected = f.findings.findings[0]!;
  const other = f.findings.findings[1]!;
  const select = () =>
    validateTrackingSource(f.scanDir, { findingId: selected.findingId });
  const level = other.severity.level;
  Object.assign(other.severity, { level: "unsupported" });
  await f.save();
  await expect(select()).rejects.toThrow("severity");
  other.severity.level = level;
  other.findingId = "csf_" + "0".repeat(24);
  await f.save();
  expectError(run(f, ["--finding-id", selected.findingId]), "identity");
  f.findings.findings[1] = selected;
  await f.save();
  await expect(select()).rejects.toThrow("duplicate");
});

test("tracking requires a report and verifies changed findings bytes before output", async () => {
  const f = await fixture();
  await unlink(join(f.scanDir, "report.md"));
  expect((await sdk(f)).findings).toEqual(f.findings);
  expectError(run(f), "report.md");
  await writeFile(join(f.scanDir, "report.md"), "report");
  await appendFile(join(f.scanDir, "findings.json"), "\n");
  expectError(run(f), "sealed artifact changed");
});

test("tracking admits missing optional writeups and hardening portfolios", async () => {
  const f = await fixture();
  const finding = f.findings.findings[0]!;
  finding.writeup = { reportPath: "findings/missing/missing.md" };
  f.manifest.scan.hardening = { portfolioPath: "hardening/hardening.md" };
  await f.save();
  expect(await validateTrackingSource(f.scanDir)).toEqual([finding]);
  await expect(sdk(f)).rejects.toThrow("writeup.reportPath");
  delete finding.writeup;
  await f.save();
  await expect(sdk(f)).rejects.toThrow("hardening.portfolioPath");
});

test("the tracking reader resolves an aliased scan root and preserves its permissions", async () => {
  const f = await fixture();
  if (process.platform !== "win32") await chmod(f.scanDir, 0o775);
  const alias = join(f.root, "scan alias");
  await symlink(
    f.scanDir,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(
    loadContract(alias, { pluginRoot: PLUGIN_ROOT }),
  ).rejects.toThrow("non-symlink directory");
  expect(await validateTrackingSource(alias)).toEqual(f.findings.findings);
  const parent = join(await temporaryDirectory(), "parent alias");
  await symlink(
    f.root,
    parent,
    process.platform === "win32" ? "junction" : "dir",
  );
  const nested = join(parent, basename(f.scanDir));
  expect(await validateTrackingSource(nested)).toEqual(f.findings.findings);
  expect(
    (await loadContract(nested, { pluginRoot: PLUGIN_ROOT })).findings,
  ).toEqual(f.findings);
  if (process.platform !== "win32")
    expect((await stat(f.scanDir)).mode & 0o777).toBe(0o775);
});

test("tracking escapes filesystem controls and identifies a malformed artifact by its relative name", async () => {
  const f = await fixture();
  expectError(
    run({ ...f, scanDir: join(f.root, "missing-\u001b[2J") }),
    "missing-\\u001b[2J",
  );
  await f.save("sk-test-1234\u001b[2J");
  const result = run(f);
  expectError(result, "preflight failed: findings.json: invalid JSON");
  expect(result.stderr).toContain("sk-test-1234\\u001b[2J");
});

test.each([
  [Buffer.from([0xff]), "findings.json: unreadable JSON document"],
  ["[]", "findings.json: expected a JSON object"],
  [
    '{"extension":1e400}',
    'findings.json["extension"]: non-finite JSON numbers',
  ],
] as const)(
  "document error for %j gives a relative tracking path and an absolute SDK path",
  async (contents, detail) => {
    const f = await fixture();
    await f.save(contents);
    await expect(sdk(f)).rejects.toThrow(join(f.scanDir, detail));
    await expect(validateTrackingSource(f.scanDir)).rejects.toThrow(detail);
    expectError(run(f), "preflight failed: " + detail);
  },
);

test("schema I/O errors preserve their causes and tracking escapes schema diagnostics", async () => {
  const f = await fixture();
  const suffix = process.platform === "win32" ? "" : "\u001b[2J";
  const plugin = join(f.root, "plugin-sk-test-1234" + suffix);
  for (const name of ["mcp", "schemas"])
    await cp(join(PLUGIN_ROOT, name), join(plugin, name), { recursive: true });
  const path = join(plugin, "schemas", "findings.schema.json");
  const escaped = path.replaceAll("\u001b", "\\u001b");
  await writeFile(path, "sk-test-5678\u001b[2J");
  const malformed = run(f, [], plugin);
  expectError(malformed, escaped + ": invalid JSON");
  expect(malformed.stderr).toContain("sk-test-5678\\u001b[2J");

  await unlink(path);
  await mkdir(path);
  const error = {
    cause: {
      message: path + ": unreadable JSON document.",
      cause: { code: "EISDIR" },
    },
  };
  await expect(sdk(f, plugin)).rejects.toMatchObject(error);
  await expect(
    validateTrackingSource(f.scanDir, { pluginRoot: plugin }),
  ).rejects.toMatchObject(error);
  expectError(run(f, [], plugin), escaped + ": unreadable JSON document.");
});

test.skipIf(process.platform !== "win32")(
  "the tracking command preserves literal paths and the selected finding",
  async () => {
    const f = await fixture(2);
    const scanDir = join(f.root, "scan %USERNAME% !EXPAND! 雪's");
    await rename(f.scanDir, scanDir);
    const launcher = windowsHelperFixture(f.root, {
      PYTHON: join(f.root, "unavailable"),
      NODE_PATH: "",
    });
    await cp(join(PLUGIN_ROOT, "schemas"), join(launcher.plugin, "schemas"), {
      recursive: true,
    });
    const findings = f.findings.findings;
    const selected = findings[1]!;
    for (const powershell of launcher.powershells) {
      for (const [selection, value] of [
        ["all", ""],
        ["finding-id", selected.findingId],
        ["fingerprint", selected.fingerprints.primary],
      ] as const) {
        const result = await launcher.run(powershell, "tracking-source", {
          "<plugin-root>": launcher.plugin,
          "<user-supplied-scan-dir>": scanDir,
          "<selection>": selection,
          "<id_or_fingerprint>": value,
        });
        expect(result.status, result.diagnostics).toBe(0);
        expect(result.stdout.trim().split(/\r?\n/u)).toEqual(
          selection === "all"
            ? findings.map((row) => row.findingId)
            : [selected.findingId],
        );
      }
    }
  },
);

test.skipIf(process.platform === "win32")(
  "a copied launcher preserves POSIX scan directory bytes and uses its own schemas without Python",
  async () => {
    const f = await fixture();
    // APFS requires UTF-8 names; Linux permits undecodable path bytes.
    const suffix =
      process.platform === "darwin" ? Buffer.from("é") : Buffer.from([0xff]);
    const destination = Buffer.concat([Buffer.from(f.root + "/scan-"), suffix]);
    await rename(f.scanDir, destination);
    const shellSuffix = Array.from(
      suffix,
      (byte) => `\\${byte.toString(8).padStart(3, "0")}`,
    ).join("");
    const plugin = join(f.root, "copied plugin");
    for (const name of ["schemas", "mcp"])
      await cp(join(PLUGIN_ROOT, name), join(plugin, name), {
        recursive: true,
      });
    const name = "scripts/launch_codex_security_mcp";
    await mkdir(join(plugin, "scripts"));
    await copyFile(join(PLUGIN_ROOT, name), join(plugin, name));
    const launch = () =>
      spawnSync(
        "/bin/sh",
        [
          "-c",
          `exec "$1" --helper validate-tracking-source "$2/scan-$(printf '${shellSuffix}')"`,
          "sh",
          join(plugin, name),
          f.root,
        ],
        {
          cwd: f.root,
          env: {
            ...process.env,
            PATH: "",
            PYTHON: join(f.root, "unavailable"),
            NODE_PATH: "",
            CODEX_MCP_NODE_PATH: node,
          },
          encoding: "utf8",
        },
      );
    expectIds(launch(), [f.findings.findings[0]!.findingId]);
    await writeJson(join(plugin, "schemas", "findings.schema.json"), {
      maxProperties: 0,
    });
    expectError(launch(), "maxProperties");
  },
);

test("tracks a completed scan without coverage.json and validates the derived coverage", async () => {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scanDir, {
    recursive: true,
  });
  if (process.platform !== "win32") await chmod(scanDir, 0o700);
  const findings = await readJson<FindingsDocument>(
    join(scanDir, "findings.json"),
  );
  const result = run({ root, scanDir });
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout).toBe(
    findings.findings.map(({ findingId }) => findingId + "\n").join(""),
  );

  const pluginRoot = join(root, "selected plugin");
  await cp(join(PLUGIN_ROOT, "schemas"), join(pluginRoot, "schemas"), {
    recursive: true,
  });
  const schemaPath = join(pluginRoot, "schemas", "coverage.schema.json");
  const schema = await readJson<Record<string, unknown>>(schemaPath);
  schema["maxProperties"] = 0;
  await writeJson(schemaPath, schema);
  await expect(validateTrackingSource(scanDir, { pluginRoot })).rejects.toThrow(
    /coverage.json.*maxProperties/u,
  );
  const contract = await loadContract(scanDir, { pluginRoot });
  expect(contract.findings).toEqual(findings);
  expect(contract.mode).toBe("repository");
  expect(contract.review).toEqual({ excludedPaths: [] });
});
