import { spawnSync } from "node:child_process";
import { appendFile, cp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const python = useTestPython();
const { temporaryDirectory, cleanup } =
  createApiTestFixtures("contract-receipts-");
afterEach(cleanup);

async function example(name: string) {
  const dir = join(await temporaryDirectory(), "scan-λ");
  await cp(join(PLUGIN_ROOT, "examples", name), dir, { recursive: true });
  const path = join(dir, "scan-manifest.json");
  const original = await readFile(path, "utf8");
  function compare(status = 2, structured = true) {
    const args = ["--scan-dir", dir, ...(structured ? ["--json-errors"] : [])];
    const ref = spawnSync(
      python()!,
      [
        "-I",
        "-B",
        join(PLUGIN_ROOT, "scripts/validate_scan_contract.py"),
        ...args,
      ],
      { encoding: "utf8" },
    );
    const actual = spawnSync(
      Bun.which("node")!,
      [join(PLUGIN_ROOT, "mcp/helpers.mjs"), "validate-scan-contract", ...args],
      { encoding: "utf8" },
    );
    expect(ref.status, ref.stderr).toBe(status);
    expect(actual.status, actual.stderr).toBe(status);
    expect(actual.stdout.trimEnd()).toBe(ref.stdout.trimEnd());
    if (status)
      expect(actual.stderr).toStartWith("scan contract validation failed:");
    else expect(actual.stderr).toBe("");
  }
  const edit = (changes: Record<string, unknown>) => {
    const value = JSON.parse(original);
    Object.assign(value.scan, changes);
    return writeFile(path, JSON.stringify(value));
  };
  return { compare, dir, edit, original, path };
}

test("standalone validation preserves terminal receipts and legacy artifact failures", async () => {
  const { dir, compare, original, path, edit } = await example(
    "legacy-completed-scan",
  );
  compare(0, false);
  expect(await readFile(path, "utf8")).toBe(original);
  const file = join(dir, "findings.json");
  await appendFile(file, "\n");
  compare();
  await writeFile(file, "{}");
  compare();
  await writeFile(file, "{");
  compare();
  await rm(file);
  compare();
  await edit({
    artifacts: JSON.parse(original).scan.artifacts.filter(
      (entry: { path: string }) => entry.path !== "findings.json",
    ),
  });
  compare();
}, 120000);

test("inline validation preserves completion fields and omits private paths from rejection stdout", async () => {
  const { dir, compare, original, path, edit } =
    await example("completed-scan");
  compare(0);
  for (const field of ["completedAt", "status", "mode", "review"]) {
    await edit({ [field]: undefined });
    compare();
  }
  for (const field of [
    "producer",
    "target",
    "scope",
    "findingsRef",
    "coverageRef",
  ]) {
    await edit({ [field]: null });
    compare();
  }
  await edit({ target: [] });
  compare();
  await edit({ status: [] });
  compare();
  const scan = JSON.parse(original).scan;
  await edit({
    artifacts: [
      ...scan.artifacts,
      {
        path: "artifacts/private.txt",
        sha256: "0".repeat(64),
        mediaType: "text/plain",
      },
    ],
  });
  compare();
  await edit({ target: { ...scan.target, kind: "unknown" } });
  compare();
  await writeFile(path, original);
  await rm(join(dir, "report.md"));
  compare(2, false);
  compare();
}, 120000);

test("the installed launcher validates a scan without Python", () => {
  const args = [
    "--helper",
    "validate-scan-contract",
    "--scan-dir",
    "examples/completed-scan",
    "--json-errors",
  ];
  const windows = process.platform === "win32";
  const result = spawnSync(
    windows
      ? process.env["ComSpec"] || "cmd.exe"
      : "./scripts/launch_codex_security_mcp",
    windows
      ? ["/d", "/c", "scripts\\launch_codex_security_mcp.cmd", ...args]
      : args,
    {
      cwd: PLUGIN_ROOT,
      encoding: "utf8",
      env: {
        ...process.env,
        CODEX_MCP_NODE_PATH: Bun.which("node")!,
        PYTHON: join(PLUGIN_ROOT, "unavailable"),
      },
    },
  );
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout).status).toBe("valid");
}, 30000);
