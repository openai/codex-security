import { validatedFileDigests, sha256Text } from "../../src/contract.js";
import { gitText } from "./shell.js";
import { readJson, readJsonLines, writeJson } from "./json.js";
import { reseal } from "./sealed-scan.js";
import { setFindingIdentity } from "./finding-identity.js";
export { reseal };
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, join, posix } from "node:path";
import { zipSync } from "fflate";
import type { ScanResult } from "../../src/result.js";
import type { runMultiscan } from "../../src/multiscan.js";
import { normalizeExcludedPaths, normalizeTarget } from "../../src/targets.js";
import { fakeResult } from "../cli-fixtures.js";
import { createApiTestFixtures } from "./temporary-directories.js";
import { copyCompletedScanFixture, PLUGIN_ROOT } from "../plugin-root.js";

export type MultiscanOptions = Parameters<typeof runMultiscan>[0];
export type SecurityClient = ReturnType<MultiscanOptions["createSecurity"]>;

export function createMultiscanFixtures() {
  const { temporaryDirectory, cleanup } = createApiTestFixtures(
    "codex-security-multiscan-",
  );

  async function fixture() {
    const root = await temporaryDirectory();
    return {
      root,
      input: join(root, "repositories.csv"),
      output: join(root, "results"),
    };
  }

  async function repositoryFixture(name: string, id = name) {
    const paths = await fixture();
    const source = await repository(paths.root, name);
    await writeFile(
      paths.input,
      `id,repository,revision\n${id},${source.path},${source.revision}\n`,
    );
    return { paths, source };
  }

  return { temporaryDirectory, cleanup, fixture, repositoryFixture };
}

export function git(repository: string, ...args: string[]): string {
  return gitText(["-C", repository, ...args], {
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

export async function repository(
  root: string,
  name: string,
  objectFormat = "sha1",
) {
  const path = join(root, name);
  await mkdir(join(path, "src"), { recursive: true });
  await writeFile(
    join(path, "src", "app.ts"),
    `export const name = "${name}";\n`,
  );
  git(path, "init", "-q", `--object-format=${objectFormat}`);
  return { path, revision: commit(path) };
}

export function commit(path: string) {
  git(path, "add", ".");
  git(
    path,
    "-c",
    "user.name=Multiscan Test",
    "-c",
    "user.email=multiscan@example.test",
    "commit",
    "-qm",
    "snapshot",
  );
  return git(path, "rev-parse", "HEAD");
}

type FixtureTask = {
  id: string;
  mode: string;
  revision: string;
  scope?: string;
};

export async function completedScan(
  outputDir: string,
  completeness?: "complete" | "partial" | "unknown",
  paths?: readonly string[],
  exclusions?: readonly string[],
): Promise<ScanResult> {
  await mkdir(outputDir, { recursive: true, mode: 0o700 });
  await chmod(outputDir, 0o700);
  await copyCompletedScanFixture(outputDir);
  await writeFile(join(outputDir, "report.md"), "{}\n");
  const id = basename(dirname(outputDir));
  const task = (
    await readJson<{ tasks: FixtureTask[] }>(
      join(outputDir, "../../../manifest.json"),
    )
  ).tasks.find((row) => row.id === id);
  if (!task) throw new Error("Missing fixture task " + id);
  const manifest = await readJson<ScanResult["manifest"]>(
    join(outputDir, "scan-manifest.json"),
  );
  const coveragePath = join(outputDir, "coverage.json");
  const coverage = JSON.parse(await readFile(coveragePath, "utf8"));
  const result = fakeResult([], completeness);
  const findingsPath = join(outputDir, "findings.json");
  const findings = await readJson<ScanResult["findings"]>(findingsPath);
  const scanId = id + "-" + basename(outputDir);
  manifest.scan.id = coverage.scanId = findings.scanId = scanId;
  for (const finding of findings.findings)
    setFindingIdentity(manifest.scan, finding);
  manifest.scan.target.revision = task.revision;
  manifest.scan.scope.includePaths = coverage.includePaths = paths
    ? [...paths]
    : [posix.normalize(task.scope ?? ".").replace(/\/+$/u, "")];
  manifest.scan.scope.excludePaths = coverage.excludePaths =
    normalizeExcludedPaths(exclusions);
  coverage.mode =
    paths || task.scope
      ? "scoped_path"
      : task.mode === "deep"
        ? "deep_repository"
        : "repository";
  if (completeness !== undefined) coverage.completeness = completeness;
  await writeJson(findingsPath, findings);
  await writeJson(coveragePath, coverage);
  await reseal(outputDir, manifest);
  result.manifest.scan = manifest.scan;
  pinManifest(
    result,
    await readFile(join(outputDir, "scan-manifest.json"), "utf8"),
  );
  Object.assign(result.findings, findings);
  return result;
}

export function pinManifest(result: ScanResult, contents: string) {
  validatedFileDigests.set(
    result.manifest,
    new Map([["scan-manifest.json", sha256Text(contents)]]),
  );
}

export async function customPlugin(
  root: string,
  format: "directory" | "zip",
): Promise<string> {
  const files: Record<string, Uint8Array> = {};
  for (const name of [
    ".codex-plugin/plugin.json",
    "schemas/scan-manifest.schema.json",
    "schemas/findings.schema.json",
    "schemas/coverage.schema.json",
  ]) {
    files[name] = await readFile(join(PLUGIN_ROOT, name));
  }
  const coverage = JSON.parse(
    Buffer.from(files["schemas/coverage.schema.json"]!).toString("utf8"),
  );
  coverage.properties.schemaVersion = { enum: ["1.0", "custom-test"] };
  files["schemas/coverage.schema.json"] = Buffer.from(JSON.stringify(coverage));
  const path = join(root, format === "zip" ? "plugin.zip" : "plugin");
  if (format === "zip") {
    await writeFile(path, zipSync(files));
  } else {
    await mkdir(join(path, ".codex-plugin"), { recursive: true });
    await mkdir(join(path, "schemas"));
    for (const [name, bytes] of Object.entries(files)) {
      await writeFile(join(path, name), bytes);
    }
  }
  return path;
}

export const completeRun: SecurityClient["run"] = async (
  repository,
  scanOptions = {},
) =>
  completedScan(
    scanOptions.outputDir!,
    undefined,
    Array.isArray(scanOptions.target)
      ? (await normalizeTarget(repository, scanOptions.target)).paths
      : undefined,
    scanOptions.excludePaths,
  );

export function client<Run extends SecurityClient["run"]>(
  run: Run,
  close: SecurityClient["close"] = async () => {},
): SecurityClient & { run: Run } {
  return { run, close };
}

export function options(
  paths: { input: string; output: string },
  security: SecurityClient,
  overrides: Partial<MultiscanOptions> = {},
): MultiscanOptions {
  return {
    inputPath: paths.input,
    outputDir: paths.output,
    workers: 1,
    mode: "standard",
    maxAttempts: 2,
    config: {},
    createSecurity: () => security,
    ...overrides,
  };
}

export const results = readJsonLines<Record<string, unknown>>;
