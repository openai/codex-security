// Development bundle: the exact locally built CLI, plugin, Linux dependencies,
// and Node executable. Nothing is published or installed in the scan checkout.
import { execFileSync } from "node:child_process";
import { createHash, hash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { shaFile, writeHostArchive } from "./host-archive.mjs";
import { bundledPluginFiles } from "./plugin-contract.mjs";

const packageRoot = resolve(import.meta.dirname, "..");
if (!process.argv[2])
  throw new Error(
    "Usage: node scripts/build-host-bundle.mjs /absolute/output.tar.gz\n" +
      "Run sha256sum -c output.tar.gz.sha256 from the directory containing both files.",
  );
const output = resolve(process.argv[2]);
if (
  process.platform !== "linux" ||
  process.arch !== "x64" ||
  !process.report.getReport().header.glibcVersionRuntime
)
  throw new Error("Build the hosted bundle on Linux x64 with glibc.");
const run = (command, args, cwd = packageRoot) =>
  execFileSync(command, args, { cwd, stdio: "inherit" });
const staging = await mkdtemp(join(tmpdir(), "codex-security-host-bundle-"));
try {
  run("pnpm", ["pack", "--pack-destination", staging]);
  const archiveName = (await readdir(staging)).find((name) =>
    name.endsWith(".tgz"),
  );
  if (!archiveName) throw new Error("Package build did not create an archive.");
  const archive = join(staging, archiveName);
  const bundle = join(staging, "bundle");
  const cli = join(bundle, "cli");
  await mkdir(join(bundle, "bin"), { recursive: true });
  await mkdir(cli);
  run("tar", ["-xzf", archive, "--strip-components=1", "-C", cli]);
  for (const name of ["pnpm-lock.yaml", "pnpm-workspace.yaml"])
    await cp(join(packageRoot, name), join(cli, name));
  run(
    "pnpm",
    [
      "install",
      "--prod",
      "--frozen-lockfile",
      "--ignore-scripts",
      "--store-dir",
      process.env["PNPM_STORE_DIR"] ??
        join(tmpdir(), "codex-security-pnpm-store"),
    ],
    cli,
  );
  await cp(process.execPath, join(bundle, "bin", "node"));
  const pluginRoot = join(cli, "_bundled_plugin");
  const pluginHash = createHash("sha256");
  for (const path of await bundledPluginFiles(pluginRoot))
    pluginHash.update(`${path}\0${await shaFile(join(pluginRoot, path))}\n`);
  const pluginSha256 = pluginHash.digest("hex");
  const packageSha256 = await shaFile(archive);
  const nodeSha256 = await shaFile(process.execPath);
  const pkg = JSON.parse(await readFile(join(cli, "package.json"), "utf8"));
  const plugin = JSON.parse(
    await readFile(join(pluginRoot, ".codex-plugin", "plugin.json"), "utf8"),
  );
  const identity = {
    version: 1,
    hostProtocolVersion: 2,
    buildId: hash("sha256", `${packageSha256}\0${nodeSha256}\0${pluginSha256}`),
    sourceRevision: execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: packageRoot,
      encoding: "utf8",
    }).trim(),
    cliVersion: pkg.version,
    pluginVersion: plugin.version,
    nodeVersion: process.version.slice(1),
    platform: "linux-x64",
    pluginSha256,
  };
  const digest = await writeHostArchive(bundle, output, identity);
  console.log(JSON.stringify({ bundle: output, sha256: digest, ...identity }));
} finally {
  await rm(staging, { recursive: true, force: true });
}
