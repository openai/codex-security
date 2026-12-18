#!/usr/bin/env node
import { realpathSync, statSync } from "node:fs";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { delimiter, dirname, join, resolve } from "node:path";
import { brotliCompressSync, constants as zlibConstants } from "node:zlib";
import { execFileSync, execSync } from "node:child_process";
import { build } from "esbuild";
import { buildKanban } from "./build_kanban.mjs";

const root = resolve(import.meta.dirname, "..");

async function runAppBuild() {
  const options = { cwd: root, stdio: "inherit" };
  const binDirectory = join("node_modules", ".bin");
  if (process.platform !== "win32" || join(root, binDirectory).length < 260) {
    execFileSync(process.execPath, ["--run", "build"], options);
    return;
  }
  if (process.versions.bun) {
    // Bun reserves `build` for its bundler unless `run` is explicit.
    execFileSync(process.execPath, ["run", "build"], options);
    return;
  }

  // Node's Windows task runner can skip a long package.json or .bin directory
  // and select an ancestor's script or compiler.
  const manifest = join(root, "package.json");
  const { scripts } = JSON.parse(await readFile(manifest, "utf8"));
  const bins = [];
  for (let dir = root; dir !== dirname(dir); dir = dirname(dir)) {
    const bin = join(dir, binDirectory);
    if (statSync(bin, { throwIfNoEntry: false })?.isDirectory()) bins.push(bin);
  }
  const env = { ...process.env };
  const pathKey = Object.keys(env).find((key) => key.toLowerCase() === "path");
  if (pathKey !== undefined)
    env[pathKey] = [...bins, env[pathKey]].join(delimiter);
  execSync(scripts.build, {
    ...options,
    env: {
      ...env,
      NODE_RUN_SCRIPT_NAME: "build",
      NODE_RUN_PACKAGE_JSON_PATH: manifest,
    },
  });
}

export async function buildMcpApp({ output }) {
  const mcpDir = resolve(output);
  await runAppBuild();
  await rm(mcpDir, { recursive: true, force: true });
  await mkdir(mcpDir, { recursive: true });
  // A standalone plugin can live on a UNC share. End Node's package lookup
  // here before it probes for package.json above the share root.
  await writeFile(join(mcpDir, "package.json"), '{"private":true}\n');

  // A plugin-only install can build the MCP server independently. Include the
  // optional provider when the SDK and its dependencies are installed.
  const sdk = resolve(root, "../../../sdk/typescript");
  const validation = join(sdk, "src/plugin-validation.ts");
  const alias =
    statSync(validation, { throwIfNoEntry: false })?.isFile() &&
    statSync(join(sdk, "node_modules"), {
      throwIfNoEntry: false,
    })?.isDirectory()
      ? {
          "#validation-runtime": validation,
          "#dependency-runtime": join(sdk, "src/native-dependency-review.ts"),
        }
      : {};

  await writeRuntime("server", "main.ts");
  await writeRuntime("helpers", "helpers-main.ts");
  await writeRuntime("collect-checkmarx", "src/helpers/checkmarx/collect.ts");
  await buildKanban(mcpDir);
  await copyFile(
    join(root, "node_modules/@babel/parser/LICENSE"),
    join(mcpDir, "babel-parser-LICENSE.txt"),
  );
  // The standalone collector bundles both parsers and their dependencies.
  // saxes 6.0.0 omits its ISC license from npm, so keep the upstream copy.
  const require = createRequire(join(root, "package.json"));
  const licenses = {
    saxes: join(root, "scripts/SAXES-LICENSE"),
    xmlchars: createRequire(require.resolve("saxes")).resolve(
      "xmlchars/LICENSE",
    ),
    yauzl: require.resolve("yauzl/LICENSE"),
    pend: createRequire(require.resolve("yauzl")).resolve("pend/LICENSE"),
  };
  const notices = [];
  for (const [name, file] of Object.entries(licenses))
    notices.push(`${name}\n\n${await readFile(file, "utf8")}`);
  await writeFile(
    join(mcpDir, "collect-checkmarx-LICENSE.txt"),
    notices.join("\n"),
  );
  await build({
    bundle: true,
    entryPoints: [
      join(root, "src/session-decompression.ts"),
      join(root, "src/deep-scan/permission-profile-preflight.ts"),
    ],
    entryNames: "[name]",
    format: "esm",
    outdir: mcpDir,
    outExtension: { ".js": ".mjs" },
    platform: "node",
    target: "node20",
  });
  await copyFile(
    join(root, "node_modules/fzstd/LICENSE"),
    join(mcpDir, "fzstd-LICENSE.txt"),
  );

  async function writeRuntime(name, entryPoint) {
    const bundle = join(mcpDir, name + ".bundle.cjs");
    const result = await build({
      alias,
      bundle: true,
      define: { "import.meta.url": "__filename" },
      entryPoints: [join(root, entryPoint)],
      external: ["fsevents"],
      format: "cjs",
      logLevel: "info",
      logOverride: { "empty-import-meta": "silent" },
      outfile: bundle,
      platform: "node",
      target: "node20",
      write: false,
    });
    const runtime = brotliCompressSync(result.outputFiles[0].contents, {
      params: { [zlibConstants.BROTLI_PARAM_QUALITY]: 10 },
    });
    const payload = name + ".mjs.br";
    await writeFile(join(mcpDir, payload), runtime);
    await writeFile(join(mcpDir, name + ".mjs"), loader(payload), "utf8");
  }
}

function isMain() {
  if (
    process.execArgv.some(
      (argument) =>
        /^(?:--(?:eval|print)(?:=|$)|-(?:e|p|pe)$)/u.test(argument) ||
        (process.versions["bun"] !== undefined && /^-[ep]/u.test(argument)),
    )
  )
    return false;
  try {
    return (
      process.argv[1] !== undefined &&
      process.argv[1] !== "-" &&
      realpathSync(process.argv[1]) === realpathSync(new URL(import.meta.url))
    );
  } catch {
    return false;
  }
}

if (isMain()) {
  const args = process.argv.slice(2);
  if (args[0] !== "--output" || args.length !== 2) {
    console.error("Usage: node scripts/build_mcp_app.mjs --output <directory>");
    process.exitCode = 1;
  } else {
    buildMcpApp({ output: args[1] }).catch((error) => {
      console.error(error instanceof Error ? error.message : error);
      process.exitCode = 1;
    });
  }
}

function loader(payload) {
  return `import { readFile } from "node:fs/promises";
import { dirname } from "node:path";
import Module from "node:module";
import { fileURLToPath } from "node:url";
import { brotliDecompressSync } from "node:zlib";

const compressedRuntime = await readFile(new URL("./${payload}", import.meta.url));
const runtimeSource = brotliDecompressSync(compressedRuntime).toString("utf8");
const loaderPath = fileURLToPath(import.meta.url);
const runtimeModule = new Module(loaderPath);
runtimeModule.filename = loaderPath;
runtimeModule.paths = Module._nodeModulePaths(dirname(loaderPath));
runtimeModule._compile(runtimeSource, loaderPath);
export default runtimeModule.exports;
`;
}
