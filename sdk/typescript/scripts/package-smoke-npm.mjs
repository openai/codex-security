import { execFileSync } from "node:child_process";
import { realpath, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, dirname, resolve } from "node:path";

export async function resolveNpm(nodePath = process.execPath) {
  const nodeDirectory = dirname(nodePath);
  const candidates = [
    process.env.npm_execpath,
    resolve(nodeDirectory, "../lib/node_modules/npm/bin/npm-cli.js"),
    resolve(nodeDirectory, "node_modules/npm/bin/npm-cli.js"),
    resolve(nodeDirectory, "../node_modules/npm/bin/npm-cli.js"),
  ];

  for (const candidate of new Set(candidates)) {
    if (
      typeof candidate !== "string" ||
      basename(candidate).toLowerCase() !== "npm-cli.js"
    ) {
      continue;
    }

    try {
      if ((await stat(candidate)).isFile()) {
        return { command: nodePath, args: [candidate] };
      }
    } catch (error) {
      if (error.code !== "ENOENT" && error.code !== "ENOTDIR") throw error;
    }
  }

  if (process.platform === "win32") {
    throw new Error("The Node.js installation does not include the npm CLI.");
  }

  return { command: "npm", args: [] };
}

export async function resolveNpmTar() {
  const node = await realpath(
    globalThis.Bun?.which("node") ?? process.execPath,
  );
  const npm = await resolveNpm(node);
  // A Unix npm on PATH may be a shim for a separate Node installation.
  const cli =
    npm.args[0] ??
    execFileSync(
      npm.command,
      [
        "exec",
        "--offline",
        "--ignore-scripts",
        "--call",
        'printf %s "$npm_execpath"',
      ],
      { cwd: dirname(node), encoding: "utf8", stdio: "pipe" },
    );
  // Pacote extracts npm packages with its own resolved version of tar.
  const pacote = createRequire(await realpath(cli)).resolve("pacote");
  return createRequire(pacote)("tar");
}
