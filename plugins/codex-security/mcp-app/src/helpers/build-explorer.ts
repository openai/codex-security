import * as fs from "node:fs";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { prepareExplorer } from "./explorer-model";
import {
  filesystemErrorMessage,
  fsPath,
  normalizePath,
  readFile,
} from "./helper-files";
import { decodeUtf8 } from "./utf8";

function embed(json: string): string {
  return json
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026");
}

function render(assets: string, model: string, assessment: string): string {
  const asset = (name: string) =>
    decodeUtf8(readFile(join(assets, name))).replace(/\r\n?/g, "\n");
  const inputs = new Map([
    ["model.json", embed(model)],
    ["assessment.json", embed(JSON.stringify(assessment))],
  ]);
  return asset("explorer.html").replace(
    /\/\* embed ([a-z0-9-]+\.[a-z]+) \*\//g,
    (_, filename: string) => inputs.get(filename) ?? asset(filename),
  );
}

function checkPath(path: string, output: boolean) {
  const parents = [];
  for (let dir = dirname(path); dirname(dir) !== dir; dir = dirname(dir))
    parents.push(dir);
  for (const dir of parents.reverse()) {
    const parent = fsPath(dir);
    const info = fs.lstatSync(parent, { throwIfNoEntry: false });
    if (!info && output) {
      fs.mkdirSync(parent);
      continue;
    }
    // macOS exposes its temporary directories through these system aliases.
    if (
      process.platform === "darwin" &&
      (dir === "/tmp" || dir === "/var") &&
      fs.realpathSync(parent) === "/private" + dir
    )
      continue;
    if (!info?.isDirectory())
      throw new Error(`Expected unlinked directory: ${dir}`);
  }
  const info = fs.lstatSync(fsPath(path), {
    bigint: true,
    throwIfNoEntry: false,
  });
  if (!info && output) return;
  if (!info?.isFile())
    throw new Error(`Expected regular file without symbolic links: ${path}`);
  if (output && info.nlink !== 1n)
    throw new Error(`Output must not have hard links: ${path}`);
  return info;
}

function build(assets: string, inputs: [string, string], output: string) {
  const { O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NONBLOCK, O_NOFOLLOW } =
    fs.constants;
  const same = (a: fs.BigIntStats, b: fs.BigIntStats) =>
    a.dev === b.dev && a.ino === b.ino;
  const identity = (fd: number) => fs.fstatSync(fd, { bigint: true });
  const descriptors: number[] = [];
  function open(path: string, writing: boolean) {
    const expected = checkPath(path, writing);
    const flags = writing
      ? O_WRONLY | (expected ? 0 : O_CREAT | O_EXCL)
      : O_RDONLY;
    const fd = fs.openSync(
      fsPath(path),
      flags | (O_NOFOLLOW ?? 0) | (O_NONBLOCK ?? 0),
    );
    descriptors.push(fd);
    // Compare full identities between paths. On Windows a handle can
    // report a different volume serial width from a path to the same file.
    const named = checkPath(path, false)!;
    const opened = identity(fd);
    if (
      (expected && !same(expected, named)) ||
      named.ino !== opened.ino ||
      (process.platform !== "win32" && named.dev !== opened.dev)
    )
      throw new Error(`File changed during the build: ${path}`);
    return { fd, named, opened };
  }
  try {
    const sources = inputs
      .map(normalizePath)
      .map((path) => ({ path, ...open(path, false) }));
    const [model, source] = sources.map(({ fd }) => readFile(fd));
    const prepared = prepareExplorer(model, source);
    const html = render(assets, prepared.modelJson, prepared.assessment);
    const { fd, named, opened } = open(output, true);
    // Protect both the inputs read and the files currently at those paths.
    for (const source of sources) {
      if (
        same(opened, source.opened) ||
        same(named, checkPath(source.path, false)!)
      )
        throw new Error(
          "output must not overwrite the model or assessment input",
        );
    }
    const current = checkPath(output, false)!;
    if (!same(named, current) || current.nlink !== 1n)
      throw new Error(`Output changed during the build: ${output}`);
    fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, html);
    return prepared;
  } finally {
    for (const fd of descriptors) fs.closeSync(fd);
  }
}

export function buildExplorerCommand(
  args: string[],
  pluginDir: string,
): number {
  const usage =
    "usage: launch_codex_security_mcp[.cmd] --helper build-explorer <model.json> --assessment <threat-model.md> --output <explorer.html>";
  try {
    const { values, positionals } = parseArgs({
      args,
      allowPositionals: true,
      options: {
        assessment: { type: "string" },
        output: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
    const { assessment, output, help } = values;
    const [model, ...extra] = positionals;
    if (help) {
      console.log(usage);
      return 0;
    }
    if (model == null || extra.length || assessment == null || output == null)
      throw new Error(usage);
    const destination = normalizePath(output);
    const assets = join(pluginDir, "skills/threat-model-visualize/assets");
    const { nodeCount, scenarioCount, warnings } = build(
      assets,
      [model, assessment],
      destination,
    );
    console.log(
      `Built ${destination} (${nodeCount} nodes, ${scenarioCount} scenarios)`,
    );
    for (const warning of warnings)
      console.log(`Connector warning: ${warning}`);
    return 0;
  } catch (error) {
    console.error("Build error: " + filesystemErrorMessage(error));
    return 2;
  }
}
