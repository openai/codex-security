import * as fs from "node:fs";
import { EOL } from "node:os";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { prepareExplorer } from "./explorer-model";
import {
  filesystemErrorMessage,
  fsPath,
  isMissingPathError,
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
    decodeUtf8(readFile(join(assets, name))).replace(/\r\n?|\n/g, EOL);
  const inputs = new Map([
    ["model.json", embed(model)],
    ["assessment.json", embed(JSON.stringify(assessment))],
  ]);
  return asset("explorer.html").replace(
    /\/\* embed ([a-z0-9-]+\.[a-z]+) \*\//g,
    (_, filename) => inputs.get(filename) ?? asset(filename),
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
  const info = fs.lstatSync(fsPath(path), { throwIfNoEntry: false });
  if (!info && output) return;
  if (!info?.isFile())
    throw new Error(`Expected regular file without symbolic links: ${path}`);
  if (output && info.nlink !== 1)
    throw new Error(`Output must not have hard links: ${path}`);
}

function build(assets: string, inputs: [string, string], output: string) {
  const { O_RDONLY, O_WRONLY, O_CREAT, O_NONBLOCK } = fs.constants;
  const descriptors: number[] = [];
  function open(path: string, flags: number) {
    const name = normalizePath(path);
    checkPath(name, (flags & O_WRONLY) !== 0);
    const fd = fs.openSync(
      fsPath(name),
      flags | (fs.constants.O_NOFOLLOW ?? 0),
    );
    descriptors.push(fd);
    return fd;
  }
  const identity = (fd: number) => fs.fstatSync(fd, { bigint: true });
  function openCurrent(path: string) {
    try {
      open(path, O_RDONLY | O_NONBLOCK);
    } catch (error) {
      if (!isMissingPathError(error)) throw error;
    }
  }
  try {
    const [model, source] = inputs.map((path) =>
      readFile(open(path, O_RDONLY)),
    );
    const prepared = prepareExplorer(model, source);
    const html = render(assets, prepared.modelJson, prepared.assessment);
    const fd = open(output, O_WRONLY | O_CREAT);
    // Protect the files read and any replacements. Compare handles to follow Windows links.
    inputs.forEach(openCurrent);
    const target = identity(fd);
    for (const other of descriptors) {
      if (other === fd) continue;
      const file = identity(other);
      if (target.dev === file.dev && target.ino === file.ino)
        throw new Error(
          "output must not overwrite the model or assessment input",
        );
    }
    if (!target.isFile() || target.nlink !== 1n)
      throw new Error("Expected regular output without links");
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
