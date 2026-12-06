import * as fs from "node:fs";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { prepareExplorer } from "./explorer-model";
import {
  filesystemErrorMessage,
  fsPath,
  isMissingPathError,
  mkdir,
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
  const asset = (name: string) => decodeUtf8(readFile(join(assets, name)));
  const replacements: Record<string, string> = {
    __MODEL_JSON__: embed(model),
    __ASSESSMENT_JSON__: embed(JSON.stringify(assessment)),
    __CONTROL_EFFECTS_JS__: asset("control-effects.js"),
    __ROUTE_PATHS_JS__: asset("route-paths.js"),
    __SOURCE_ROLES_JS__: asset("source-roles.js"),
    __EXPLORER_CSS__: asset("explorer.css"),
    __SVG_LAYOUT_JS__: asset("svg-layout.js"),
    __EXPLORER_JS__: asset("explorer.js"),
  };
  const tokens = new RegExp(Object.keys(replacements).join("|"), "g");
  return asset("explorer.html").replace(tokens, (token) => replacements[token]);
}

function build(
  pluginDir: string,
  modelPath: string,
  assessmentPath: string,
  output: string,
) {
  const { O_RDONLY, O_WRONLY, O_CREAT, O_NONBLOCK } = fs.constants;
  const descriptors: number[] = [];
  function open(path: string, flags: number) {
    const fd = fs.openSync(fsPath(normalizePath(path)), flags);
    descriptors.push(fd);
    return fd;
  }
  function input(path: string) {
    const fd = open(path, O_RDONLY);
    return { path, fd, bytes: readFile(fd) };
  }
  const identity = (fd: number) => fs.fstatSync(fd, { bigint: true });
  function current(path: string) {
    try {
      return identity(open(path, O_RDONLY | O_NONBLOCK));
    } catch (error) {
      if (!isMissingPathError(error)) throw error;
    }
  }
  try {
    const model = input(modelPath);
    const document = input(assessmentPath);
    const prepared = prepareExplorer(model.bytes, document.bytes);
    const assets = join(pluginDir, "skills/threat-model-visualize/assets");
    const html = render(assets, prepared.modelJson, prepared.assessment);
    mkdir(dirname(output));
    const fd = open(output, O_WRONLY | O_CREAT);
    const target = identity(fd);
    // Descriptors follow Windows links. Protect both the files read and any replacements.
    for (const source of [model, document]) {
      for (const file of [identity(source.fd), current(source.path)]) {
        if (file?.dev === target.dev && file.ino === target.ino)
          throw new Error(
            "output must not overwrite the model or assessment input",
          );
      }
    }
    if (target.isFile()) fs.ftruncateSync(fd, 0);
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
    const { nodeCount, scenarioCount, warnings } = build(
      pluginDir,
      model,
      assessment,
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
