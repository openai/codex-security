import { writeFileSync } from "node:fs";
import { manifestIsSealed } from "../scan-finalization";
import { fsPath, loadScopes, readFile } from "./helper-files";
import { object, parseJson, stringifyJson } from "./json";
import { decodeUtf8 } from "./utf8";
import {
  argumentsFor,
  print,
  reportCommandError,
  worklistPath,
} from "./command";

const read = (path: string) => parseJson(decodeUtf8(readFile(path)));

export function bindRepoScopesCommand(
  args: string[],
  posixHome = process.env.HOME,
): number {
  const required = ["scopes-file", "manifest"];
  const usage =
    "usage: launch_codex_security_mcp[.cmd] --helper bind-repo-scopes [-h] --scopes-file PATH --manifest PATH";
  try {
    const values = argumentsFor(args, required);
    if (!values) {
      print(
        `${usage}\n\nCopy SDK scoped-path targets into the unsealed manifest.\n\noptions:\n  -h, --help  show this help message and exit\n${required.map((name) => `  --${name} PATH`).join("\n")}`,
      );
      return 0;
    }
    const scopesPath = worklistPath(values["scopes-file"]!, posixHome);
    let scopes: unknown;
    try {
      scopes = read(scopesPath);
    } catch {
      throw new Error(`Unable to read scopes file: ${scopesPath}`);
    }
    if (
      !Array.isArray(scopes) ||
      scopes.length === 0 ||
      scopes.some((scope: unknown) => typeof scope !== "string" || !scope)
    )
      throw new Error(
        `Scopes file must contain a non-empty JSON string array: ${scopesPath}`,
      );
    const manifestPath = worklistPath(values.manifest!, posixHome);
    let manifest: unknown;
    try {
      manifest = read(manifestPath);
      if (
        !object(manifest) ||
        !object(manifest.scan) ||
        !object(manifest.scan.scope)
      )
        throw new Error("expected JSON objects");
    } catch {
      throw new Error("Unable to bind requested scopes into the scan contract");
    }
    if (manifestIsSealed(manifest.scan))
      throw new Error(
        "Cannot bind requested scopes to a sealed scan manifest.",
      );
    manifest.scan.scope.includePaths = scopes;
    writeFileSync(fsPath(manifestPath), stringifyJson(manifest) + "\n");
    print(`Bound ${scopes.length} requested scopes into the scan contract`);
    return 0;
  } catch (error) {
    return reportCommandError(error, "bind-repo-scopes", usage);
  }
}
