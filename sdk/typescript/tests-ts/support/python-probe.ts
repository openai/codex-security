import {
  execFileSync,
  spawnSync,
  type SpawnSyncOptionsWithStringEncoding,
} from "node:child_process";
import { join } from "node:path";
import { expect } from "bun:test";
import { PLUGIN_ROOT } from "../plugin-root.js";

export function runPythonJsonProbe(program: string, input: unknown): unknown {
  const python = Bun.which("python3") ?? Bun.which("python") ?? Bun.which("py");
  if (python === null) throw new Error("A Python interpreter is required.");

  const result = runPython(python, [
    "-c",
    program,
    join(PLUGIN_ROOT, "scripts"),
    JSON.stringify(input),
  ]);

  expect(result.exitCode, new TextDecoder().decode(result.stderr)).toBe(0);
  return JSON.parse(new TextDecoder().decode(result.stdout));
}

export function runPython(
  python: string,
  args: string[],
  options: { env?: NodeJS.ProcessEnv; stdin?: Buffer } = {},
) {
  return Bun.spawnSync([python, "-I", "-B", ...args], {
    ...options,
    stdout: "pipe",
    stderr: "pipe",
  });
}

export function runNodePython(
  python: string,
  args: string[],
  options: Omit<SpawnSyncOptionsWithStringEncoding, "encoding"> = {},
) {
  return spawnSync(python, ["-I", "-B", ...args], {
    encoding: "utf8",
    ...options,
  });
}

export function execNodePython(
  python: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  input?: string,
) {
  return execFileSync(python, ["-I", "-B", ...args], {
    encoding: "utf8",
    env,
    input,
  });
}

export function createPythonVenv(python: string, runtime: string) {
  // Build from the base interpreter and inherit packages like tomli from the parent venv.
  execFileSync(python, [
    "-I",
    "-c",
    [
      "import pathlib, site, subprocess, sys",
      "base = pathlib.Path(sys.base_prefix)",
      "names = ['python.exe'] if sys.platform == 'win32' else [f'bin/python{sys.version_info.major}.{sys.version_info.minor}', 'bin/python3', 'bin/python']",
      "python = next(base / name for name in names if (base / name).is_file())",
      "subprocess.run([str(python), '-I', '-m', 'venv', '--copies', '--without-pip', '--system-site-packages', sys.argv[1]], check=True)",
      "library = next(pathlib.Path(sys.argv[1]).rglob('site-packages'))",
      "(library / 'parent.pth').write_text('\\n'.join(site.getsitepackages()), encoding='utf-8')",
    ].join("\n"),
    runtime,
  ]);
  return join(
    runtime,
    process.platform === "win32" ? "Scripts/python.exe" : "bin/python3",
  );
}
