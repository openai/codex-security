import {
  execFileSync,
  spawnSync,
  type SpawnSyncOptionsWithStringEncoding,
} from "node:child_process";
import { join } from "node:path";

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
