import assert from "node:assert/strict";
import {
  chmod,
  mkdir,
  mkdtemp,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import os, { tmpdir } from "node:os";
import path from "node:path";
import { mock } from "node:test";
import {
  isUsablePythonExecutable,
  missingPythonHelperMessage,
  resolvePythonCommand,
  runPythonWithInput,
} from "../src/python_command.ts";

const windowsHome = "C:\\Users\\fixture";
const windowsRoot = String.raw`C:\Users\fixture\.cache\codex-runtimes\codex-primary-runtime\dependencies\python`;
const windowsCandidates = [
  "python.exe",
  "python\\python.exe",
  "bin\\python.exe",
].map((name) => path.win32.join(windowsRoot, name));
for (const [index, expected] of windowsCandidates.entries()) {
  const installed = windowsCandidates.slice(index);
  assert.equal(
    await resolvePythonCommand({
      cacheDirectory: "",
      configuredPython: "",
      homeDirectory: windowsHome,
      isUsableExecutable: async (path) => installed.includes(path),
      platform: "win32",
    }),
    expected,
  );
}
assert.equal(
  await resolvePythonCommand({
    cacheDirectory: "",
    configuredPython: "",
    homeDirectory: windowsHome,
    isUsableExecutable: async () => false,
    platform: "win32",
  }),
  "python",
);

const unixHome = "/home/fixture";
const missingHome = mock.method(os, "homedir", () => {
  throw Object.assign(new Error("No home directory for this UID"), {
    code: "ERR_SYSTEM_ERROR",
    info: { code: "ENOENT" },
  });
});
try {
  syncBuiltinESMExports();
  assert.equal(
    await resolvePythonCommand({
      configuredPython: "",
      cacheDirectory: "",
      platform: "linux",
    }),
    "python3",
  );
} finally {
  missingHome.mock.restore();
  syncBuiltinESMExports();
}

const bin =
  "/home/fixture/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin";
for (const installed of [
  [bin + "/python3", bin + "/python"],
  [bin + "/python"],
  [],
]) {
  const command = await resolvePythonCommand({
    cacheDirectory: "",
    configuredPython: "",
    homeDirectory: unixHome,
    isUsableExecutable: async (path) => installed.includes(path),
    platform: "linux",
  });
  assert.equal(command, installed[0] ?? "python3");
}

const previousCache = process.env.XDG_CACHE_HOME;
try {
  process.env.XDG_CACHE_HOME = String.raw`D:\Custom Cache`;
  const options = {
    configuredPython: "",
    isUsableExecutable: async () => true,
  };
  assert.equal(
    await resolvePythonCommand({ ...options, platform: "win32" }),
    String.raw`D:\Custom Cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe`,
  );
  assert.equal(
    await resolvePythonCommand({
      ...options,
      platform: "darwin",
      cacheDirectory: "/custom",
    }),
    "/custom/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3",
  );
} finally {
  if (previousCache === undefined) delete process.env.XDG_CACHE_HOME;
  else process.env.XDG_CACHE_HOME = previousCache;
}

const executableFixtureRoot = await mkdtemp(
  path.join(tmpdir(), "codex-security-python-command-"),
);
const python =
  process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const previousPython = process.env.PYTHON;
const previousResolvedPython = process.env.CODEX_SECURITY_PYTHON_COMMAND;
try {
  const directoryCandidate = path.join(executableFixtureRoot, "directory");
  const fileCandidate = path.join(executableFixtureRoot, "python3");
  await mkdir(directoryCandidate);
  await writeFile(fileCandidate, "#!/bin/sh\n", { mode: 0o644 });
  assert.equal(
    await isUsablePythonExecutable(directoryCandidate, "linux"),
    false,
  );
  const resolvedPython =
    process.platform === "win32" ? process.execPath : `${fileCandidate} `;
  if (process.platform !== "win32") {
    await symlink(process.execPath, resolvedPython);
    assert.equal(
      await resolvePythonCommand({ configuredPython: resolvedPython }),
      resolvedPython,
    );
    assert.equal(
      await resolvePythonCommand({
        configuredPython: "./python3 ",
        workingDirectory: executableFixtureRoot,
      }),
      "./python3 ",
    );
    const paddedAbsolute = ` ${fileCandidate} `;
    const shadow = path.join(executableFixtureRoot, paddedAbsolute);
    await mkdir(path.dirname(shadow), { recursive: true });
    await symlink(process.execPath, shadow);
    assert.equal(
      await resolvePythonCommand({
        configuredPython: paddedAbsolute,
        workingDirectory: executableFixtureRoot,
      }),
      fileCandidate,
    );
    const trusted = path.join(executableFixtureRoot, "tools");
    await mkdir(trusted);
    await writeFile(
      path.join(trusted, "python3"),
      "#!/bin/sh\n/bin/cat >/dev/null\nprintf trusted",
      {
        mode: 0o700,
      },
    );
    const previousPath = process.env.PATH;
    try {
      const checkout = path.join(executableFixtureRoot, "source");
      const targetPath = path.join(checkout, "package");
      const alias = path.join(executableFixtureRoot, "alias");
      await mkdir(targetPath, { recursive: true });
      await mkdir(path.join(checkout, ".git"));
      await mkdir(alias);
      await writeFile(path.join(checkout, "python3"), "#!/bin/sh\nexit 82\n", {
        mode: 0o700,
      });
      await symlink(
        path.join(checkout, "python3"),
        path.join(alias, "python3"),
      );
      process.env.PATH = [alias, checkout, trusted].join(path.delimiter);
      for (const configuredPython of ["", "python3 "]) {
        const implicit = await resolvePythonCommand({
          targetPath,
          configuredPython,
          cacheDirectory: executableFixtureRoot,
        });
        assert.equal(
          await runPythonWithInput(implicit, [], "", "fixture"),
          "trusted",
        );
      }
      process.env.PATH = [trusted, executableFixtureRoot].join(path.delimiter);
      const command = await resolvePythonCommand({
        configuredPython: "python3 ",
      });
      assert.equal(
        await runPythonWithInput(command, [], "", "fixture"),
        "trusted",
      );
    } finally {
      if (previousPath === undefined) delete process.env.PATH;
      else process.env.PATH = previousPath;
    }
  }
  process.env.PYTHON = ` ${fileCandidate} `;
  process.env.CODEX_SECURITY_PYTHON_COMMAND = resolvedPython;
  assert.equal(await resolvePythonCommand(), resolvedPython);
  assert.equal(
    await resolvePythonCommand({ configuredPython: "  /custom/python  " }),
    "/custom/python",
  );
  const input = "λ😀\n".repeat(250_000);

  assert.equal(
    await runPythonWithInput(
      python,
      [
        "-I",
        "-c",
        "import sys\nassert sys.dont_write_bytecode\nsys.stdout.buffer.write(sys.stdin.buffer.read())",
      ],
      Buffer.from(input),
      "Fixture helper",
    ),
    input,
  );
  delete process.env.CODEX_SECURITY_PYTHON_COMMAND;
  assert.equal(await resolvePythonCommand(), fileCandidate);
  const diagnostic = "--provider-error EACCES: λ😀\npermission denied";
  await assert.rejects(
    runPythonWithInput(
      python,
      [
        "-c",
        "import sys\nsys.stdin.buffer.read()\nsys.stderr.buffer.write(sys.argv[1].encode('utf-8'))\nsys.exit(2)",
        diagnostic,
      ],
      "",
      "Fixture helper",
    ),
    (error: Error) => error.message === diagnostic,
  );
  await assert.rejects(
    runPythonWithInput(
      python,
      [
        "-c",
        "import sys\nsys.stderr.buffer.write(sys.argv[1].encode('utf-8'))\nsys.exit(1)",
        diagnostic,
      ],
      input,
      "Fixture helper",
    ),
    (error: Error) => error.message === diagnostic,
  );
  await assert.rejects(
    runPythonWithInput(python, ["-c", "pass"], input, "Fixture helper"),
    (error: NodeJS.ErrnoException) => typeof error.code === "string",
  );
  await assert.rejects(
    runPythonWithInput(
      path.join(executableFixtureRoot, "missing"),
      [],
      "",
      "Fixture helper",
    ),
    { code: "ENOENT" },
  );
  if (process.platform !== "win32") {
    await assert.rejects(
      runPythonWithInput(fileCandidate, [], "", "Fixture helper"),
      { code: "EACCES" },
    );
    assert.equal(await isUsablePythonExecutable(fileCandidate, "linux"), false);
    await chmod(fileCandidate, 0o755);
    assert.equal(await isUsablePythonExecutable(fileCandidate, "linux"), true);
    await chmod(fileCandidate, 0o644);
  }
  assert.equal(await isUsablePythonExecutable(fileCandidate, "win32"), true);
} finally {
  if (previousPython === undefined) delete process.env.PYTHON;
  else process.env.PYTHON = previousPython;
  if (previousResolvedPython === undefined)
    delete process.env.CODEX_SECURITY_PYTHON_COMMAND;
  else process.env.CODEX_SECURITY_PYTHON_COMMAND = previousResolvedPython;
  await rm(executableFixtureRoot, { force: true, recursive: true });
}

const pythonCommand = "/selected/python";
assert.equal(
  missingPythonHelperMessage(
    { code: "ENOENT", path: "/different/python" },
    pythonCommand,
  ),
  undefined,
);
