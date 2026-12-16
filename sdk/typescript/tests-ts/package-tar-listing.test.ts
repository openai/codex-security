import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempDisposableSync,
  readFileSync,
  readdirSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { describe, expect, test } from "bun:test";
import packageJson from "../package.json" with { type: "json" };
import {
  archive,
  cleanCompressedPayload,
  gnuLongName,
  paxExtension,
  tarRecord,
} from "./package-tar-fixtures.js";

import {
  assertTarListingSizes,
  regularTarListingLines,
} from "../scripts/package-tar-listing.mjs";
import { packageDistFiles } from "../scripts/package-dist-files.mjs";
import { MAX_EXPANDED_ASSET_BYTES } from "../scripts/package-public-content.mjs";
import { nodeCommand, runCommand } from "./support/shell.js";
// Avoid Bun 1.3.14's stale Windows spawnSync timeout.
// https://github.com/oven-sh/bun/issues/33932
const execFileAsync = promisify(execFile);

function temporaryDirectory(prefix: string) {
  return mkdtempDisposableSync(join(tmpdir(), prefix));
}

const pluginContract = {
  externalOwnedExact: [".codex-plugin/plugin.json"],
  shippedExact: [
    "scripts/dispatch_inventory_tool",
    "scripts/launch_codex_security_mcp",
  ],
};

function packageTar({
  compatibleLayout = false,
  additionalRecords = [],
  overrides = {},
}: {
  compatibleLayout?: boolean;
  additionalRecords?: Buffer[];
  overrides?: Record<string, Buffer>;
} = {}): Buffer {
  const executablePaths = [
    "package/bin/codex-security.mjs",
    "package/_bundled_plugin/scripts/dispatch_inventory_tool",
    "package/_bundled_plugin/scripts/launch_codex_security_mcp",
  ];
  const paths = [
    "package/package.json",
    "package/README.md",
    ...packageJson.files
      .filter((path) => path.startsWith("docs/"))
      .map((path) => `package/${path}`),
    "package/schemas/hosted-scan-v2.fixture.json",
    "package/schemas/project-config.schema.json",
    "package/schemas/external-findings.schema.json",
    "package/schemas/dependency-stack-inputs-v2.schema.json",
    "package/schemas/validation-report.schema.json",
    "package/schemas/exploitability-report.schema.json",
    "package/LICENSE",
    ...executablePaths,
    ...packageDistFiles,
    "package/_bundled_plugin/.codex-plugin/plugin.json",
  ];
  const records = paths.map((path) => {
    if (overrides[path]) return overrides[path];
    const contents =
      path === "package/package.json"
        ? Buffer.from(
            JSON.stringify({
              license: "Apache-2.0",
              name: "@openai/codex-security",
            }),
          )
        : path.endsWith(".json") || path.endsWith(".map")
          ? Buffer.from("{}\n")
          : Buffer.from("fixture\n");
    const record = tarRecord(contents, {
      name: path,
      mode: executablePaths.includes(path) ? 0o755 : 0o644,
      ...(compatibleLayout ? { magic: "ustar ", version: " \0" } : {}),
    });
    if (compatibleLayout) record[record.length - 1] = 1;
    return record;
  });
  records.push(...additionalRecords);
  if (compatibleLayout) {
    const directories = new Set<string>();
    for (const path of paths) {
      const parts = path.split("/");
      for (let index = 1; index < parts.length; index++) {
        directories.add(`${parts.slice(0, index).join("/")}/`);
      }
    }
    return Buffer.concat([
      ...[...directories].map((name) =>
        tarRecord(Buffer.alloc(0), {
          name,
          type: 0x35,
          mode: 0o555,
        }),
      ),
      ...records.flatMap((record) => [Buffer.alloc(512), record]),
    ]);
  }
  return archive(...records);
}

const node = nodeCommand().command;
let fixtureNpm: ReturnType<typeof resolveFixtureNpm> | undefined;

// All consumers use the same Node/npm installation and keep independent npm configs and caches.
async function resolveFixtureNpm() {
  const resolved = await execFileAsync(
    node,
    [
      "--input-type=module",
      "-e",
      `import { resolveNpm } from ${JSON.stringify(new URL("../scripts/package-smoke-npm.mjs", import.meta.url).href)}; console.log(JSON.stringify(await resolveNpm()));`,
    ],
    { encoding: "utf8", windowsHide: true },
  );
  if (resolved.stderr) throw new Error(resolved.stderr);
  return JSON.parse(resolved.stdout) as {
    command: string;
    args: string[];
  };
}

async function installPackage(
  root: string,
  archivePath: string,
  environment: NodeJS.ProcessEnv,
) {
  const consumer = join(root, "consumer");
  mkdirSync(consumer);
  writeFileSync(
    join(consumer, "package.json"),
    JSON.stringify({ name: "synthetic-consumer", private: true }),
  );
  const npm = await (fixtureNpm ??= resolveFixtureNpm());
  return runPackageCommand(
    consumer,
    npm.command,
    [
      ...npm.args,
      "install",
      "--timing",
      "--global=false",
      "--prefix",
      consumer,
      "--offline",
      "--ignore-scripts",
      "--package-lock=false",
      "--no-audit",
      "--no-fund",
      archivePath,
    ],
    environment,
    // Allow repeated tarball extraction within the Windows shard's 120s test budget.
    process.platform === "win32" &&
      Number(environment["CODEX_SECURITY_TEST_TIMEOUT_MS"]) >= 120_000
      ? 60_000
      : 30_000,
  );
}

function installedPackagePath(root: string, ...parts: string[]) {
  return join(
    root,
    "consumer",
    "node_modules",
    "@openai",
    "codex-security",
    ...parts,
  );
}

function writeContract(root: string, name: string, extraFiles: string[] = []) {
  const path = join(root, name);
  writeFileSync(
    path,
    JSON.stringify({
      ...pluginContract,
      shippedExact: [...pluginContract.shippedExact, ...extraFiles],
    }),
  );
  return path;
}

async function checkArchive(
  bytes: Buffer,
  files: string[] = [],
  environment: NodeJS.ProcessEnv = {},
) {
  using directory = temporaryDirectory("codex-package-check-");
  const root = directory.path;
  const path = join(root, "package.tgz");
  writeFileSync(path, gzipSync(bytes, { level: 0 }));
  const contract = writeContract(root, "plugin contract.json", files);
  return await checkPackage(root, path, contract, environment);
}

function checkPackage(
  root: string,
  archivePath: string,
  contractPath: string,
  environment: NodeJS.ProcessEnv = {},
) {
  const env = { ...process.env };
  delete env["CODEX_SECURITY_EXPECTED_GIT_HEAD"];
  return runPackageCommand(
    root,
    node,
    [
      fileURLToPath(new URL("../scripts/check-package.mjs", import.meta.url)),
      archivePath,
      contractPath,
    ],
    { ...env, ...environment },
  );
}

async function runPackageCommand(
  cwd: string,
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeout = 30_000,
) {
  const { status, stderr, error } = await runCommand(command, args, {
    cwd,
    env,
    timeout,
    windowsHide: true,
  });
  if (status === null || status < 0) throw error;
  return { status, stderr };
}

function expectCheck(
  result: { status: number; stderr: string },
  error?: string,
) {
  if (error === undefined) expect(result).toEqual({ status: 0, stderr: "" });
  else {
    expect(result.status, result.stderr).toBe(1);
    expect(result.stderr).toContain(error);
  }
}
describe("npm package tar listings", () => {
  const prefix = join(realpathSync(tmpdir()), "p");
  const shortestManifest = join(`${prefix}XXXXXX`, "p", "package.json");
  for (const length of [259, 260]) {
    test.skipIf(shortestManifest.length > length)(
      `packs the SDK's fresh output or fails before running an ancestor at manifest length ${length}`,
      async () => {
        using directory = mkdtempDisposableSync(prefix);
        const root = directory.path;
        const sdk = join(
          root,
          "p".repeat(length - join(root, "package.json").length - 1),
        );
        const manifest = join(sdk, "package.json");
        expect(manifest.length).toBe(length);
        const output = join(root, "packages");
        mkdirSync(output);
        mkdirSync(join(sdk, "scripts"), { recursive: true });
        mkdirSync(join(sdk, "dist"));
        copyFileSync(
          new URL("../scripts/check-prepack-path.mjs", import.meta.url),
          join(sdk, "scripts", "check-prepack-path.mjs"),
        );
        writeFileSync(join(sdk, "dist", "built.txt"), "stale");
        writeFileSync(
          manifest,
          JSON.stringify({
            name: "sdk-prepack-fixture",
            version: "1.0.0",
            files: ["dist"],
            scripts: {
              prepack: packageJson.scripts.prepack,
              build: `node -e "require('node:fs').writeFileSync('dist/built.txt','sdk')"`,
              "build:plugin": `node -e "require('node:fs').appendFileSync('dist/built.txt','+plugin')"`,
            },
          }),
        );
        writeFileSync(
          join(root, "package.json"),
          JSON.stringify({
            private: true,
            scripts: {
              build: `node -e "require('node:fs').writeFileSync('ancestor-ran','yes')"`,
              "build:plugin": "node --version",
            },
          }),
        );
        const npm = await (fixtureNpm ??= resolveFixtureNpm());
        const result = await runPackageCommand(
          sdk,
          npm.command,
          [
            ...npm.args,
            "pack",
            "--offline",
            "--foreground-scripts",
            "--ignore-scripts=false",
            "--pack-destination",
            output,
          ],
          {
            ...process.env,
            npm_config_cache: join(root, "npm-cache"),
            npm_config_userconfig: join(root, "empty-npmrc"),
          },
        );
        expect(existsSync(join(root, "ancestor-ran"))).toBe(false);
        if (process.platform === "win32" && length === 260) {
          expect(result.status).not.toBe(0);
          expect(result.stderr).toContain("Use a shorter checkout path");
          expect(readdirSync(output)).toEqual([]);
        } else {
          expect(result.status, result.stderr).toBe(0);
          const archives = readdirSync(output);
          expect(archives).toHaveLength(1);
          const { stdout } = await execFileAsync("tar", [
            "-xOf",
            join(output, archives[0]!),
            "package/dist/built.txt",
          ]);
          expect(stdout).toBe("sdk+plugin");
        }
      },
    );
  }

  test("accepts CRLF listings and rejects links", () => {
    const file = "-rw-r--r-- package/package.json";
    const directory = "drwxr-xr-x package/dist/";
    expect(regularTarListingLines(`${file}\r\n${directory}\r\n`)).toEqual([
      file,
      directory,
    ]);
    expect(() =>
      regularTarListingLines("lrwxrwxrwx package/link -> target"),
    ).toThrow("non-regular entry");
  });

  test("sums GNU and BSD listing sizes in member order before extraction", () => {
    const lines = [
      "drwxr-xr-x 0/0 0 1970-01-01 00:00 package/",
      "-rw-r--r-- 0/0 1024 1970-01-01 00:00 package/README.md",
      "-rw-r--r--  0 0 0 512 Jan  1 1970 package/LICENSE",
    ];
    expect(assertTarListingSizes(lines, 1536)).toEqual([0, 1024, 512]);
    expect(() => assertTarListingSizes(lines, 1535)).toThrow(
      "invalid tar entry",
    );
  });

  test("rejects CRLF even after a valid POSIX MCP launcher shebang", async () => {
    const name = "package/_bundled_plugin/scripts/launch_codex_security_mcp";
    const launcher = tarRecord(Buffer.from("#!/bin/sh\nexit 0\r\n"), {
      name,
      mode: 0o755,
    });
    expectCheck(
      await checkArchive(packageTar({ overrides: { [name]: launcher } })),
      "POSIX MCP launcher contains CRLF",
    );
  });

  const readmePath = "package/README.md";
  const readme = (name: string) => tarRecord(Buffer.from("hello"), { name });
  const globalSize = paxExtension({ size: "2" }, 0x67);
  test.each([
    ["two zero blocks", [archive(), readme(readmePath)]],
    [
      "a global path",
      [paxExtension({ path: readmePath }, 0x67), readme("other")],
    ],
    [
      "a global size on the local header",
      [
        globalSize,
        paxExtension({ path: readmePath, size: "5" }),
        readme("other"),
      ],
    ],
    [
      "a truncated file body",
      [globalSize, paxExtension({ size: "5" }), readme(readmePath)],
    ],
  ] as const)(
    "rejects an inventory mismatch caused by %s",
    async (_, members) => {
      const bytes = packageTar({
        overrides: { [readmePath]: Buffer.alloc(0) },
        additionalRecords: [...members],
      });
      expectCheck(await checkArchive(bytes), "differ from the npm inventory");
    },
  );

  test("checks package paths before expanding an unexpected Brotli asset", async () => {
    const unexpected = tarRecord(Buffer.from("Malformed compressed bytes."), {
      name: "package/unexpected.br",
    });
    expectCheck(await checkArchive(unexpected), "missing package/package.json");
    expectCheck(
      await checkArchive(packageTar({ additionalRecords: [unexpected] })),
      "unexpected file: package/unexpected.br",
    );
  });

  test("escapes terminal controls in unexpected archive path diagnostics", async () => {
    const name = "package/unexpected\u001b]52;c;synthetic\u0007\u009b";
    const result = await checkArchive(
      packageTar({
        additionalRecords: [tarRecord(Buffer.from("fixture"), { name })],
      }),
    );
    expectCheck(result, "unexpected file: package/unexpected");
    expect(result.stderr).not.toMatch(/[\u001b\u0007\u009b]/u);
    expect(result.stderr).toContain("synthetic");
  });

  test("accepts the exact expanded limit even with level-zero gzip overhead", async () => {
    const bytes = Buffer.alloc(MAX_EXPANDED_ASSET_BYTES);
    packageTar().copy(bytes);
    expectCheck(await checkArchive(bytes));
  });

  test("rejects sparse metadata before invoking native tar", async () => {
    const sparse = paxExtension({ "GNU.sparse.map": "0,1" });
    expectCheck(
      await checkArchive(packageTar({ additionalRecords: [sparse] }), [], {
        PATH: "",
      }),
      "unsupported sparse entry",
    );
  });

  test.each(["logo.png", "synthetic-storage.png"])(
    "compares the PAX asset path to the final GNU name installed by npm (%s)",
    async (lastName) => {
      using directory = temporaryDirectory("codex-package-npm-path-");
      const root = directory.path;
      const logo = readFileSync(
        new URL(
          "../../../plugins/codex-security/assets/logo.png",
          import.meta.url,
        ),
      );
      const path = "package/_bundled_plugin/logo.png";
      const bytes = packageTar({
        additionalRecords: [
          paxExtension({ path }),
          gnuLongName(`package/_bundled_plugin/${lastName}`),
          tarRecord(logo, { name: "package/placeholder.png" }),
        ],
      });
      const archivePath = join(root, "package.tgz");
      writeFileSync(archivePath, gzipSync(bytes));
      const contract = writeContract(root, "contract.json", ["logo.png"]);
      const installed = await installPackage(root, archivePath, {
        ...process.env,
        npm_config_cache: join(root, "npm-cache"),
      });
      expect(installed.status, installed.stderr).toBe(0);
      expect(
        readFileSync(installedPackagePath(root, "_bundled_plugin", lastName)),
      ).toEqual(logo);
      const checked = await checkPackage(root, archivePath, contract);
      expect(checked.status, checked.stderr).toBe(
        lastName === "logo.png" ? 0 : 1,
      );
    },
  );

  test.each([
    ["Apache-2.0", "a".repeat(40), undefined],
    ["MIT", "a".repeat(40), "expected public metadata"],
    ["Apache-2.0", "b".repeat(40), "gitHead must match release commit"],
  ] as const)(
    "validates metadata from a PAX manifest: %s, %s",
    async (license, gitHead, error) => {
      const path = "package/package.json";
      const manifest = JSON.stringify({
        name: "@openai/codex-security",
        license,
        gitHead,
      });
      const bytes = Buffer.concat([
        paxExtension({ path }),
        tarRecord(Buffer.from(manifest), { name: "package/placeholder.json" }),
      ]);
      const checked = await checkArchive(
        packageTar({ overrides: { [path]: bytes } }),
        [],
        {
          // Invalid metadata can be rejected before invoking native tar.
          ...(error ? { PATH: "" } : {}),
          CODEX_SECURITY_EXPECTED_GIT_HEAD: "a".repeat(40),
        },
      );
      expectCheck(checked, error);
    },
  );

  test.each([
    ["clean Brotli", cleanCompressedPayload, undefined],
    [
      "expanded marker",
      brotliCompressSync(Buffer.from("go/synthetic-reference")),
      "internal reference",
    ],
    [
      "trailing bytes",
      Buffer.concat([cleanCompressedPayload, Buffer.from("extra")]),
      "trailing Brotli data",
    ],
  ] as const)(
    "checks regular compressed assets: %s",
    async (_label, contents, error) => {
      const name = "runtime.mjs.br";
      const member = tarRecord(contents, {
        name: `package/_bundled_plugin/${name}`,
      });
      expectCheck(
        await checkArchive(packageTar({ additionalRecords: [member] }), [name]),
        error,
      );
    },
  );

  test("preserves inherited character locale for Unicode PAX owners", async () => {
    const owner = paxExtension({
      uname: "Synthetic é owner",
      gname: "Synthetic é group",
    });
    const env: NodeJS.ProcessEnv = {};
    if (process.platform !== "win32")
      env["LC_ALL"] = process.platform === "darwin" ? "en_US.UTF-8" : "C.UTF-8";
    expectCheck(
      await checkArchive(Buffer.concat([owner, packageTar()]), [], env),
    );
  });

  test.skipIf(process.platform === "win32")(
    "explains the missing tar option on Alpine",
    async () => {
      using directory = temporaryDirectory("codex-package-tar-option-");
      const root = directory.path;
      const tools = join(root, "tools");
      mkdirSync(tools);
      writeFileSync(
        join(tools, "tar"),
        "#!/bin/sh\necho 'tar: unrecognized option: ignore-zeros' >&2\necho 'BusyBox multi-call binary.' >&2\nexit 1\n",
        { mode: 0o755 },
      );
      const checked = await checkArchive(packageTar(), [], {
        PATH: tools + delimiter + process.env["PATH"],
      });
      expectCheck(checked, "apk add tar");
      expect(checked.stderr).toContain(
        "tar: unrecognized option: ignore-zeros",
      );
    },
  );

  test("streams an archive with read-only directories without running the adjacent tar", async () => {
    using directory = temporaryDirectory("codex-package-tar-test-");
    const root = directory.path;
    const archiveDirectory = join(
      root,
      process.platform === "win32" ? "package archive" : "D: package archive",
    );
    mkdirSync(archiveDirectory);
    const archivePath = join(
      archiveDirectory,
      process.platform === "win32"
        ? "-fixture package.tgz"
        : "-fixture: package.tgz",
    );
    // A valid inventory can exceed the Windows command-line limit.
    const extraFiles = Array.from(
      { length: 256 },
      (_, index) => `fixtures/generated-plugin-document-${index}.md`,
    );
    const name = "package/README.md";
    const readme = Buffer.concat([
      gnuLongName(name),
      tarRecord(Buffer.from("fixture\n"), {
        name,
        mode: 0,
        type: 0,
        mtime: Math.floor(Date.now() / 1000) + 365 * 86400,
      }),
    ]);
    const bytes = gzipSync(
      packageTar({
        compatibleLayout: true,
        overrides: { [name]: readme },
        additionalRecords: extraFiles.map((file) =>
          tarRecord(Buffer.alloc(0), {
            name: `package/_bundled_plugin/${file}`,
          }),
        ),
      }),
      { level: 0 },
    );
    writeFileSync(archivePath, bytes);
    const contract = writeContract(root, "plugin contract.json", extraFiles);

    const extraction = join(root, "extraction");
    mkdirSync(extraction, { mode: 0o700 });
    const environment = {
      PATH: `.${delimiter}${process.env["PATH"] ?? ""}`,
      TMPDIR: extraction,
      TMP: extraction,
      TEMP: extraction,
    };
    if (process.platform === "win32") {
      for (const tool of ["tar.com", "tar.exe"])
        writeFileSync(join(archiveDirectory, tool), "invalid executable");
    } else {
      writeFileSync(join(archiveDirectory, "tar"), "#!/bin/sh\nexit 99\n", {
        mode: 0o755,
      });
    }
    expectCheck(await checkPackage(root, archivePath, contract, environment));
    expect(readdirSync(extraction)).toEqual([]);
  });

  test.skipIf(process.platform === "win32")(
    "checks native tar sizes before extracting and compares the extracted bytes",
    async () => {
      using directory = temporaryDirectory("codex-package-tar-proxy-");
      const root = directory.path;
      const extraction = join(root, "extraction");
      mkdirSync(extraction);
      const bytes = gzipSync(packageTar());
      const path = join(root, "package.tgz");
      writeFileSync(path, bytes);
      const contract = writeContract(root, "plugin contract.json");
      const extracted = join(root, "extracted");
      writeFileSync(
        join(root, "tar"),
        `#!/usr/bin/env node
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { readFileSync, writeFileSync } = require("node:fs");
const input = readFileSync(0);
if (createHash("sha256").update(input).digest("hex") !== process.env.ARCHIVE_DIGEST)
  throw new Error("tar did not receive the inspected bytes on stdin");
const args = process.argv.slice(2);
const fault = process.env.TAR_FAULT;
const result = spawnSync(process.env.REAL_TAR, args, { input, encoding: "utf8" });
if (result.error) throw result.error;
process.stderr.write(result.stderr);
if (result.status !== 0) process.exit(result.status ?? 1);
if (fault === "size" && args.includes("-tvzf")) {
  process.stdout.write(result.stdout.replace(/^.* package\\/README\\.md$/m,
    "-rw------- 0/0 1 1970-01-01 00:00 package/README.md"));
} else process.stdout.write(result.stdout);
if (args.includes("-xzf")) {
  for (const flag of ["--keep-old-files", "--no-same-owner", "--no-same-permissions", "--no-acls", "--no-xattrs"])
    if (!args.includes(flag)) throw new Error("Missing extraction safeguard " + flag);
  writeFileSync(process.env.EXTRACTED, "");
  if (fault === "contents") {
    const path = require("node:path").join(args[args.indexOf("-C") + 1], "package", "README.md");
    writeFileSync(path, "changed\\n"); // same byte length as fixture
  }
  if (fault === "failure") {
    process.stderr.write("synthetic extraction failure");
    process.exit(23);
  }
}
`,
        { mode: 0o755 },
      );
      const run = async (fault: string) => {
        const result = await checkPackage(root, path, contract, {
          PATH: root + delimiter + process.env["PATH"],
          REAL_TAR: Bun.which("tar")!,
          TMPDIR: extraction,
          ARCHIVE_DIGEST: createHash("sha256").update(bytes).digest("hex"),
          EXTRACTED: extracted,
          TAR_FAULT: fault,
        });
        expect(readdirSync(extraction)).toEqual([]);
        return result;
      };
      expectCheck(await run("size"), "invalid tar entry");
      expect(existsSync(extracted)).toBe(false);
      expectCheck(await run("contents"), "invalid tar entry");
      expect(existsSync(extracted)).toBe(true);
      expectCheck(await run("failure"), "synthetic extraction failure");
      expectCheck(await run("healthy"));
    },
  );
});
