import { createHash } from "node:crypto";
import {
  copyFileSync,
  cpSync,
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

import { verifiedTarListing } from "../scripts/package-tar-entries.mjs";
import { resolveNpm } from "../scripts/package-smoke-npm.mjs";
import { packageDistFiles } from "../scripts/package-dist-files.mjs";
import { MAX_EXPANDED_ASSET_BYTES } from "../scripts/package-public-content.mjs";
import { nodeCommand, runCommand, writeSource } from "./support/shell.js";
import { releaseRunner } from "./support/release-runner.js";
import { interpolate, workflow } from "./support/workflow.js";

function temporaryDirectory(prefix: string) {
  return mkdtempDisposableSync(join(tmpdir(), prefix));
}

function packageTar({
  gitHead,
  compatibleLayout = false,
  additionalRecords = [],
  overrides = {},
}: {
  gitHead?: string;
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
              gitHead,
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

async function installPlugin(root: string, archivePath: string) {
  const env = { ...process.env, npm_config_cache: join(root, "npm-cache") };
  const consumer = join(root, "consumer");
  mkdirSync(consumer);
  writeFileSync(
    join(consumer, "package.json"),
    JSON.stringify({ name: "synthetic-consumer", private: true }),
  );
  const npm = await resolveNpm(node);
  const installed = await runPackageCommand(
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
    env,
    // Allow repeated tarball extraction within the Windows shard's 120s test budget.
    process.platform === "win32" &&
      Number(process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"]) >= 120_000
      ? 60_000
      : 30_000,
  );
  expect(installed.status, installed.stderr).toBe(0);
  return join(
    consumer,
    "node_modules",
    "@openai",
    "codex-security",
    "_bundled_plugin",
  );
}

function writeContract(root: string, extraFiles: string[] = []) {
  const path = join(root, "plugin contract.json");
  writeFileSync(
    path,
    JSON.stringify({
      externalOwnedExact: [".codex-plugin/plugin.json"],
      shippedExact: [
        "scripts/dispatch_inventory_tool",
        "scripts/launch_codex_security_mcp",
        ...extraFiles,
      ],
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
  const contract = writeContract(root, files);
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

test("a successful installed smoke cannot replace the npm release tarball", () => {
  using directory = temporaryDirectory("release-tarball-");
  const release = workflow("node-release");
  const sha = "a".repeat(40);
  const outputs: Record<string, string> = { paired: "false" };
  const context = { github: { sha }, vars: {}, needs: { verify: { outputs } } };
  const root = directory.path;
  const archive = "dist/candidate.tgz";
  const original = gzipSync(packageTar({ gitHead: sha }));
  const name = "package/dist/index.js";
  const overrides = {
    [name]: tarRecord(Buffer.from("export default 42;"), { name }),
  };
  const replacement = gzipSync(packageTar({ gitHead: sha, overrides }));

  const source = join(root, "verify");
  cpSync(
    fileURLToPath(new URL("../scripts", import.meta.url)),
    join(source, "sdk/typescript/scripts"),
    { recursive: true },
  );
  writeSource(
    source,
    "plugins/codex-security/plugin-files.json",
    readFileSync(writeContract(root)),
  );
  writeSource(source, archive, original);
  writeSource(source, "replacement.tgz", replacement);
  // Run the real checker with a smoke child that swaps its input and exits zero.
  writeSource(
    source,
    "sdk/typescript/scripts/smoke-package.mjs",
    'import { copyFileSync } from "node:fs"; copyFileSync("replacement.tgz", process.argv[2]);',
  );
  function run(job: string, step: string, status = 0) {
    const result = releaseRunner(join(root, job), context)(
      release,
      job,
      step,
      {},
      'if ! command -v sha256sum >/dev/null; then sha256sum() { shasum -a 256 "$@"; }; fi',
    );
    expect(result.status, result.stderr).toBe(status);
    return result;
  }
  run("verify", "Inspect package");
  const checksums = run("verify", "Record tarball checksums");
  outputs["checksum"] = interpolate(
    release.jobs["verify"]!.outputs!["checksum"]!,
    { steps: { checksums } },
  );
  expect(readFileSync(join(source, archive))).toEqual(original);

  cpSync(source, join(root, "smoke"), { recursive: true });
  run("smoke", "Check installed package");
  expect(readFileSync(join(root, "smoke", archive))).toEqual(replacement);

  cpSync(source, join(root, "publish"), { recursive: true });
  const candidate = join(root, "publish", archive);
  run("publish", "Recheck release tarballs");
  expect(readFileSync(candidate)).toEqual(original);
  copyFileSync(join(root, "smoke", archive), candidate);
  run("publish", "Recheck release tarballs", 1);
});

describe("npm package tar listings", () => {
  const prefix = join(realpathSync(tmpdir()), "p");
  const shortestManifest = join(`${prefix}XXXXXX`, "p", "package.json");
  const lengths = process.platform === "win32" ? [259, 260] : [260];
  for (const length of lengths) {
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
        const npm = await resolveNpm(node);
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
          const { status, stderr, stdout } = await runCommand("tar", [
            "-xOf",
            join(output, archives[0]!),
            "package/dist/built.txt",
          ]);
          expect(status, stderr).toBe(0);
          expect(stdout).toBe("sdk+plugin");
        }
      },
    );
  }

  test("rejects nonregular entries before comparing the listing", () => {
    expect(() =>
      verifiedTarListing("lrwxrwxrwx package/link -> target", []),
    ).toThrow("non-regular entry");
  });

  test("matches GNU and BSD members in order, including CRLF listings", () => {
    const lines = [
      "drwxr-xr-x 0/0 0 1970-01-01 00:00 package/",
      "-rw-r--r-- 0/0 1024 1970-01-01 00:00 package/README.md",
      "-rw-r--r--  0 0 0 512 Jan  1 1970 package/LICENSE",
    ];
    const directory = { path: "package/", size: 0 };
    const file = { path: "package/README.md", size: 1024 };
    const license = { path: "package/LICENSE", size: 512 };
    const listing = lines.join("\r\n") + "\r\n";
    expect(verifiedTarListing(listing, [directory, file, license])).toEqual(
      lines,
    );
    expect(() =>
      verifiedTarListing(listing, [directory, license, file]),
    ).toThrow("invalid tar entry");
    expect(() =>
      verifiedTarListing(listing, [
        { path: "package/empty", size: 0 },
        file,
        license,
      ]),
    ).toThrow("invalid tar entry");
  });

  test.each([
    ["POSIX MCP launcher contains CRLF", 0o755, "#!/bin/sh\nexit 0\r\n"],
    ["MCP launcher is not executable", 0o754, "#!/bin/sh\nexit 0\n"],
  ] as const)("rejects a package when the %s", async (error, mode, script) => {
    const name = "package/_bundled_plugin/scripts/launch_codex_security_mcp";
    const launcher = tarRecord(Buffer.from(script), { name, mode });
    expectCheck(
      await checkArchive(packageTar({ overrides: { [name]: launcher } })),
      error,
    );
  });

  test("reports unexpected paths safely before expanding Brotli assets", async () => {
    const name = "package/unexpected\u001b]52;c;synthetic\u0007\u009b.br";
    const unexpected = tarRecord(Buffer.from("Malformed compressed bytes."), {
      name,
    });
    expectCheck(await checkArchive(unexpected), "missing package/package.json");
    const result = await checkArchive(
      packageTar({ additionalRecords: [unexpected] }),
    );
    expectCheck(result, "unexpected file: package/unexpected");
    expect(result.stderr).not.toMatch(/[\u001b\u0007\u009b]/u);
    expect(result.stderr).toContain("synthetic");
  });

  test("accepts the exact expanded limit even with level-zero gzip overhead", async () => {
    const bytes = Buffer.alloc(MAX_EXPANDED_ASSET_BYTES + 1);
    packageTar().copy(bytes);
    expectCheck(await checkArchive(bytes.subarray(0, -1)));
    expectCheck(await checkArchive(bytes), "ERR_BUFFER_TOO_LARGE");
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

  test("rejects a truncated npm file body even when the path matches", async () => {
    const name = "package/README.md";
    const bytes = packageTar({
      overrides: { [name]: Buffer.alloc(0) },
      additionalRecords: [
        paxExtension({ size: "2" }, 0x67),
        paxExtension({ size: "5" }),
        tarRecord(Buffer.from("hello"), { name }),
      ],
    });
    expectCheck(await checkArchive(bytes), "differ from the npm inventory");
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
      const contract = writeContract(root, ["logo.png"]);
      const plugin = await installPlugin(root, archivePath);
      expect(readFileSync(join(plugin, lastName))).toEqual(logo);
      expectCheck(
        await checkPackage(root, archivePath, contract),
        lastName === "logo.png" ? undefined : "differ from the npm inventory",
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
    const contract = writeContract(root, extraFiles);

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
      const contract = writeContract(root);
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
