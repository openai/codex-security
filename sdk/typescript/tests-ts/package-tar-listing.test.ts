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
    "package/schemas/hosted-scan-v3.fixture.json",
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

function stagePackageChecker(root: string) {
  const scripts = join(root, "sdk/typescript/scripts");
  cpSync(new URL("../scripts", import.meta.url), scripts, { recursive: true });
  writeSource(
    root,
    "plugins/codex-security/plugin-files.json",
    readFileSync(writeContract(root)),
  );
  return scripts;
}

test.each(["publish", "paired", "recover"])(
  "rejects tarball substitution by a successful installed check (%s)",
  (scenario) => {
    using directory = temporaryDirectory("release-tarball-");
    const root = directory.path;
    const source = join(root, "verify");
    const release = workflow("node-release");
    const paired = scenario === "paired";
    const mode = scenario === "recover" ? "recover" : "publish";
    const sha = "a".repeat(40);
    const version = "0.1.2";
    const outputs: Record<string, string> = { paired: String(paired) };
    const context = {
      github: { sha },
      vars: { PUBLISH_DAYBREAK: String(scenario !== "publish") },
      needs: {
        eligibility: { outputs: { mode, version } },
        verify: { outputs },
      },
    };
    // Git Bash's tar cannot open the native Windows path passed by Node.
    const prelude =
      process.platform === "win32"
        ? `export PATH="$(cygpath -u "$SYSTEMROOT")/System32:$PATH"`
        : "";
    function run(
      job: string,
      step: string,
      error?: string,
      env: Record<string, string> = {},
      mock = "",
    ) {
      const result = releaseRunner(join(root, job), context)(
        release,
        job,
        step,
        { GITHUB_SHA: sha, ...env },
        prelude + "\n" + mock,
      );
      expect(result.status, result.stderr).toBe(error ? 1 : 0);
      if (error) expect(result.stderr).toContain(error);
      return result;
    }

    const scripts = stagePackageChecker(source);
    // Only the disposable smoke job gets a replacement. Inspection must never run the child.
    for (const script of ["smoke-package", "smoke-daybreak"]) {
      writeFileSync(
        join(scripts, script + ".mjs"),
        'import { copyFileSync } from "node:fs"; copyFileSync("replacement.tgz", process.env.TARGET);',
      );
    }

    const sdk = `dist/openai-codex-security-${version}.tgz`;
    const daybreak = `dist/daybreak/openai-daybreak-${version}.tgz`;
    function candidate(path: string, value: number, gitHead = sha) {
      const manifest = {
        name: path === sdk ? "@openai/codex-security" : "@openai/daybreak",
        version,
        gitHead,
        license: "Apache-2.0",
        bin:
          path === sdk
            ? packageJson.bin
            : { daybreak: "./bin/codex-security.mjs" },
      };
      const record = (name: string, text: string) =>
        tarRecord(Buffer.from(text), { name });
      const metadata = "package/package.json";
      const module = "package/dist/index.js";
      return gzipSync(
        packageTar({
          overrides: {
            [metadata]: record(metadata, JSON.stringify(manifest)),
            [module]: record(module, `export default ${value};`),
          },
        }),
      );
    }

    const paths = paired ? [sdk, daybreak] : [sdk];
    for (const path of paths) writeSource(source, path, candidate(path, 1));
    // The paired fixtures stand in for the two outputs of the packer.
    if (!paired) run("verify", "Inspect package");
    if (mode === "recover") {
      function recover(published: Buffer, error?: string) {
        writeSource(source, "registry.tgz", published);
        const metadata = {
          name: "@openai/codex-security",
          version,
          gitHead: sha,
          "dist.integrity":
            "sha512-" + createHash("sha512").update(published).digest("base64"),
          "dist.attestations": {
            provenance: { predicateType: "https://slsa.dev/provenance/v1" },
          },
        };
        run(
          "verify",
          "Recover the published npm release archive",
          error,
          { METADATA: JSON.stringify(metadata) },
          `
npm() {
  case "$1" in
    pack) [[ "$4" == --pack-destination ]] && cp registry.tgz "$5/release.tgz" ;;
    view) echo "$METADATA" ;;
    *) return 1 ;;
  esac
}`,
        );
      }
      // Registry metadata can match the tag even when the packed gitHead does not.
      recover(candidate(sdk, 2, "b".repeat(40)), "gitHead must match");
      const published = candidate(sdk, 2);
      recover(published);
      expect(readFileSync(join(source, sdk))).toEqual(published);
    }
    const checksums = run("verify", "checksums");
    for (const key of ["checksum", "daybreak-checksum"]) {
      outputs[key] = interpolate(release.jobs["verify"]!.outputs![key]!, {
        steps: { checksums },
      });
    }
    // Both jobs download the verify artifacts independently.
    for (const job of ["smoke", mode])
      cpSync(source, join(root, job), { recursive: true });
    const guard = "Check inspected archive checksums";
    const mismatch = "does not match the inspected original";
    const reinspect = "Reinspect release archives without executing them";
    run("smoke", guard);
    for (const path of paths) {
      // In recovery, try substituting the local rebuild for the registry archive.
      const replacement = candidate(path, mode === "recover" ? 1 : 2);
      const smoke = join(root, "smoke", path);
      writeSource(join(root, "smoke"), "replacement.tgz", replacement);
      run(
        "smoke",
        paired
          ? "Verify Daybreak and side-by-side installation"
          : "Check installed SDK",
        paired ? undefined : "npm tarball changed during validation",
        { TARGET: path },
      );
      expect(readFileSync(smoke)).toEqual(replacement);
      run("smoke", guard, mismatch);

      // Exercise the downstream guard independently even though failed smoke blocks the job.
      run(mode, guard);
      const downloaded = join(root, mode, path);
      copyFileSync(smoke, downloaded);
      run(mode, guard, mismatch);
      // Content inspection alone accepts the substituted payload.
      if (mode === "publish") run(mode, reinspect);
      copyFileSync(join(source, path), downloaded);
      copyFileSync(join(source, path), smoke);
    }
    run(mode, guard);
    if (mode === "publish") run(mode, reinspect);
  },
);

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

  test("rejects an internal marker split between tar padding and the next header", async () => {
    const name = "package/README.md";
    const member = tarRecord(Buffer.from("Public contents."), { name });
    member.write("go/", member.length - 3);
    expectCheck(
      await checkArchive(packageTar({ overrides: { [name]: member } })),
      "internal reference",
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

  const head = "a".repeat(40);
  const clean = cleanCompressedPayload;
  const marker = brotliCompressSync(Buffer.from("go/synthetic-reference"));
  const trailing = Buffer.concat([clean, Buffer.from("extra")]);
  test.each([
    ["public", "Apache-2.0", head, clean, undefined],
    ["license", "MIT", head, clean, "expected public metadata"],
    [
      "revision",
      "Apache-2.0",
      "b".repeat(40),
      clean,
      "gitHead must match release commit",
    ],
    ["private", "Apache-2.0", head, marker, "internal reference"],
    ["trailing", "Apache-2.0", head, trailing, "trailing Brotli data"],
  ] as const)(
    "validates a PAX manifest with a Unicode owner and a Brotli asset (%s)",
    async (label, license, gitHead, contents, error) => {
      const path = "package/package.json";
      const manifest = JSON.stringify({
        name: "@openai/codex-security",
        license,
        gitHead,
      });
      const bytes = Buffer.concat([
        paxExtension({
          path,
          uname: "Synthetic é owner",
          gname: "Synthetic é group",
        }),
        tarRecord(Buffer.from(manifest), { name: "package/placeholder.json" }),
      ]);
      const name = "runtime.mjs.br";
      const member = tarRecord(contents, {
        name: `package/_bundled_plugin/${name}`,
      });
      const env: NodeJS.ProcessEnv = { CODEX_SECURITY_EXPECTED_GIT_HEAD: head };
      if (process.platform !== "win32")
        env["LC_ALL"] =
          process.platform === "darwin" ? "en_US.UTF-8" : "C.UTF-8";
      // The checker should reject bad metadata before calling tar.
      if (label === "license" || label === "revision") env["PATH"] = "";
      const packed = packageTar({
        overrides: { [path]: bytes },
        additionalRecords: [member],
      });
      expectCheck(await checkArchive(packed, [name], env), error);
    },
  );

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

  test("checks compressed archive bytes after the installed package check", async () => {
    using directory = temporaryDirectory("codex-package-smoke-");
    const root = directory.path;
    const scripts = stagePackageChecker(root);
    const path = join(root, "package.tgz");
    const original = gzipSync(packageTar());
    writeFileSync(path, original);
    const env = { ...process.env };
    delete env["CODEX_SECURITY_EXPECTED_GIT_HEAD"];
    const check = () =>
      runPackageCommand(
        root,
        node,
        [join(scripts, "check-package.mjs"), path],
        env,
      );
    const smoke = join(scripts, "smoke-package.mjs");
    writeFileSync(smoke, "process.exit(0);");
    expectCheck(await check());

    // Changing only the gzip timestamp preserves the complete tar inventory.
    const dated = Buffer.from(original);
    dated[4] = 1;
    writeFileSync(join(root, "dated.tgz"), dated);
    writeFileSync(
      smoke,
      'import { renameSync } from "node:fs"; renameSync("dated.tgz", process.argv[2]);',
    );
    expectCheck(await check(), "npm tarball changed during validation");
    expect(readFileSync(path).equals(dated)).toBe(true);
  });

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
