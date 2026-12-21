import { spawnSync } from "node:child_process";
import {
  chmodSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { gunzipSync } from "node:zlib";
import { packDaybreak } from "./pack-daybreak.mjs";
import { packageDistFiles } from "./package-dist-files.mjs";
import {
  assertPublicPackageContents,
  assertPublicText,
  MAX_EXPANDED_ASSET_BYTES,
} from "./package-public-content.mjs";
import { assertExpectedGitHead } from "./package-provenance.mjs";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";
import { readTarArchive } from "./package-tar-entries.mjs";
import {
  assertTarListingSizes,
  regularTarListingLines,
} from "./package-tar-listing.mjs";
import { pluginContractFiles } from "./plugin-contract.mjs";

const PACKAGE_SMOKE_PROCESS_TIMEOUT_MS =
  packageSmokeTimeouts().processTimeoutMs;

const args = process.argv.slice(2);
if (args[0] === "--") args.shift();
const daybreak = args[0] === "--daybreak";
if (daybreak) args.shift();
const packDirectory =
  !daybreak && args[0] === "--pack-daybreak" ? args.splice(0, 2)[1] : undefined;
const [
  archive,
  contractPath = new URL(
    "../../../plugins/codex-security/plugin-files.json",
    import.meta.url,
  ),
] = args;
if (archive === undefined || args.length > 2) {
  throw new Error(
    "Usage: node scripts/check-package.mjs [--daybreak | --pack-daybreak <directory>] <npm-tarball> [plugin-contract]",
  );
}

const archivePath = resolve(archive);
if (packDirectory !== undefined && !lstatSync(archivePath).isFile())
  throw new Error("Expected a regular npm tarball.");
const compressedArchive = readFileSync(archivePath);
const archiveBytes = gunzipSync(compressedArchive, {
  maxOutputLength: MAX_EXPANDED_ASSET_BYTES,
});
const storedArchive = readTarArchive(archiveBytes);
const rawEntries = storedArchive.entries;
const expectedPaths = validatePackagePaths(rawEntries.map(({ path }) => path));
assertPublicPackageContents(
  storedArchive.files,
  Buffer.concat(storedArchive.metadata),
);

if (!storedArchive.matchesNpm)
  throw new Error("npm tarball contents differ from the npm inventory.");
const npmManifest = storedArchive.npmFiles.get("package/package.json");
const packageJson = JSON.parse(npmManifest.toString("utf8"));
if (
  packageJson.name !==
    (daybreak ? "@openai/daybreak" : "@openai/codex-security") ||
  (daybreak &&
    !isDeepStrictEqual(packageJson.bin, {
      daybreak: "./bin/codex-security.mjs",
    })) ||
  packageJson.license !== "Apache-2.0"
) {
  throw new Error("npm package does not contain the expected public metadata.");
}
assertExpectedGitHead(
  packageJson,
  process.env.CODEX_SECURITY_EXPECTED_GIT_HEAD,
);

const processEnvironment = { ...process.env };
delete processEnvironment.TAR_OPTIONS;
const characterLocale =
  processEnvironment.LC_ALL || processEnvironment.LC_CTYPE;
delete processEnvironment.LC_ALL;
const tarOptions = {
  env: {
    ...processEnvironment,
    LC_CTYPE: characterLocale,
    LC_MESSAGES: "C",
    LC_NUMERIC: "C",
  },
  input: compressedArchive,
  maxBuffer: archiveBytes.byteLength + 1024,
};
function tar(args, encoding = "buffer") {
  const result = spawnSync("tar", ["--ignore-zeros", ...args], {
    ...tarOptions,
    encoding,
  });
  const stderr = result.stderr?.toString().trim() ?? "";
  if (
    result.status !== 0 &&
    stderr.startsWith("tar: unrecognized option: ignore-zeros\nBusyBox ")
  ) {
    // BusyBox can exit before Node finishes writing a larger archive to stdin.
    throw new Error(
      `Package validation requires tar with --ignore-zeros. On Alpine Linux, install GNU tar with 'apk add tar'.\n${stderr}`,
      { cause: result.error },
    );
  }
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0 || result.stderr.length !== 0) {
    throw new Error(
      `npm tarball contains an invalid tar entry${stderr === "" ? "." : `: ${stderr}`}`,
    );
  }
  return result.stdout;
}

function invalidTarEntry() {
  throw new Error("npm tarball contains an invalid tar entry.");
}

function validatePackagePaths(entries) {
  const files = new Set(entries);
  if (files.size !== entries.length)
    throw new Error("npm tarball contains duplicate paths.");
  const required = [
    "package/package.json",
    "package/README.md",
    "package/docs/cli.md",
    "package/docs/dependency-scans.md",
    "package/docs/lead-scans.md",
    "package/docs/validation.md",
    "package/docs/validation-session.md",
    "package/docs/validation-session/SKILL.md",
    "package/docs/dependency-repository/SKILL.md",
    "package/docs/sdk.md",
    "package/docs/findings-service.md",
    "package/docs/dedupe-records.md",
    "package/docs/classify-severity-records.md",
    "package/docs/hosted-scans.md",
    "package/docs/validate-records.md",
    "package/docs/hosted-remediation.md",
    "package/docs/hosted-multi-pass-patch/SKILL.md",
    "package/docs/telemetry.md",
    "package/schemas/hosted-scan-v2.fixture.json",
    "package/LICENSE",
    "package/bin/codex-security.mjs",
    "package/dist/index.js",
    "package/dist/index.d.ts",
    "package/dist/cli.js",
    "package/schemas/dependency-stack-inputs-v2.schema.json",
    "package/schemas/validation-report.schema.json",
    "package/schemas/exploitability-report.schema.json",
    "package/schemas/project-config.schema.json",
    "package/schemas/external-findings.schema.json",
    "package/_bundled_plugin/.codex-plugin/plugin.json",
  ];

  const allowedFiles = new Set();
  function requireFile(path) {
    if (!files.has(path)) throw new Error(`npm tarball is missing ${path}.`);
    allowedFiles.add(path);
  }
  for (const path of required) requireFile(path);

  const contract = JSON.parse(readFileSync(contractPath, "utf8"));
  const pluginPaths = pluginContractFiles(contract);

  for (const path of pluginPaths)
    requireFile(`package/_bundled_plugin/${path}`);
  for (const path of packageDistFiles) requireFile(path);
  for (const file of [...allowedFiles]) {
    const parts = file.split("/");
    for (let index = 1; index < parts.length; index++) {
      const parent = parts.slice(0, index).join("/");
      if (allowedFiles.has(parent)) invalidTarEntry();
      allowedFiles.add(parent + "/");
    }
  }
  const unsafePath = /(?:^|\/)\.{1,2}(?:\/|$)/u;
  for (const file of files) {
    if (
      !allowedFiles.has(file) ||
      unsafePath.test(file) ||
      file.includes("\\")
    ) {
      const displayPath = file.replace(
        /[\u0000-\u001f\u007f-\u009f]/gu,
        (character) =>
          `\\x${character.charCodeAt(0).toString(16).padStart(2, "0")}`,
      );
      throw new Error(
        `npm tarball contains an unexpected file: ${displayPath}.`,
      );
    }
  }
  return allowedFiles;
}

const entries = tar(["-tzf", "-"], "utf8").split(/\r?\n/u).filter(Boolean);
if (
  rawEntries.length !== entries.length ||
  rawEntries.some(({ path }, index) => path !== entries[index])
) {
  invalidTarEntry();
}

const listing = tar(["--numeric-owner", "-tvzf", "-"], "utf8");
const listingLines = regularTarListingLines(listing);
if (
  listingLines.length !== entries.length ||
  listingLines.some(
    (line, index) => line.startsWith("d") !== entries[index].endsWith("/"),
  )
) {
  invalidTarEntry();
}
const listingSizes = assertTarListingSizes(
  listingLines,
  MAX_EXPANDED_ASSET_BYTES,
);
if (rawEntries.some(({ size }, index) => size !== listingSizes[index]))
  invalidTarEntry();
const posixMcpLauncher =
  "package/_bundled_plugin/scripts/launch_codex_security_mcp";
for (const [path, name] of [
  ["package/bin/codex-security.mjs", "CLI"],
  ["package/_bundled_plugin/scripts/dispatch_inventory_tool", "inventory tool"],
  [posixMcpLauncher, "MCP"],
]) {
  const permissions =
    listingLines[entries.indexOf(path)]?.split(/\s/u, 1)[0] ?? "";
  if ([3, 6, 9].some((index) => permissions[index] !== "x")) {
    throw new Error(`npm package ${name} launcher is not executable.`);
  }
}
if (storedArchive.files.get(posixMcpLauncher).includes("\r\n")) {
  throw new Error("npm package POSIX MCP launcher contains CRLF line endings.");
}

function privateExtractionDirectories(directory) {
  chmodSync(directory, 0o700);
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      privateExtractionDirectories(join(directory, entry.name));
    }
  }
}

function checkExtractedArchive(remaining) {
  const extractionRoot = mkdtempSync(
    join(tmpdir(), "codex-security-package-check-"),
  );
  try {
    chmodSync(extractionRoot, 0o700);
    const fileList = join(extractionRoot, "members.list");
    const fileNames = entries.filter((path) => !path.endsWith("/"));
    writeFileSync(fileList, [...fileNames, ""].join("\0"));
    try {
      tar([
        "-m",
        "--keep-old-files",
        "--no-same-owner",
        "--no-same-permissions",
        "--no-acls",
        "--no-xattrs",
        "-xzf",
        "-",
        "-C",
        extractionRoot,
        "--null",
        "-T",
        fileList,
      ]);
    } finally {
      privateExtractionDirectories(extractionRoot);
    }
    rmSync(fileList);

    const archiveFiles = new Map();
    function visit(directory, relative = "") {
      for (const name of readdirSync(directory)) {
        const path = relative === "" ? name : `${relative}/${name}`;
        const extractedPath = join(extractionRoot, path);
        const stats = lstatSync(extractedPath);
        if (remaining.delete(path + "/")) {
          if (!stats.isDirectory()) invalidTarEntry();
          visit(extractedPath, path);
          continue;
        }
        const expected = storedArchive.files.get(path);
        if (
          !remaining.delete(path) ||
          !stats.isFile() ||
          stats.nlink !== 1 ||
          stats.size !== expected?.length
        ) {
          invalidTarEntry();
        }
        chmodSync(extractedPath, 0o600);
        const contents = readFileSync(extractedPath);
        if (!expected.equals(contents)) invalidTarEntry();
        archiveFiles.set(path, contents);
      }
    }
    visit(extractionRoot);

    if (remaining.size !== 0) invalidTarEntry();
    assertPublicPackageContents(archiveFiles);
    if (packDirectory !== undefined) {
      // pnpm checks execute bits even for files outside the manifest's bin map.
      for (const path of fileNames) {
        if (storedArchive.modes.get(path) & 0o100)
          chmodSync(join(extractionRoot, path), 0o700);
      }
      packDaybreak(
        extractionRoot,
        archiveFiles,
        storedArchive.modes,
        packDirectory,
      );
    }
  } finally {
    rmSync(extractionRoot, { force: true, recursive: true });
  }
}

// Keep the separate UTF-8 decoding of headers and padding alongside the raw metadata scan.
assertPublicText(
  storedArchive.metadata.map((part) => part.toString("utf8")).join(""),
);

checkExtractedArchive(expectedPaths);

if (args.length === 1) {
  const smokeScript = daybreak ? "./smoke-daybreak.mjs" : "./smoke-package.mjs";
  const smoke = spawnSync(
    process.execPath,
    [fileURLToPath(new URL(smokeScript, import.meta.url)), archivePath],
    {
      stdio: "inherit",
      timeout: PACKAGE_SMOKE_PROCESS_TIMEOUT_MS,
      killSignal: "SIGKILL",
      windowsHide: true,
    },
  );
  if (smoke.error?.code === "ETIMEDOUT") {
    throw new Error(
      `Installed npm package smoke timed out after ${PACKAGE_SMOKE_PROCESS_TIMEOUT_MS} ms.`,
      { cause: smoke.error },
    );
  }
  if (smoke.error !== undefined) throw smoke.error;
  if (smoke.status !== 0) {
    throw new Error(
      `Installed npm package smoke exited with status ${smoke.status ?? smoke.signal ?? "unknown"}.`,
    );
  }
}

console.log(`Validated ${archive}: ${entries.length} entries.`);
