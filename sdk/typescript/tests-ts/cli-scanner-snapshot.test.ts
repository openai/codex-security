import { expect, test } from "bun:test";
import { $ } from "bun";
import { open, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { resolveScannerDefaults } from "../src/scanner-defaults.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import {
  readScannerBytes,
  readScannerText,
  withScannerInput,
} from "../src/scanner-import.js";
import { dependencies } from "./cli-fixtures.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { expectCliExit } from "./support/cli-expect.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const remote = "https://github.com/example/project";
const codeScanning = "github.com/example/project/code-scanning";
const dependabot = "github.com/example/project/dependabot";
const dependabotReport = Buffer.from(JSON.stringify([githubDependabotAlert()]));
const dependabotPreview = {
  source: { source_key: dependabot },
  findings: [{ source_finding_id: dependabot + "/1" }],
};

async function fixture(remote?: string) {
  const local = await localFindingsFixture({ remote });
  const deps = dependencies({
    currentDirectory: local.repository,
    environment: local.environment,
  });
  return { ...local, deps };
}

test.skipIf(process.platform !== "linux")(
  "a piped report supplies both its source and its findings",
  async () => {
    await using local = await localFindingsFixture({ remote });
    const cli = join(import.meta.dir, "../src/cli.ts");
    const pipe = 'cat | "$@" findings import /dev/stdin --dry-run --json';
    const preview =
      await $`sh -c ${pipe} sh ${process.execPath} ${cli} < ${dependabotReport}`
        .cwd(local.repository)
        .env(local.environment)
        .json();
    expect(preview).toMatchObject(dependabotPreview);
  },
);

test("replacing an export after scanner detection cannot mix the source key and evidence", async () => {
  await using local = await fixture(remote);
  const file = join(local.root, "report.json");
  await writeFile(file, gzipSync(JSON.stringify([importedAlert()])));
  local.deps.prepareLocalExternalImport = async (path, options, settings) => {
    await writeFile(path, dependabotReport);
    return prepareLocalExternalImport(path, options, settings);
  };
  const args = ["findings", "import", file, "--dry-run", "--json"];
  const preview = async () =>
    JSON.parse((await expectCliExit(0, args, local.deps)).stdout);
  const original = await preview();
  expect(original.source.source_key).toBe(codeScanning);
  expect(original.findings[0].source_finding_id).toStartWith(
    codeScanning + "/12/",
  );
  expect(await preview()).toMatchObject(dependabotPreview);
});

test("a report snapshot is isolated from other preparations and released on failure", async () => {
  await using root = await scopedTemporaryDirectory("scanner-snapshot-");
  const file = join(root.path, "report");
  const other = join(root.path, "other");
  await writeFile(file, "original");
  await writeFile(other, "other");
  const ready = Promise.withResolvers<void>();
  let later: Promise<string> | undefined;
  await expect(
    withScannerInput(file, async () => {
      expect(await readScannerText(file)).toBe("original");
      await writeFile(file, "replacement");
      expect(await readScannerText(other)).toBe("other");
      await using handle = await open(file, "r");
      expect((await readScannerBytes(handle)).toString()).toBe("replacement");
      expect(await withScannerInput(file, () => readScannerText(file))).toBe(
        "replacement",
      );
      expect(await readScannerText(file)).toBe("original");
      later = ready.promise.then(() => readScannerText(file));
      throw new Error("cancelled");
    }),
  ).rejects.toThrow("cancelled");
  ready.resolve();
  expect(await later).toBe("replacement");
});

test("the selected filename controls format checks and the remembered key follows its captured target", async () => {
  await using local = await fixture();
  const file = join(local.root, "export.jsonl");
  const alias =
    process.platform === "win32" ? file : join(local.root, "link.json");
  const moved = join(local.root, "moved.json");
  if (alias !== file) {
    await symlink(file, alias);
    await writeFile(file, "");
    const { stderr } = await expectCliExit(
      2,
      ["findings", "import", alias, "--provider", "github", "--dry-run"],
      local.deps,
    );
    expect(stderr).toContain("blank");
  }
  const contents = JSON.stringify([importedAlert()]);
  await writeFile(file, contents);
  const input = {
    checkout: local.repository,
    provider: "github",
    target: "local",
  } as const;
  const key = async (file: string) =>
    (await resolveScannerDefaults({ ...input, file }, local)).sourceKey;
  await withScannerInput(alias, async (sourcePath) => {
    await rename(file, moved);
    if (alias !== file) await symlink(join(local.root, "replacement"), file);
    await writeFile(file, "replacement");
    expect(await readScannerText(alias)).toBe(contents);
    const remember = { sourceKey: "chosen", rememberSource: true };
    const saved = await resolveScannerDefaults(
      { ...input, file: alias, sourcePath, ...remember },
      local,
    );
    await saved.remember!();
  });
  expect(await key(moved)).toBe(codeScanning);
  await rename(moved, file);
  expect(await key(file)).toBe("chosen");
  expect(await key(alias)).toBe("chosen");
});
