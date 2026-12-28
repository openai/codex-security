import { expect, spyOn, test } from "bun:test";
import { $ } from "bun";
import * as fs from "node:fs/promises";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { dependencies } from "./cli-fixtures.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { expectCliExit } from "./support/cli-expect.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { repositoryUrl, row, selection } from "./support/tenable.js";

const remote = "https://github.com/example/project";
const sourceKey = "example/project";
const dependabot = "github.com/example/project/dependabot";
const dependabotReport = Buffer.from(JSON.stringify([githubDependabotAlert()]));
const dependabotPreview = {
  source: { source_key: sourceKey },
  findings: [{ source_finding_id: dependabot + "/1" }],
};

const localImport = (file: string, repository = ".") => [
  "publish",
  "findings",
  file,
  "--to",
  "local",
  "--repository",
  repository,
];

async function fixture(remote?: string) {
  const local = await localFindingsFixture({ remote });
  const deps = dependencies({
    currentDirectory: local.repository,
    environment: local.environment,
  });
  return { ...local, deps };
}

test.skipIf(process.platform !== "linux")(
  "a piped report supplies both reader detection and findings",
  async () => {
    await using local = await localFindingsFixture({ remote });
    const cli = join(import.meta.dir, "../src/cli.ts");
    const pipe =
      'cat | "$@" publish findings /dev/stdin --to local --repository . --source-key example/project --dry-run --json';
    const preview =
      await $`sh -c ${pipe} sh ${process.execPath} ${cli} < ${dependabotReport}`
        .cwd(local.repository)
        .env(local.environment)
        .json();
    expect(preview).toMatchObject(dependabotPreview);
  },
);

test("replacing an export after scanner detection cannot change the previewed evidence", async () => {
  await using local = await fixture(remote);
  const file = join(local.root, "report.json");
  await writeFile(file, gzipSync(JSON.stringify([importedAlert()])));
  local.deps.prepareLocalExternalImport = async (path, options, settings) => {
    await writeFile(path, dependabotReport);
    return prepareLocalExternalImport(path, options, settings);
  };
  const args = [
    ...localImport(file),
    "--source-key",
    sourceKey,
    "--dry-run",
    "--json",
  ];
  const preview = async () =>
    JSON.parse((await expectCliExit(0, args, local.deps)).stdout);
  const original = await preview();
  expect(original.source.source_key).toBe(sourceKey);
  expect(original.findings[0].source_finding_id).toStartWith(
    "github.com/example/project/code-scanning/12/",
  );
  expect(await preview()).toMatchObject(dependabotPreview);
});

test("auto-detection keeps a local import bound to the checkout selected before the read", async () => {
  await using local = await fixture(remote);
  await using other = await fixture(remote);
  const link = join(local.root, "selected");
  const linkType = process.platform === "win32" ? "junction" : "dir";
  await fs.symlink(local.repository, link, linkType);
  const file = join(link, "report.json");
  await writeFile(file, dependabotReport);
  const args = [...localImport(file, link), "--source-key", sourceKey];
  const preview = await expectCliExit(
    0,
    [...args, "--dry-run", "--json"],
    local.deps,
  );
  expect(JSON.parse(preview.stdout)).toMatchObject({
    ...dependabotPreview,
    repository: local.repository,
  });

  local.deps.prepareLocalExternalImport = async () => {
    throw new Error("Reader reached a different checkout");
  };
  const read = fs.readFile;
  using _read = spyOn(fs, "readFile").mockImplementation((async (
    ...args: Parameters<typeof read>
  ) => {
    const bytes = await read(...args);
    if (args[0] === file) {
      await fs.unlink(link);
      await fs.symlink(other.repository, link, linkType);
    }
    return bytes;
  }) as typeof read);
  const result = await expectCliExit(2, [...args, "--yes"], local.deps);
  expect(result.stderr).toContain(
    "Repository path changed while reading external findings",
  );
  await expect(fs.access(local.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
});

test("reusing a path for another Tenable asset never reuses the previous source key", async () => {
  await using local = await fixture(repositoryUrl);
  const file = join(local.root, "report.json");
  const args = [
    ...localImport(file),
    "--source-repository-url",
    repositoryUrl,
    "--dry-run",
    "--json",
  ];
  await writeFile(file, JSON.stringify({ ...selection, findings: [row] }));
  const first = await expectCliExit(
    0,
    [...args, "--source-key", "tenant/asset-a"],
    local.deps,
  );
  expect(JSON.parse(first.stdout).source).toMatchObject({
    provider: "tenable",
    source_key: "tenant/asset-a",
  });
  const next = "10000000-0000-4000-8000-000000000002";
  await writeFile(
    file,
    JSON.stringify({
      ...selection,
      asset: { ...selection.asset, asset_id: next },
      findings: [{ ...row, asset_id: next }],
    }),
  );
  const missing = await expectCliExit(2, args, local.deps);
  expect(missing.stderr).toContain("Missing required option --source-key.");
  const second = await expectCliExit(
    0,
    [...args, "--source-key", "tenant/asset-b"],
    local.deps,
  );
  expect(JSON.parse(second.stdout).source.source_key).toBe("tenant/asset-b");
});
