import { expect, test } from "bun:test";
import { $ } from "bun";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { dependencies } from "./cli-fixtures.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { expectCliExit } from "./support/cli-expect.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import { importedAlert } from "./support/github-import-fixtures.js";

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
