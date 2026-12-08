import { expect, test } from "bun:test";
import { $ } from "bun";
import { open, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { main } from "../src/cli.js";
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
import { createCliTest } from "./support/cli-run.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "linux")(
  "a piped report supplies both its source and its findings",
  async () => {
    await using local = await localFindingsFixture({
      remote: "https://github.com/example/project",
    });
    const cli = join(import.meta.dir, "../src/cli.ts");
    const pipe = 'cat | "$@" findings import /dev/stdin --dry-run --json';
    const report = Buffer.from(JSON.stringify([githubDependabotAlert()]));
    const preview =
      await $`sh -c ${pipe} sh ${process.execPath} ${cli} < ${report}`
        .cwd(local.repository)
        .env(local.environment)
        .json();
    const key = "github.com/example/project/dependabot";
    expect(preview).toMatchObject({
      source: { source_key: key },
      findings: [{ source_finding_id: key + "/1" }],
    });
  },
);

test("replacing an export after scanner detection cannot mix the source key and evidence", async () => {
  await using local = await localFindingsFixture({
    remote: "https://github.com/example/project",
  });
  const file = join(local.root, "report.json");
  await writeFile(file, gzipSync(JSON.stringify([importedAlert()])));
  const deps = dependencies({
    currentDirectory: local.repository,
    environment: local.environment,
  });
  deps.prepareLocalExternalImport = async (path, options, settings) => {
    await writeFile(path, JSON.stringify([githubDependabotAlert()]));
    return prepareLocalExternalImport(path, options, settings);
  };
  async function preview() {
    const cli = createCliTest(main);
    const code = await cli.runCli(
      ["findings", "import", file, "--dry-run", "--json"],
      deps,
    );
    expect(code, cli.stderr.text()).toBe(0);
    return JSON.parse(cli.stdout.text());
  }
  const original = await preview();
  expect(original.source.source_key).toBe(
    "github.com/example/project/code-scanning",
  );
  expect(original.findings[0].source_finding_id).toStartWith(
    original.source.source_key + "/",
  );
  const next = await preview();
  expect(next.source.source_key).toBe("github.com/example/project/dependabot");
  expect(next.findings[0].source_finding_id).toBe(
    next.source.source_key + "/1",
  );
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
  await using local = await localFindingsFixture();
  const file = join(local.root, "export.jsonl");
  const alias =
    process.platform === "win32" ? file : join(local.root, "link.json");
  if (alias !== file) {
    await symlink(file, alias);
    await writeFile(file, "");
    const { stderr } = await expectCliExit(
      2,
      ["findings", "import", alias, "--provider", "github", "--dry-run"],
      dependencies({
        currentDirectory: local.repository,
        environment: local.environment,
      }),
    );
    expect(stderr).toContain("blank");
  }
  const moved = join(local.root, "moved.json");
  const contents = JSON.stringify([importedAlert()]);
  await writeFile(file, contents);
  const settings = { environment: local.environment };
  const input = {
    file,
    checkout: local.repository,
    provider: "github" as const,
  };
  await withScannerInput(alias, async (sourcePath) => {
    await rename(file, moved);
    await writeFile(file, "replacement");
    expect(await readScannerText(alias)).toBe(contents);
    const saved = await resolveScannerDefaults(
      {
        ...input,
        file: alias,
        sourcePath,
        sourceKey: "chosen",
        rememberSource: true,
      },
      settings,
    );
    await saved.remember!();
  });
  expect(
    (await resolveScannerDefaults({ ...input, file: moved }, settings))
      .sourceKey,
  ).toBe("github.com/example/project/code-scanning");
  await rename(moved, file);
  expect((await resolveScannerDefaults(input, settings)).sourceKey).toBe(
    "chosen",
  );
});
