import { chmod, mkdir, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import { CodexSecurity } from "../src/api.js";
import { main } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("codex-security-cli-output-");
afterEach(fixtures.cleanup);

async function scanFixture() {
  const root = await fixtures.temporaryDirectory();
  const repository = join(root, "repository");
  const output = join(root, "results");
  await mkdir(repository);
  git(repository, "init", "-q");
  await writeFile(join(repository, "app.ts"), "source");
  git(repository, "add", ".");
  git(repository, "commit", "-qm", "fixture");
  const deps = dependencies({
    currentDirectory: repository,
    environment: {
      CODEX_HOME: join(root, "home"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  });
  deps.createSecurity = (config) => new CodexSecurity(config);
  return { root, repository, output, deps };
}

describe("CLI output directory permissions", () => {
  test("identifies the file blocking a nested output directory", async () => {
    const { repository, output, deps } = await scanFixture();
    await writeFile(output, "existing file");
    const requested = join(output, "team", "scan");
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["scan", repository, "--dry-run", "--output-dir", requested],
        deps,
      ),
    ).not.toBe(0);
    expect(cli.stderr.text()).toContain(
      `Scan output parent is not a directory: ${output}\n`,
    );
  });

  test.skipIf(process.platform === "win32")(
    "preflights a caller-owned output directory without changing its permissions",
    async () => {
      const { repository, output, deps } = await scanFixture();
      await mkdir(output);
      await chmod(output, 0o775);
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          ["scan", repository, "--json", "--dry-run", "--output-dir", output],
          deps,
        ),
        cli.stdout.text() + cli.stderr.text(),
      ).toBe(0);
      expect(JSON.parse(cli.stdout.text()).outputDir).toBe(output);
      expect((await stat(output)).mode & 0o777).toBe(0o775);
    },
  );
});
