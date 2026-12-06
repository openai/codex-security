import { expect } from "bun:test";
import { join } from "node:path";
import { main } from "../../src/cli.js";
import type { ExternalFindings } from "../../src/external-findings.js";
import type { localReportFixture } from "../external-findings-local-helpers.js";
import { dependencies } from "../cli-fixtures.js";
import { createCliTest } from "./cli-run.js";
import { writeJson } from "./json.js";
import { scopedTemporaryDirectory } from "./temporary-directories.js";

type Source = {
  provider: "tenable" | "tenzai" | "crowdstrike";
  sourceKey: string;
  sourceRepositoryUrl: string;
};

export function fileReader(
  read: (file: string, url: string) => Promise<ExternalFindings>,
  source: Source,
) {
  return async (report: unknown) => {
    await using directory = await scopedTemporaryDirectory(
      source.provider + "-",
    );
    const path = join(directory.path, "report.json");
    await writeJson(path, report);
    return await read(path, source.sourceRepositoryUrl);
  };
}

export async function localPreview(
  {
    file,
    repository,
    environment,
  }: Awaited<ReturnType<typeof localReportFixture>>,
  source: Source,
): Promise<ExternalFindings> {
  const { provider, sourceKey, sourceRepositoryUrl } = source;
  const cli = createCliTest(main);
  const code = await cli.runCli(
    [
      "publish",
      "findings",
      file,
      "--to=local",
      "--dry-run",
      "--format=json",
      `--provider=${provider}`,
      `--source-key=${sourceKey}`,
      `--source-repository-url=${sourceRepositoryUrl}`,
      `--repository=${repository}`,
    ],
    dependencies({ environment }),
  );
  expect(code, cli.stderr.text()).toBe(0);
  const preview = JSON.parse(cli.stdout.text());
  expect(preview).toMatchObject({
    dryRun: true,
    source: { provider, source_key: sourceKey },
    read: 1,
    excluded: [],
  });
  expect(preview.findings).toHaveLength(1);

  return preview;
}
