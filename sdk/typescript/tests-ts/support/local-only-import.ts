import { expect, mock } from "bun:test";
import { join } from "node:path";
import { main } from "../../src/cli.js";
import type { ExternalFindings } from "../../src/external-findings.js";
import {
  type NormalizedExternalPublicationOptions,
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
} from "../../src/external-findings-publish.js";
import type { LOCAL_ONLY_PROVIDERS } from "../../src/external-findings-read.js";
import type { localReportFixture } from "../external-findings-local-helpers.js";
import { dependencies } from "../cli-fixtures.js";
import { createCliTest } from "./cli-run.js";
import { writeJson } from "./json.js";
import { scopedTemporaryDirectory } from "./temporary-directories.js";

type Source = {
  provider: keyof typeof LOCAL_ONLY_PROVIDERS | "crowdstrike" | "tenable";
  sourceKey: string;
  sourceRepositoryUrl?: string;
};

export function fileReader(
  read: (file: string, url: string) => Promise<ExternalFindings>,
  source: Required<Source>,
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
  read = 1,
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
      ...(sourceRepositoryUrl
        ? [`--source-repository-url=${sourceRepositoryUrl}`]
        : []),
      `--repository=${repository}`,
    ],
    dependencies({ environment }),
  );
  expect(code, cli.stderr.text()).toBe(0);
  const preview = JSON.parse(cli.stdout.text());
  expect(preview).toMatchObject({
    dryRun: true,
    source: { provider, source_key: sourceKey },
    read,
    excluded: [],
  });
  expect(preview.findings).toHaveLength(1);

  return preview;
}

export async function localOnlyPreview(
  fixture: Awaited<ReturnType<typeof localReportFixture>>,
  source: Source & { provider: keyof typeof LOCAL_ONLY_PROVIDERS },
  read = 1,
) {
  const preview = await localPreview(fixture, source, read);
  const { file, repository, environment } = fixture;
  const unexpected = mock(async () => {
    throw new Error("Unexpected Cloud access");
  });
  const deps = { environment, credentials: unexpected, fetch: unexpected };
  // Untyped callers can pass any provider. Reject before opening the input.
  const options = {
    ...source,
    repository,
  } as unknown as NormalizedExternalPublicationOptions;
  const empty = { read: 0, findings: [], excluded: [] };
  const message = "require a local import";
  await expect(
    prepareExternalPublication(file + ".missing", options, deps),
  ).rejects.toThrow(message);
  await expect(
    prepareNormalizedExternalPublication(empty, options, deps),
  ).rejects.toThrow(message);
  // Either the report or one retained native row is sufficient to detect relabeling.
  for (const input of [
    { ...empty, report: preview.report },
    { read: 1, findings: preview.findings, excluded: [] },
  ])
    await expect(
      prepareNormalizedExternalPublication(
        input,
        { ...options, provider: "wiz" },
        deps,
      ),
    ).rejects.toThrow(message);
  expect(unexpected).not.toHaveBeenCalled();
  return preview;
}
