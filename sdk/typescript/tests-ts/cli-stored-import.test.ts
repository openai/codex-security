import { expect, test } from "bun:test";
import { rm, writeFile } from "node:fs/promises";
import example from "../../../examples/tenzai/findings.json";
import { main } from "../src/cli.js";
import { listLocalFindingPublications } from "../src/external-findings-local.js";
import { SCANNER_IMPORT_MEDIA_TYPE } from "../src/external-import-contract.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { createCliTest } from "./support/cli-run.js";
import { createPublicationFixture } from "./support/publication-fixture.js";

const publication = createPublicationFixture();
const remote = "https://github.com/example/project";
const finding = example[0]!;
const sourceKey = "example/application/test";

async function fixture(
  local: Awaited<ReturnType<typeof localFindingsFixture>>,
) {
  const cloud = await publication([finding], remote);
  cloud.state.mediaType = SCANNER_IMPORT_MEDIA_TYPE;
  cloud.state.catalogHeaders["Codex-Security-Import-Scope"] = "personal";
  const environment = {
    ...local.environment,
    CODEX_HOME: cloud.environment.CODEX_HOME,
  };
  async function run(args: string[], exit = 0, cwd = local.repository) {
    const cli = createCliTest(main);
    const code = await cli.runCli([...args, "--format", "json"], {
      ...cloud.cliDeps,
      currentDirectory: () => cwd,
      environment,
    });
    expect(code, cli.stderr.text()).toBe(exit);
    if (exit !== 0 && !cli.stdout.text()) return { error: cli.stderr.text() };
    return JSON.parse(cli.stdout.text());
  }
  const save = () =>
    run([
      "publish",
      "findings",
      cloud.file,
      "--to",
      "local",
      "--repository",
      ".",
      "--provider",
      "tenzai",
      "--source-key",
      sourceKey,
      "--source-repository-url",
      remote,
      "--yes",
    ]);
  const saved = await save();
  expect(saved.importId).toEqual(expect.any(String));
  const publish = [
    "publish",
    "findings",
    "--import-id",
    saved.importId,
    "--to",
    "cloud",
    "--repository",
    "repo-example",
  ];
  return { cloud, environment, run, save, saved, publish };
}

test("the CLI publishes an import after the scanner export is removed and records the receipt", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, environment, run, saved, publish } = await fixture(local);
  await rm(cloud.file);
  expect(await run(["findings", "imported", "--imports"])).toMatchObject({
    imports: [
      { importId: saved.importId, provider: "tenzai", sourceKey, count: 1 },
    ],
  });
  expect(cloud.state.catalogReads).toBe(0);
  expect(await run([...publish, "--dry-run"])).toMatchObject({
    dryRun: true,
    importId: saved.importId,
    source: { provider: "tenzai", source_key: sourceKey },
    destination: { id: "repo-example" },
    findings: [
      { source_finding_id: finding.id, evidence: { source_data: { finding } } },
    ],
  });
  expect(await run(publish, 2)).toMatchObject({
    error: expect.stringContaining("confirmation"),
  });
  expect(cloud.posts).toHaveLength(0);
  const result = await run([...publish, "--yes"]);
  expect(result).toMatchObject({ status: "complete", verified: 1 });
  expect(cloud.posts).toHaveLength(1);
  expect(cloud.reports.get(finding.id)?.evidence.source_data).toMatchObject({
    finding,
  });
  expect(
    await listLocalFindingPublications(
      { repository: local.repository },
      { environment },
    ),
  ).toMatchObject([
    {
      id: saved.findings[0].id,
      version: 1,
      receiptId: result.receipts[0].id,
      outcome: "created",
      destinationId: "repo-example",
    },
  ]);
});

test("stored CLI uploads reject a different checkout or superseded finding version before contacting Cloud", async () => {
  await using local = await localFindingsFixture({ remote });
  await using other = await localFindingsFixture({ remote });
  const { cloud, run, save, publish } = await fixture(local);
  const command = [...publish, "--yes"];
  expect(await run(command, 2, other.repository)).toMatchObject({
    status: "failed",
  });
  await writeFile(
    cloud.file,
    JSON.stringify([{ ...finding, name: "Updated finding" }]),
  );
  expect((await save()).counts.updated).toBe(1);
  expect(await run(command, 2)).toMatchObject({
    error: expect.stringContaining("changed"),
  });
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("the CLI cannot mix an import ID with a file, reader options or a local destination", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run, publish } = await fixture(local);
  for (const extra of [
    [cloud.file],
    ["--provider", "tenzai"],
    ["--source-key", sourceKey],
    ["--source-repository-url", remote],
    ["--inspector-project-arn", "project"],
    ["--trivy-scan-root", "."],
  ]) {
    const args = [...publish];
    args.splice(2, 0, ...extra);
    expect(await run([...args, "--yes"], 2)).toMatchObject({
      error: expect.stringContaining("--import-id"),
    });
  }
  expect(
    await run(
      publish.map((arg) => (arg === "cloud" ? "local" : arg)),
      2,
    ),
  ).toMatchObject({ error: expect.stringContaining("--import-id") });
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("findings import stays offline and upload accepts either the report or its saved batch", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run, saved } = await fixture(local);
  const file = [
    cloud.file,
    "--provider",
    "tenzai",
    "--source-key",
    sourceKey,
    "--source-repository-url",
    remote,
  ];
  const save = ["findings", "import", ...file];
  expect(await run([...save, "--dry-run"])).toMatchObject({
    dryRun: true,
    repository: local.repository,
  });
  const batch = await run([...save, "--yes"]);
  expect(batch.importId).toEqual(expect.any(String));
  expect(batch.importId).not.toEqual(saved.importId);
  expect(cloud.state.catalogReads).toBe(0);
  const upload = ["findings", "upload", "--repository", "repo-example"];
  const preview = await run([...upload, ...file, "--dry-run"]);
  expect(preview.dryRun).toBe(true);
  await rm(cloud.file);
  const selected = [...upload, "--import-id", batch.importId];
  expect((await run([...selected, "--dry-run"])).findings).toEqual(
    preview.findings,
  );
  expect(cloud.posts).toHaveLength(0);
  expect(await run([...selected, "--yes"])).toMatchObject({
    status: "complete",
    verified: 1,
    importId: batch.importId,
  });
  expect(cloud.posts).toHaveLength(1);
});

test("a destination flag cannot change a findings verb", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run, saved } = await fixture(local);
  for (const [verb, destination] of [
    ["import", "cloud"],
    ["upload", "local"],
  ] as const) {
    await run(
      [
        "findings",
        verb,
        "--to",
        destination,
        "--repository",
        "repo-example",
        "--import-id",
        saved.importId,
        "--yes",
      ],
      2,
    );
  }
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("implicit scanner and repository still require a reviewed source and explicit automation target", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run } = await fixture(local);
  const file = [cloud.file, "--source-repository-url", remote];
  const save = ["findings", "import", ...file];
  const mapping = ["--source-key", sourceKey, "--remember-source"];
  expect(await run([...save, ...mapping, "--dry-run"])).toMatchObject({
    source: { provider: "tenzai", source_key: sourceKey },
  });
  expect((await run([...save, "--dry-run"], 2)).error).toContain(
    "--source-key",
  );
  const saved = await run([...save, ...mapping, "--yes"]);
  expect((await run([...save, "--dry-run"])).source.source_key).toBe(sourceKey);
  expect(cloud.state.catalogReads).toBe(0);
  const upload = ["findings", "upload", "--import-id", saved.importId];
  expect((await run([...upload, "--yes"], 2)).error).toContain("--repository");
  expect(cloud.state.catalogReads).toBe(0);
  expect((await run([...upload, "--dry-run"])).destination.id).toBe(
    "repo-example",
  );
  expect(cloud.posts).toHaveLength(0);
});
