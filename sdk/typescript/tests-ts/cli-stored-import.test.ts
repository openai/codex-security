import { expect, spyOn, test } from "bun:test";
import { hash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import * as fs from "node:fs/promises";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import tenzai from "../../../examples/tenzai/findings.json";
import { listLocalFindingPublications } from "../src/external-findings-local.js";
import { prepareExternalPublication } from "../src/external-findings-publish.js";
import { prepareStoredFindingsPublication } from "../src/stored-findings-publication.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { expectCliExit } from "./support/cli-expect.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { opengrepJson } from "./support/opengrep-import-fixtures.js";
import {
  createPublicationFixture,
  publicationFailure,
} from "./support/publication-fixture.js";
import { row, selection } from "./support/tenable.js";

const publication = createPublicationFixture();
const remote = "https://github.com/example/project";
const finding = importedAlert();
const sourceKey = "example/application/test";

async function fixture(
  local: Awaited<ReturnType<typeof localFindingsFixture>>,
  provider?: "tenzai" | "opengrep" | "github",
  report: unknown = [finding],
) {
  const cloud = await publication(report, remote);
  const environment = {
    ...local.environment,
    CODEX_HOME: cloud.environment.CODEX_HOME,
  };
  function invoke(args: string[], exit = 0, cwd = local.repository) {
    return expectCliExit(exit, args, {
      ...cloud.cliDeps,
      currentDirectory: () => cwd,
      environment,
    });
  }
  async function run(args: string[], exit = 0, cwd = local.repository) {
    const { stdout, stderr } = await invoke(
      [...args, "--format", "json"],
      exit,
      cwd,
    );
    if (exit !== 0 && !stdout) return { error: stderr };
    return JSON.parse(stdout);
  }
  const file = [
    cloud.file,
    ...(provider ? ["--provider", provider] : []),
    "--source-key",
    sourceKey,
    "--source-repository-url",
    remote,
  ];
  const importFile = ["publish", "findings", ...file, "--to", "local"];
  const save = () => run([...importFile, "--repository", ".", "--yes"]);
  const saved = await save();
  expect(saved.importId).toEqual(expect.any(String));
  const upload = [
    "publish",
    "findings",
    "--to",
    "cloud",
    "--repository",
    "repo-example",
  ];
  const publishImport = (id: string) => [...upload, "--import-id", id];
  const publish = publishImport(saved.importId);
  const history = () =>
    listLocalFindingPublications(
      { repository: local.repository },
      { environment },
    );
  const previewFile = () => run([...upload, ...file, "--dry-run"]);
  return {
    previewFile,
    history,
    cloud,
    environment,
    previewText: async () => (await invoke([...publish, "--dry-run"])).stderr,
    run,
    save,
    saved,
    publish,
    publishImport,
    publishFile: [...upload, ...file],
  };
}

const deployment = "https://cloud.example.test";

test("a same-remote replacement cannot publish path-only imports", async () => {
  await using local = await localFindingsFixture({ remote });
  await using other = await localFindingsFixture({ remote });
  const f = await fixture(local);
  const { repository } = local;
  const { provider, sourceFindingId, version } = f.saved.findings[0];
  const key = [repository, provider, sourceKey, sourceFindingId];
  const id = "ext_" + hash("sha256", JSON.stringify(key));
  // Restore the v95 schema and path-based IDs while retaining the CLI's actual report and provenance.
  using db = new DatabaseSync(join(local.stateDirectory, "workbench.sqlite3"));
  db.exec(`BEGIN;
    PRAGMA defer_foreign_keys = ON;
    DROP TABLE external_finding_checkouts;
    DELETE FROM schema_migrations WHERE version = 96;`);
  db.prepare("UPDATE external_source_reports SET repository = ?, id = ?").run(
    repository,
    id,
  );
  db.prepare("UPDATE external_finding_imports SET repository = ?").run(
    repository,
  );
  db.prepare("UPDATE external_finding_import_members SET finding_id = ?").run(
    id,
  );
  db.exec("COMMIT");
  const legacy = () =>
    db
      .prepare(
        `SELECT f.*, m.import_id, m.version AS pinned_version
         FROM external_source_reports f JOIN external_finding_import_members m
         ON m.finding_id = f.id WHERE m.import_id = ?`,
      )
      .get(f.saved.importId);
  const original = legacy();
  expect(original).toMatchObject({ id, repository });
  await fs.rename(repository, join(local.root, "original"));
  await fs.rename(other.repository, repository);
  using request = spyOn(f.cloud.cliDeps, "cloudFetch");
  async function refuseLegacy() {
    expect((await f.run([...f.publish, "--yes"], 2)).status).toBe("failed");
    await expect(
      prepareStoredFindingsPublication(
        { repository, findings: [{ id, version }] },
        { repository: "repo-example" },
        { environment: f.environment, fetch: f.cloud.cliDeps.cloudFetch },
      ),
    ).rejects.toThrow();
    expect(request).not.toHaveBeenCalled();
    expect(await f.history()).toEqual([]);
  }
  await refuseLegacy();
  const fresh = await f.save();
  expect(fresh.counts.created).toBe(1);
  expect(fresh.findings[0].id).not.toBe(id);
  await refuseLegacy();
  const result = await f.run([...f.publishImport(fresh.importId), "--yes"]);
  expect(result.verified).toBe(1);
  expect(f.cloud.posts).toHaveLength(1);
  expect(await f.history()).toMatchObject([
    { id: fresh.findings[0].id, receiptId: result.receipts[0].id },
  ]);
  expect(legacy()).toEqual(original);
  expect(
    db.prepare("SELECT finding_id FROM external_finding_publications").all(),
  ).toEqual([{ finding_id: fresh.findings[0].id }]);
});

test.each(["local", "cloud"])(
  "auto-detection preserves the %s destination selected before reading the report",
  async (target) => {
    await using local = await localFindingsFixture({ remote });
    const cloud = await publication([finding], remote);
    const other = join(local.root, "other-state");
    const environment = {
      ...local.environment,
      CODEX_HOME: cloud.environment.CODEX_HOME,
      CODEX_SECURITY_CLOUD_BASE_URL: deployment,
    };
    const read = fs.readFile;
    using _read = spyOn(fs, "readFile").mockImplementation((async (
      ...args: Parameters<typeof read>
    ) => {
      const bytes = await read(...args);
      if (args[0] === cloud.file) {
        environment.CODEX_SECURITY_STATE_DIR = other;
        environment.CODEX_SECURITY_CLOUD_BASE_URL =
          "https://other.example.test";
      }
      return bytes;
    }) as typeof read);
    await expectCliExit(
      0,
      [
        "publish",
        "findings",
        cloud.file,
        "--to",
        target,
        "--repository",
        target === "local" ? local.repository : "repo-example",
        "--source-key",
        sourceKey,
        "--yes",
        "--json",
      ],
      {
        ...cloud.cliDeps,
        environment,
        cloudFetch(url, init) {
          expect(new URL(url).origin).toBe(deployment);
          return cloud.deps.fetch(url, init);
        },
      },
    );
    expect(environment.CODEX_SECURITY_STATE_DIR).toBe(other);
    await fs.access(local.stateDirectory);
    await expect(fs.access(other)).rejects.toMatchObject({ code: "ENOENT" });
    expect(cloud.posts).toHaveLength(target === "cloud" ? 1 : 0);
  },
);

test("stored publication captures the destination, transport and receipt store before reading the workbench", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, environment, history, saved } = await fixture(local);
  const options = { repository: "repo-example" };
  const refs = [{ url: remote }];
  const other = join(local.root, "other-state");
  const deps = {
    environment: { ...environment, CODEX_SECURITY_CLOUD_BASE_URL: deployment },
    sourceRepositories: refs,
    credentials: async () => ({
      account_id: cloud.state.accountId,
      access_token: "synthetic-token",
    }),
    fetch(url: string, init: RequestInit) {
      expect(new URL(url).origin).toBe(deployment);
      return cloud.deps.fetch(url, init);
    },
  };
  const preparing = prepareStoredFindingsPublication(
    { repository: local.repository, importId: saved.importId },
    options,
    deps,
  );
  options.repository = "other";
  refs[0]!.url = "https://github.com/example/other";
  deps.environment.CODEX_SECURITY_STATE_DIR = other;
  deps.environment.CODEX_SECURITY_CLOUD_BASE_URL = "https://other.example.test";
  deps.credentials = async () => {
    throw new Error("Unexpected login");
  };
  deps.fetch = async () => {
    throw new Error("Unexpected transport");
  };
  const { groups } = await preparing;
  const group = groups[0]!;
  expect(group.preview.destination.id).toBe("repo-example");
  expect((await group.publish(group.reviewId)).verified).toBe(1);
  expect(await history()).toMatchObject([
    { id: saved.findings[0].id, cloudApiUrl: deployment + "/external" },
  ]);
  await expect(fs.access(other)).rejects.toMatchObject({ code: "ENOENT" });
});

test.each(["file", "stored"])(
  "a %s publication refuses a redirected state link and keeps in-flight receipts in the selected state",
  async (input) => {
    await using local = await localFindingsFixture({ remote });
    const { cloud, environment, history, saved } = await fixture(local);
    const link = join(local.root, "selected-state");
    const other = join(local.root, "other-state");
    await fs.mkdir(other, { mode: 0o700 });
    const type = process.platform === "win32" ? "junction" : "dir";
    async function redirect(path: string) {
      await fs.unlink(link);
      await fs.symlink(path, link, type);
    }
    await fs.symlink(local.stateDirectory, link, type);
    const deps = {
      environment: { ...environment, CODEX_SECURITY_STATE_DIR: link },
      async fetch(url: string, init: RequestInit) {
        if (init.method === "POST") await redirect(other);
        return cloud.deps.fetch(url, init);
      },
    };
    const options = { repository: "repo-example" };
    async function prepare() {
      if (input === "file")
        return prepareExternalPublication(
          cloud.file,
          { ...options, provider: "github", sourceKey },
          deps,
        );
      const { groups } = await prepareStoredFindingsPublication(
        { repository: local.repository, importId: saved.importId },
        options,
        deps,
      );
      const group = groups[0]!;
      return { publish: () => group.publish(group.reviewId) };
    }
    const prepared = await prepare();
    await redirect(other);
    await expect(prepared.publish()).rejects.toThrow("state directory changed");
    expect(cloud.posts).toHaveLength(0);
    expect(await fs.readdir(other)).toEqual([]);
    await redirect(local.stateDirectory);
    expect((await prepared.publish()).verified).toBe(1);
    expect(await fs.readdir(other)).toEqual([]);
    expect(await history()).toHaveLength(input === "stored" ? 1 : 0);
  },
);

test("a prepared group checks its checkout before upload and before recording receipts", async () => {
  await using local = await localFindingsFixture({ remote });
  await using replacement = await localFindingsFixture({ remote });
  const { saved, cloud, environment, history } = await fixture(local);
  const original = join(local.root, "original");
  let replaceDuringUpload = false;
  async function swap() {
    await fs.rename(local.repository, original);
    await fs.rename(replacement.repository, local.repository);
  }
  async function restore() {
    await fs.rename(local.repository, replacement.repository);
    await fs.rename(original, local.repository);
  }
  const { groups } = await prepareStoredFindingsPublication(
    { repository: local.repository, importId: saved.importId },
    { repository: "repo-example" },
    {
      environment,
      async fetch(url, init) {
        const response = await cloud.deps.fetch(url, init);
        if (replaceDuringUpload && init.method === "POST") await swap();
        return response;
      },
    },
  );
  const group = groups[0]!;
  const publish = () => group.publish(group.reviewId);
  await swap();
  await expect(publish()).rejects.toThrow("Repository path changed");
  expect(cloud.posts).toHaveLength(0);
  await restore();
  replaceDuringUpload = true;
  await expect(publish()).rejects.toThrow("Repository path changed");
  expect(cloud.posts).toHaveLength(1);
  await restore();
  expect(await history()).toEqual([]);
  const result = await publish();
  expect(result.verified).toBe(1);
  expect(cloud.posts).toHaveLength(1);
  expect(await history()).toMatchObject([
    { id: saved.findings[0].id, receiptId: result.receipts[0]!.id },
  ]);
});

test.each(["file", "stored"])(
  "--yes refuses a pending %s upload after an account switch and resumes it on return",
  async (input) => {
    await using local = await localFindingsFixture({ remote });
    const { cloud, run, publish, publishFile, history } = await fixture(local);
    const command = input === "file" ? publishFile : publish;
    const { accountId, accessToken } = cloud.state;
    cloud.state.loseResponse = true;
    const interrupted = await run([...command, "--yes"], 2);
    expect(interrupted.status).toBe("interrupted");
    const pending = interrupted.savedSubmission;
    const bytes = await readFile(pending, "utf8");
    expect(bytes).not.toContain(accessToken);
    const lookups = cloud.state.sourceLookups.length;
    await cloud.signIn("second-account", "second-token");
    const refused = await run([...command, "--yes"], 2);
    expect(refused.status).toBe("failed");
    expect(refused.error).toContain("another Cloud account");
    expect(refused.error).not.toContain("second-token");
    expect(cloud.state.sourceLookups).toHaveLength(lookups);
    expect(await run([...command, "--yes", "--dry-run"])).toMatchObject({
      accountId: "second-account",
      resumed: false,
    });
    expect(await readFile(pending, "utf8")).toBe(bytes);
    expect(cloud.posts).toHaveLength(1);
    expect(await history()).toEqual([]);
    await cloud.signIn(accountId, accessToken);
    expect(await run([...command, "--yes"])).toMatchObject({
      status: "complete",
      verified: 1,
    });
    expect(cloud.posts).toEqual([cloud.posts[0]!, cloud.posts[0]!]);
    expect((await history()).map((entry) => entry.accountId)).toEqual(
      input === "stored" ? [accountId] : [],
    );
    await expect(fs.access(pending)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test.each([
  "lost response",
  "failed readback",
  "lost response and account switch",
])(
  "--yes keeps an interrupted import with the original checkout and account after a %s",
  async (failure) => {
    await using local = await localFindingsFixture({ remote });
    await using replacement = await localFindingsFixture({ remote });
    const f = await fixture(local);
    const { cloud } = f;
    const acknowledged = failure === "failed readback";
    const switched = failure === "lost response and account switch";
    const command = [...f.publish, "--yes"];
    cloud.state.loseResponse = !acknowledged;
    cloud.state.brokenReadback = acknowledged;
    const interrupted = await f.run(command, 2);
    expect(interrupted.status).toBe("interrupted");
    expect(cloud.posts).toHaveLength(1);
    const pending = interrupted.savedSubmission;
    const bytes = await readFile(pending, "utf8");
    expect(bytes).not.toContain(cloud.state.accessToken);
    const request = cloud.posts[0]!;
    const original = join(local.root, "original");
    await fs.rename(local.repository, original);
    await fs.rename(replacement.repository, local.repository);
    cloud.state.brokenReadback = false;
    const current = switched ? await publication([finding], remote) : cloud;
    if (switched) {
      await current.signIn("second-account", "second-token");
      f.environment.CODEX_HOME = current.environment.CODEX_HOME;
      cloud.cliDeps.cloudFetch = current.deps.fetch;
    }
    const fresh = await f.save();
    expect(fresh.importId).not.toBe(f.saved.importId);
    expect(fresh.findings[0].id).not.toBe(f.saved.findings[0].id);
    const replacementImport = f.publishImport(fresh.importId);
    expect(await f.run([...replacementImport, "--dry-run"])).toMatchObject({
      resumed: false,
      accountId: current.state.accountId,
    });
    for (const args of [replacementImport, f.publishFile]) {
      const result = await f.run([...args, "--yes"], 2);
      expect(result.status).toBe("failed");
      expect(result.error).toContain(
        switched ? "another Cloud account" : "checkout",
      );
    }
    expect(cloud.posts).toEqual([request]);
    if (switched) expect(current.posts).toHaveLength(0);
    expect(await f.history()).toEqual([]);
    expect(await readFile(pending, "utf8")).toBe(bytes);

    await fs.rename(local.repository, replacement.repository);
    await fs.rename(original, local.repository);
    f.environment.CODEX_HOME = cloud.environment.CODEX_HOME;
    cloud.cliDeps.cloudFetch = cloud.deps.fetch;
    expect((await f.run([...f.publish, "--dry-run"])).resumed).toBe(true);
    expect((await f.run(command)).verified).toBe(1);
    expect(cloud.posts).toEqual(acknowledged ? [request] : [request, request]);
    expect(await f.history()).toMatchObject([
      { id: f.saved.findings[0].id, receiptId: JSON.parse(request).request_id },
    ]);
    await expect(fs.access(pending)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test.each(["same", "switched"])(
  "--yes refuses reordered and split pending imports under the %s account",
  async (account) => {
    await using local = await localFindingsFixture({ remote });
    await using replacement = await localFindingsFixture({ remote });
    function alert(number: number) {
      const url = remote + "/security/code-scanning/" + number;
      return {
        ...finding,
        number,
        url,
        alert: { ...finding.alert, number, html_url: url },
      };
    }
    const first = alert(12);
    const second = alert(13);
    const unrelated = alert(14);
    const f = await fixture(local, "github", [first, second]);
    const { cloud } = f;
    cloud.state.loseResponse = true;
    const interrupted = await f.run([...f.publish, "--yes"], 2);
    expect(interrupted.status).toBe("interrupted");
    const pending = interrupted.savedSubmission;
    const bytes = await readFile(pending, "utf8");
    const original = join(local.root, "original");
    await fs.rename(local.repository, original);
    await fs.rename(replacement.repository, local.repository);
    const current =
      account === "switched" ? await publication([], remote) : cloud;
    if (current !== cloud) {
      await current.signIn("second-account", "second-token");
      f.environment.CODEX_HOME = current.environment.CODEX_HOME;
      cloud.cliDeps.cloudFetch = current.deps.fetch;
    }
    const request = cloud.posts[0]!;
    const posts = current.posts.length;
    const lookups = current.state.sourceLookups.length;
    // Include a pending finding after a new one to rule out partial uploads.
    for (const rows of [
      [second, first],
      [first],
      [second],
      [unrelated, second],
    ]) {
      await writeFile(cloud.file, JSON.stringify(rows));
      const saved = await f.save();
      for (const args of [f.publishImport(saved.importId), f.publishFile]) {
        const result = await f.run([...args, "--yes"], 2);
        expect(result.status).toBe("failed");
        expect(result.error).toContain(
          account === "switched" ? "another Cloud account" : "checkout",
        );
      }
    }
    expect(current.posts).toHaveLength(posts);
    expect(current.state.sourceLookups).toHaveLength(lookups);
    expect(cloud.posts).toEqual([request]);
    expect(await f.history()).toEqual([]);

    await writeFile(cloud.file, JSON.stringify([unrelated]));
    const independent = await f.save();
    const published = await f.run([
      ...f.publishImport(independent.importId),
      "--yes",
    ]);
    expect(published.verified).toBe(1);
    expect(current.posts).toHaveLength(posts + 1);
    expect(await f.history()).toMatchObject([
      { id: independent.findings[0].id, accountId: current.state.accountId },
    ]);
    expect(await readFile(pending, "utf8")).toBe(bytes);

    await fs.rename(local.repository, replacement.repository);
    await fs.rename(original, local.repository);
    f.environment.CODEX_HOME = cloud.environment.CODEX_HOME;
    cloud.cliDeps.cloudFetch = cloud.deps.fetch;
    const beforeRetry = cloud.posts.length;
    expect((await f.run([...f.publish, "--yes"])).verified).toBe(2);
    expect(cloud.posts.slice(beforeRetry)).toEqual([request]);
    const { request_id } = JSON.parse(request);
    expect((await f.history()).map((entry) => entry.receiptId)).toEqual([
      request_id,
      request_id,
    ]);
    await expect(fs.access(pending)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test("a stored GitHub retry keeps the original account's request and approval separate", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, environment, history, saved } = await fixture(local);
  const other = await publication([finding], remote);
  other.state.accountId = "other-account";
  async function prepare(server: typeof cloud) {
    const { groups } = await prepareStoredFindingsPublication(
      { repository: local.repository, importId: saved.importId },
      { repository: "repo-example" },
      {
        environment,
        fetch: server.deps.fetch,
        credentials: async () => ({
          account_id: server.state.accountId,
          access_token: "synthetic-token",
        }),
      },
    );
    return groups[0]!;
  }
  const first = await prepare(cloud);
  cloud.state.loseResponse = true;
  const failure = await publicationFailure({
    preview: first.preview,
    publish: () => first.publish(first.reviewId),
  });
  const pending = failure.result.savedSubmission!;
  const bytes = await readFile(pending, "utf8");
  expect(bytes).not.toContain("synthetic-token");
  const switched = await prepare(other);
  expect(switched.preview.resumed).toBe(false);
  await expect(switched.publish(first.reviewId)).rejects.toThrow(/changed/);
  expect(other.posts).toHaveLength(0);
  expect(await history()).toEqual([]);
  expect(await readFile(pending, "utf8")).toBe(bytes);
  const retry = await prepare(cloud);
  expect(retry.preview.resumed).toBe(true);
  const result = await retry.publish(first.reviewId);
  expect(result.verified).toBe(1);
  expect(cloud.posts).toEqual([cloud.posts[0]!, cloud.posts[0]!]);
  expect(await history()).toMatchObject([
    { accountId: cloud.state.accountId, receiptId: result.receipts[0]!.id },
  ]);
  await expect(fs.access(pending)).rejects.toMatchObject({ code: "ENOENT" });
});

test("the CLI publishes an auto-detected import after the export is removed and records the receipt", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, history, run, saved, publish } = await fixture(local);
  await rm(cloud.file);
  expect(cloud.state.catalogReads).toBe(0);
  expect(await run([...publish, "--dry-run"])).toMatchObject({
    dryRun: true,
    importId: saved.importId,
    source: { provider: "github", source_key: sourceKey },
    destination: { id: "repo-example" },
    findings: [{ evidence: { source_data: finding } }],
  });
  expect(await run(publish, 2)).toMatchObject({
    importId: saved.importId,
    error: expect.stringContaining("confirmation"),
  });
  expect(cloud.posts).toHaveLength(0);
  expect(await history()).toEqual([]);
  const result = await run([...publish, "--yes"]);
  expect(result).toMatchObject({ status: "complete", verified: 1 });
  expect(cloud.posts).toHaveLength(1);
  expect(await history()).toMatchObject([
    {
      id: saved.findings[0].id,
      version: 1,
      receiptId: result.receipts[0].id,
      outcome: "created",
      destinationId: "repo-example",
    },
  ]);
});

test("auto-detected Tenable evidence survives a local import and removal of the export", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, history, previewFile, run, saved, publish } = await fixture(
    local,
    undefined,
    {
      ...selection,
      repository_url: remote,
      findings: [row],
    },
  );
  expect(cloud.state.catalogReads).toBe(0);
  cloud.state.mediaType =
    "application/vnd.openai.codex-security.scanner-imports.v1+json";
  cloud.state.catalogHeaders["Codex-Security-Import-Scope"] = "personal";
  const fresh = await previewFile();
  expect(fresh).toMatchObject({
    source: { provider: "tenable", source_key: sourceKey },
    findings: [
      {
        source_finding_id: row.finding_id,
        evidence: {
          source_data: {
            repository_url: remote,
            asset: selection.asset,
            finding: row,
          },
        },
      },
    ],
  });
  await rm(cloud.file);
  const replay = await run([...publish, "--dry-run"]);
  expect(replay.importId).toBe(saved.importId);
  expect(replay.source).toEqual(fresh.source);
  expect(replay.findings).toEqual(fresh.findings);
  expect(cloud.posts).toHaveLength(0);
  expect(await history()).toEqual([]);
  expect(await run([...publish, "--yes"])).toMatchObject({ verified: 1 });
  expect(cloud.posts).toHaveLength(1);
  expect(await history()).toMatchObject([
    { id: saved.findings[0].id, version: saved.findings[0].version },
  ]);
});

test("a saved batch with no eligible Cloud rows reports the original exclusions before discovery", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run, publish } = await fixture(local, undefined, {
    ...selection,
    repository_url: remote,
    findings: [{ ...row, finding_id: "x".repeat(513) }],
  });
  expect(await run([...publish, "--dry-run"], 2)).toMatchObject({
    status: "failed",
    read: 1,
    ready: 0,
    excluded: [{ position: 1, reason: expect.stringContaining("512") }],
  });
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("saved OpenGrep previews retain the scanner's incomplete coverage warning", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, previewText } = await fixture(
    local,
    "opengrep",
    opengrepJson(),
  );
  const text = await previewText();
  expect(text).toContain("Reader: OpenGrep");
  expect(text).toContain("Scan coverage may be incomplete");
  expect(text).toContain(opengrepJson().errors[0]!.message);
  expect(cloud.posts).toHaveLength(0);
});

test("saved GitHub alerts keep the GitHub provider when OpenGrep produced the alert", async () => {
  await using local = await localFindingsFixture({ remote });
  const alert = importedAlert();
  alert.alert.tool.name = "OpenGrep";
  const { previewText } = await fixture(local, "github", [alert]);
  const text = await previewText();
  expect(text).toContain("Source: github");
  expect(text).not.toContain("Reader: OpenGrep");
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
    JSON.stringify([
      {
        ...finding,
        alert: {
          ...finding.alert,
          state: "dismissed",
          dismissed_reason: "wont fix",
        },
      },
    ]),
  );
  expect((await save()).counts.updated).toBe(1);
  expect(await run(command, 2)).toMatchObject({
    error: expect.stringContaining("changed"),
  });
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("the CLI cannot mix an import ID with a file or reader options", async () => {
  await using local = await localFindingsFixture({ remote });
  const { cloud, run, publish } = await fixture(local);
  const localArgs = publish.map((arg) => (arg === "cloud" ? "local" : arg));
  expect(await run([...localArgs, "--yes"], 2)).toMatchObject({
    error: expect.stringContaining("--import-id requires --to cloud"),
  });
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
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("saved uploads reject local-only providers before contacting Cloud", async () => {
  await using local = await localFindingsFixture({ remote });
  const { run, publish, cloud } = await fixture(local, "tenzai", tenzai);
  expect(await run([...publish, "--yes"], 2)).toMatchObject({
    error: expect.stringContaining("does not support provider"),
  });
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});
