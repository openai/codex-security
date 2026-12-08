import { expect, test } from "bun:test";
import { main } from "../src/cli.js";
import { SCANNER_IMPORT_MEDIA_TYPE } from "../src/external-import-contract.js";
import {
  prepareNormalizedLocalImport,
  recordExternalFindingPublications,
} from "../src/external-findings-local.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { createCliTest } from "./support/cli-run.js";
import { createPublicationFixture } from "./support/publication-fixture.js";

const fixture = createPublicationFixture();
const base = "https://cloud.example.test";
const repository = "repo-example";
const source = { provider: "wiz", source_key: "example/main" };
const context = {
  object: "security.finding_import_context",
  context_version: "selection/+1",
  can_read: true,
  native_activity_version: 1,
};
function job(ref: string, connector = "github") {
  return {
    id: "import_" + ref.repeat(32),
    object: "security.finding_import_job",
    created_at: 123,
    source,
    status: "completed",
    actor: "private-actor",
    input: { type: "file", file_id: "private-file" },
    default_targets: [
      { type: "repository", repo_id: repository, repo_connector_id: connector },
    ],
    counts: {
      total: 1,
      discovered: 1,
      created: 1,
      updated: 0,
      unchanged: 0,
      error: 0,
      unprocessed: 0,
    },
  };
}
function page(data: unknown[], next: string | null = null) {
  return { object: "page", data, next, has_more: next !== null };
}
function response(body: unknown, scope?: string) {
  return Response.json(body, {
    headers: {
      "Content-Type": SCANNER_IMPORT_MEDIA_TYPE,
      ...(scope && { "Codex-Security-Import-Scope": scope }),
    },
  });
}
async function setup() {
  const f = await fixture();
  const requests: URL[] = [];
  let handle: (url: URL) => Response = () => {
    throw new Error("Unexpected request");
  };
  async function run(
    args: string[],
    code = 0,
    directory = f.root,
    tty = false,
  ) {
    const cli = createCliTest(main, { stdout: tty });
    const exit = await cli.runCli(
      ["findings", "imports", ...args, ...(tty ? [] : ["--json"])],
      {
        ...f.cliDeps,
        currentDirectory: () => directory,
        environment: { ...f.environment, CODEX_SECURITY_CLOUD_BASE_URL: base },
        cloudFetch: async (url, init) => {
          const location = new URL(url);
          requests.push(location);
          expect(location.origin).toBe(base);
          expect(init.method).toBe("GET");
          expect(init.redirect).toBe("error");
          const headers = new Headers(init.headers);
          expect(headers.get("Authorization")).toBe("Bearer synthetic-token");
          expect(headers.get("ChatGPT-Account-ID")).toBe("synthetic-account");
          return handle(location);
        },
      },
    );
    expect(exit, cli.stderr.text()).toBe(code);
    return cli.stdout.text() + cli.stderr.text();
  }
  return {
    f,
    run,
    requests,
    serve: (handler: typeof handle) => {
      handle = handler;
    },
  };
}
test("history stays offline by default and reads the signed-in inbox across empty pages without exposing private input", async () => {
  const { requests, run, serve } = await setup();
  expect(JSON.parse(await run([])).imports).toEqual([]);
  await run(["--repository", repository], 2);
  expect(requests).toHaveLength(0);
  serve((url) => {
    if (url.pathname === "/finding-imports/context") {
      expect(url.searchParams.get("include_native_capabilities")).toBe("true");
      return Response.json(context);
    }
    expect(url.pathname).toBe("/finding-imports/jobs");
    expect(url.searchParams.get("context_version")).toBe(
      context.context_version,
    );
    const cursor = url.searchParams.get("page");
    if (!cursor) return response(page([], "next/+"));
    expect(cursor).toBe("next/+");
    return response(page([job("a")]));
  });
  const result = await run(["--cloud"]);
  expect(JSON.parse(result).cloud).toMatchObject({
    kind: "inbox",
    jobs: [{ id: job("a").id, status: "completed", source }],
  });
  expect(result).not.toContain("private-file");
  expect(result).not.toContain("private-actor");
  expect(requests).toHaveLength(3);
  const rendered = await run(["--cloud"], 0, undefined, true);
  expect(rendered).toContain("1 private inbox job");
  expect(rendered).toContain(job("a").id);
});
test("Cloud receipts are scoped to the approved account, host and exact repository connector", async () => {
  const { f, run, serve } = await setup();
  await using local = await localFindingsFixture();
  const saved = await (
    await prepareNormalizedLocalImport(
      {
        read: 1,
        findings: [
          {
            source_finding_id: "s1",
            evidence: { title: "Synthetic", severity: "low" },
          },
        ],
        excluded: [],
      },
      {
        repository: local.repository,
        provider: "example",
        sourceKey: source.source_key,
      },
      { environment: f.environment },
    )
  ).import();
  const inbox = base + "/finding-imports";
  const legacy = base + "/external";
  for (const [accountId, cloudApiUrl] of [
    ["synthetic-account", inbox],
    ["synthetic-account", legacy],
    ["different-account", inbox],
    ["synthetic-account", base + "/other/external"],
    ["synthetic-account", "https://other.example.test/finding-imports"],
  ] as const)
    await recordExternalFindingPublications(
      {
        repository: local.repository,
        accountId,
        cloudApiUrl,
        destinationId: repository,
        entries: [
          {
            id: saved.findings[0]!.id,
            version: 1,
            outcome: cloudApiUrl === legacy ? "created" : "private_job",
            receiptId: cloudApiUrl === legacy ? "legacy-upload" : job("a").id,
          },
        ],
      },
      { environment: f.environment },
    );
  serve((url) => {
    if (url.pathname === "/external/repositories")
      return response(page([f.destination()]), "workspace");
    if (url.pathname === "/finding-imports/context")
      return Response.json(context);
    return response(page([job("a"), job("b", "other")]));
  });
  const result = JSON.parse(
    await run(["--cloud", "--repository", repository], 0, local.repository),
  );
  const uploads = result.imports[0].uploads;
  expect(uploads).toHaveLength(2);
  for (const cloudApiUrl of [inbox, legacy])
    expect(uploads).toContainEqual(
      expect.objectContaining({ cloudApiUrl, accountId: "synthetic-account" }),
    );
  expect(result.cloud.jobs.map((j: { id: string }) => j.id)).toEqual([
    job("a").id,
  ]);
  // The default directory contains the populated state directory, like a user's home.
  const fromHome = JSON.parse(
    await run(["--cloud", "--repository", repository]),
  );
  expect(fromHome.imports).toEqual([]);
  expect(fromHome.cloud).toEqual(result.cloud);
  expect(await run([], 2)).toContain("protected scan root");
  expect(await run([f.root, "--cloud"], 2)).toContain("protected scan root");
});
test("personal Cloud history returns current source records and rejects mismatched connectors", async () => {
  const { f, run, serve } = await setup();
  const record = {
    object: "security.source_report_summary",
    id: "aif_" + "1".repeat(64),
    repo_id: repository,
    repo_connector_id: "github",
    environment_id: "example",
    canonical_finding_id: "acf_" + "2".repeat(32),
    source,
    source_finding_id: "s1",
    observation_id: "aio_" + "3".repeat(64),
    version: 2,
    title: "Example",
    severity: "high",
    source_updated_at: null,
    created_at: 1,
    updated_at: 2,
  };
  serve((url) => {
    if (url.pathname === "/external/repositories")
      return response(page([f.destination()]), "personal");
    expect(url.pathname).toBe(
      "/external/repository_connectors/github/repositories/repo-example/source_reports",
    );
    return response(page([record]));
  });
  const args = ["--cloud", "--repository", f.destination().url];
  expect(JSON.parse(await run(args)).cloud).toMatchObject({
    kind: "repository",
    records: [{ id: record.id, version: 2 }],
  });
  record.repo_connector_id = "other";
  expect(await run(args, 2)).toContain("another repository or connector");
});
test("cloud activity fails closed when disabled or pagination loops", async () => {
  const { serve, run, requests } = await setup();
  serve(() => Response.json({ ...context, can_read: false }));
  expect(await run(["--cloud"], 2)).toContain("does not advertise");
  expect(requests).toHaveLength(1);
  serve((url) =>
    url.pathname.endsWith("/context")
      ? Response.json(context)
      : response(page([], "repeated")),
  );
  expect(await run(["--cloud"], 2)).toContain(
    "invalid import history pagination",
  );
  expect(requests).toHaveLength(4);
});

test("a scope change between catalog pages stops before loading activity", async () => {
  const { f, run, serve, requests } = await setup();
  serve((url) =>
    url.searchParams.has("page")
      ? response(page([f.destination()]), "personal")
      : response(page([], "next"), "workspace"),
  );
  expect(await run(["--cloud", "--repository", repository], 2)).toContain(
    "invalid import scope",
  );
  expect(requests).toHaveLength(2);
});
