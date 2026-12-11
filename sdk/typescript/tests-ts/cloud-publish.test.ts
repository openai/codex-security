import { hash, createHash } from "node:crypto";
import { loadContract } from "../src/contract.js";
import { CodexSecurityError } from "../src/errors.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  nativeCloudServer as server,
  nativeCloudDestination as destination,
} from "./support/cloud-import.js";
import { sha256 } from "./support/finding-identity.js";
import { VERSION } from "../src/version.js";
import { responding } from "./support/responses.js";
import { rejecting } from "./support/errors.js";
import {
  chmod,
  mkdir,
  readFile,
  rm,
  writeFile,
  cp,
  symlink,
  truncate,
} from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, test, mock, spyOn } from "bun:test";
import {
  publishFindingsCsvToCloud,
  publishScanToCloud,
  readCloudCredentials,
  listCloudDestinations,
} from "../src/cloud-publish.js";
import {
  codexSecurityCredentialHome,
  setCodexSecurityCredentialLogout,
  writeCredentialHomeConfig,
} from "../src/runtime.js";
import {
  copyCompletedScanFixture,
  type CompletedScanExample,
} from "./plugin-root.js";
import {
  login,
  csvHeader,
  csvRow,
  writeCloudLogin,
} from "./support/cloud-publication.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-cloud-csv-",
  false,
);
const receipt = {
  status: "accepted",
  finding_ids: ["finding-1"],
  finding_count: 1,
};

async function csvFixture(
  contents: string | Buffer = `${csvHeader}\n${csvRow}\n`,
) {
  const root = await temporaryDirectory();
  const path = join(root, "findings.csv");
  await writeFile(path, contents);
  return path;
}

afterEach(cleanup);

const loginRequired = "ChatGPT login already available to Codex Security";

async function credentialFixture(homeName = "home") {
  const root = await temporaryDirectory("codex-security-cloud-");
  const home = join(root, homeName);
  await writeCloudLogin(home);
  return {
    root,
    home,
    environment: {
      CODEX_HOME: home,
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  };
}

async function fixture(homeName?: string, example?: CompletedScanExample) {
  const credentials = await credentialFixture(homeName);
  const scan = join(credentials.root, "scan");
  await copyCompletedScanFixture(scan, example);
  if (process.platform !== "win32") await chmod(scan, 0o700);
  const manifestPath = join(scan, "scan-manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.scan.target.repositoryPath = ".";
  manifest.scan.target.revision = "a".repeat(40);
  if (manifest.scan.coverageRef) {
    manifest.scan.artifacts.push({
      path: "report.md",
      sha256: createHash("sha256")
        .update(await readFile(join(scan, "report.md")))
        .digest("hex"),
      mediaType: "text/markdown",
    });
  }
  await writeFile(manifestPath, JSON.stringify(manifest));
  return { ...credentials, scan };
}

async function inlineFixture(overrides: Record<string, unknown>) {
  const { scan, environment } = await fixture(undefined, "completed-scan");
  const path = join(scan, "scan-manifest.json");
  const manifest = JSON.parse(await readFile(path, "utf8"));
  Object.assign(manifest.scan, {
    review: { excludedPaths: ["generated/**"] },
    ...overrides,
  });
  await writeFile(path, JSON.stringify(manifest));
  return { scan, environment, metadata: manifest.scan };
}

function receiptResponse() {
  return Promise.resolve(Response.json(receipt));
}

describe("Cloud publication", () => {
  test("retains the original cause of CSV read and decoding errors", async () => {
    const path = await csvFixture(
      Buffer.concat([
        Buffer.from(`${csvHeader}\n${csvRow}`),
        Buffer.from([0xe2, 0x82]),
      ]),
    );
    const fetch = mock(receiptResponse);
    await expect(
      publishFindingsCsvToCloud(path, { environment: {}, fetch }),
    ).rejects.toMatchObject({
      message: expect.stringContaining("Could not read findings CSV"),
      cause: expect.any(TypeError),
    });
    await rm(path);
    await expect(
      publishFindingsCsvToCloud(path, { environment: {}, fetch }),
    ).rejects.toMatchObject({
      message: expect.stringContaining("ENOENT"),
      cause: expect.objectContaining({ code: "ENOENT" }),
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test("previews and publishes distinct CSV occurrences with provenance bound to the original bytes", async () => {
    const firstId = "occ_e79cb19591e696572a1c22be";
    const secondId = "occ_000000000000000000000002";
    const row = csvRow.replace("including nested entries", "�😀");
    const source = `\uFEFF${csvHeader}\n${row}\n${row.replace(firstId, secondId)}\n`;
    const scanId = `scan_csv_${sha256(
      ["codex-security-csv-import/v1", VERSION, source].join("\0"),
    ).slice(0, 24)}`;
    const path = await csvFixture(source);
    const fetch = mock(async (_url: string, _options: RequestInit) =>
      Response.json(
        {
          status: "accepted",
          finding_ids: ["cloud-first", "cloud-second"],
          finding_count: 2,
        },
        { status: 201 },
      ),
    );

    const preview = await publishFindingsCsvToCloud(path, {
      environment: {},
      dryRun: true,
      fetch,
    });
    expect(preview).toMatchObject({
      scanId,
      findingIds: [],
      findingCount: 2,
      dryRun: true,
    });
    expect(fetch).not.toHaveBeenCalled();
    const findings = preview.findings!;
    expect(findings.map((finding) => finding.identity.anchor)).toEqual([
      firstId,
      secondId,
    ]);
    expect(findings[0]!.findingId).not.toBe(findings[1]!.findingId);
    expect(findings[0]!.occurrenceId).not.toBe(findings[1]!.occurrenceId);
    for (const finding of findings) {
      expect(finding.findingId).toBe(
        `csf_${sha256(finding.fingerprints.primary).slice(0, 24)}`,
      );
      expect(finding.occurrenceId).toBe(
        `occ_${sha256([scanId, finding.fingerprints.primary].join("\0")).slice(0, 24)}`,
      );
    }
    expect(findings[0]).toMatchObject({
      title: "Unsafe archive extraction, �😀",
      severity: { level: "high" },
      confidence: { level: "high" },
      locations: [{ path: "src/extract.py", startLine: 41, endLine: 44 }],
      remediation: "Normalize and validate destinations.",
      provenance: { source: "csv_import" },
    });

    const { environment } = await credentialFixture();
    const result = await publishFindingsCsvToCloud(path, {
      environment,
      fetch,
    });
    expect(result).toEqual({
      scanId,
      findingIds: ["cloud-first", "cloud-second"],
      findingCount: 2,
    });
    const payload = JSON.parse(String(fetch.mock.lastCall?.[1].body));
    expect(payload.findings).toEqual(findings);
    expect(payload.scan).not.toHaveProperty("coverageRef");
    expect(payload).toMatchObject({
      schemaVersion: "1.0",
      scan: {
        id: scanId,
        producer: { name: "codex-security-cli" },
        status: "completed",
        startedAt: "1970-01-01T00:00:00.000Z",
        completedAt: "1970-01-01T00:00:00.000Z",
        sealedAt: "1970-01-01T00:00:00.000Z",
        mode: "repository",
        review: { excludedPaths: [] },
        target: { kind: "directory_snapshot", displayName: "findings.csv" },
        artifacts: expect.arrayContaining([
          expect.objectContaining({
            path: "findings.csv",
            sha256: sha256(source),
          }),
        ]),
      },
    });
  });

  test.each(["lost response", "HTTP error", "invalid receipt"])(
    "identifies the CSV upload after failure (%s) and replays it only on request",
    async (failure) => {
      const path = await csvFixture();
      const { environment } = await credentialFixture();
      const bodies: string[] = [];
      const cause = new Error("connection reset");
      const fetch = async (_url: string, options: RequestInit) => {
        bodies.push(String(options.body));
        if (bodies.length > 1) return receiptResponse();
        if (failure === "lost response") throw cause;
        if (failure === "HTTP error")
          return new Response(null, { status: 503 });
        return Response.json({});
      };

      const upload = publishFindingsCsvToCloud(path, { environment, fetch });
      await expect(upload).rejects.toThrow(VERSION);
      if (failure === "lost response") {
        await expect(upload).rejects.toThrow("not confirmed");
        await expect(upload).rejects.toMatchObject({ cause });
      }
      expect(bodies).toHaveLength(1);
      const original = bodies[0]!;
      const scanId = JSON.parse(original).scan.id;
      await expect(upload).rejects.toThrow(scanId);

      const retry = await publishFindingsCsvToCloud(path, {
        environment,
        fetch,
      });
      expect(retry.scanId).toBe(scanId);
      expect(bodies).toEqual([original, original]);
    },
  );

  test("decodes escaped Deep CSV cells and preserves source triage", async () => {
    const header = csvHeader.replace("title,", "candidate_id,title,");
    const row = [
      "occ_e79cb19591e696572a1c22be",
      "csf_852f90d6e1177502ff113d4a",
      "candidate-001",
      '"\'\tTabbed title"',
      "'Literal apostrophe.",
      "high",
      "high",
      "closed",
      "wont_fix",
      "Accepted risk.",
      "'  @owner should remediate.",
      "'-generated/extract.py",
      "41",
      "44",
    ];
    const path = await csvFixture(`${header}\n${row.join(",")}\n`);
    const result = await publishFindingsCsvToCloud(path, { dryRun: true });
    expect(result.findings?.[0]).toMatchObject({
      title: "\tTabbed title",
      summary: "'Literal apostrophe.",
      remediation: "  @owner should remediate.",
      locations: [{ path: "-generated/extract.py" }],
      extensions: { candidateId: "candidate-001" },
      validation: {
        method: "Source-reported CSV import metadata",
        status: "closed",
        summary:
          "Source finding ID: csf_852f90d6e1177502ff113d4a\nSource occurrence ID: occ_e79cb19591e696572a1c22be\nSource status: closed\nSource close reason: wont_fix\nSource note: Accepted risk.",
      },
    });
  });

  test.each([
    [csvHeader.replace("summary,", ""), "export columns"],
    [`${csvHeader},unknown`, "export columns"],
    [csvHeader, "at least one finding"],
    [`${csvHeader}\n${csvRow},extra`, "row 2 must match the header columns"],
    [
      `${csvHeader}\n${csvRow}\n${csvRow}`,
      "row 3 has a duplicate occurrence_id",
    ],
  ])("rejects malformed CSV (%s)", async (source, message) => {
    const path = await csvFixture(source);
    await expect(
      publishFindingsCsvToCloud(path, { dryRun: true }),
    ).rejects.toThrow(message);
  });

  test.each([
    ["csf_852f90d6e1177502ff113d4a", "finding-1", "has an invalid finding_id"],
    [
      '"Unsafe archive extraction, including nested entries"',
      '""',
      "requires title",
    ],
    [",high,high,", ",urgent,high,", "has an invalid severity"],
    [",open,,,", ",closed,deferred,,", "has an invalid close_reason"],
    [",open,,,", ",closed,false_positive,,", "requires a note"],
    ["src/extract.py", "../escape.py", "has an invalid path"],
    [",41,44", ",45,44", "has end_line before start_line"],
  ])(
    "reports the invalid cell when %s becomes %s",
    async (field, value, message) => {
      const path = await csvFixture(
        `${csvHeader}\n${csvRow.replace(field, value)}`,
      );
      await expect(
        publishFindingsCsvToCloud(path, { dryRun: true }),
      ).rejects.toThrow(`CSV row 2 ${message}`);
    },
  );

  test("previews validated findings without credentials or network access", async () => {
    const { scan, home, environment } = await fixture();
    await rm(join(home, "auth.json"));
    const manifest = JSON.parse(
      await readFile(join(scan, "scan-manifest.json"), "utf8"),
    );
    const findings = JSON.parse(
      await readFile(join(scan, "findings.json"), "utf8"),
    );
    const fetchMock = mock(rejecting("unexpected request"));
    expect(
      await publishScanToCloud(scan, {
        environment,
        dryRun: true,
        expectedScanId: manifest.scan.id,
        fetch: fetchMock,
      }),
    ).toEqual({
      scanId: manifest.scan.id,
      findingIds: [],
      findingCount: findings.findings.length,
      dryRun: true,
      findings: findings.findings,
    });
    await expect(
      publishScanToCloud(scan, {
        environment,
        expectedScanId: "another-scan",
        fetch: fetchMock,
      }),
    ).rejects.toThrow(
      "Scan artifacts do not match selected scan another-scan.",
    );
    await writeFile(
      join(scan, "findings.json"),
      JSON.stringify(findings) + " ",
    );
    await expect(
      publishScanToCloud(scan, { environment, dryRun: true, fetch: fetchMock }),
    ).rejects.toThrow("sealed artifact changed");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ["missing review", { review: undefined }, "schema validation failed"],
    [
      "missing referenced coverage",
      { coverageRef: "coverage.json" },
      "coverage.json",
    ],
    [
      "incorrect hash",
      {
        artifacts: [
          {
            path: "findings.json",
            sha256: "0".repeat(64),
            mediaType: "application/json",
          },
        ],
      },
      "sealed artifact changed",
    ],
  ] as const)(
    "rejects an inline report before upload (%s)",
    async (_, fields, error) => {
      const { scan, environment } = await inlineFixture(fields);
      const fetch = mock(receiptResponse);
      await expect(
        publishScanToCloud(scan, { environment, fetch }),
      ).rejects.toThrow(error);
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test("uses the shared Cloud API base while preserving the publication URL override", async () => {
    const { environment } = await credentialFixture();
    const csvPath = await csvFixture();
    const cloudBase = "https://cloud.example.test/pilot/backend-api/aardvark";
    const urls: string[] = [];
    const fetch = (url: string) => {
      urls.push(url);
      return receiptResponse();
    };
    const publishUrl = "https://other-cloud.example.test/publish";
    const loopback = "http://127.1.2.3:8080/%23a%3Fb?route=a%2Fb";
    for (const endpoint of ["", publishUrl, loopback]) {
      await publishFindingsCsvToCloud(csvPath, {
        environment: {
          ...environment,
          CODEX_SECURITY_CLOUD_BASE_URL: `${cloudBase}/`,
          CODEX_SECURITY_CLOUD_PUBLISH_URL: ` ${endpoint} `,
        },
        fetch,
      });
    }
    expect(urls).toEqual([`${cloudBase}/cli/findings`, publishUrl, loopback]);
  });

  test("rejects unsafe publication URLs before reading credentials", async () => {
    const { home, environment } = await credentialFixture();
    const csvPath = await csvFixture();
    await rm(join(home, "auth.json"));
    const fetch = mock(receiptResponse);
    const override = "CODEX_SECURITY_CLOUD_PUBLISH_URL";
    for (const [key, url] of [
      ["CODEX_SECURITY_CLOUD_BASE_URL", "http://cloud.example.test"],
      [override, "http://127.0.0.1.example.test"],
      [override, "https://user:pass@example.test"],
      [override, "https://example.test/#"],
    ] as const) {
      const env = { ...environment, [key]: url };
      await expect(
        publishFindingsCsvToCloud(csvPath, { environment: env, fetch }),
      ).rejects.toThrow(key);
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  test("reuses the dedicated Codex Security login and honors an explicit logout", async () => {
    const { environment } = await credentialFixture();
    const csvPath = await csvFixture();
    const home = codexSecurityCredentialHome(environment);
    await mkdir(home, { recursive: true, mode: 0o700 });
    await writeFile(
      join(home, "auth.json"),
      JSON.stringify({
        ...login,
        tokens: { ...login.tokens, account_id: "dedicated-account" },
      }),
      { mode: 0o600 },
    );
    await writeCredentialHomeConfig(home, {
      cli_auth_credentials_store: "auto",
    });

    const send = mock(async (_url: string, options: RequestInit) => {
      expect(new Headers(options!.headers).get("ChatGPT-Account-ID")).toBe(
        "dedicated-account",
      );
      return Response.json(receipt);
    });
    await publishFindingsCsvToCloud(csvPath, { environment, fetch: send });
    await setCodexSecurityCredentialLogout(home, true);
    await expect(
      publishFindingsCsvToCloud(csvPath, { environment, fetch: send }),
    ).rejects.toThrow("ChatGPT login already available to Codex Security");
    expect(send).toHaveBeenCalledTimes(1);
  });

  test("rejects an ambient account copied after a dedicated keyring login", async () => {
    const { environment } = await credentialFixture();
    const home = codexSecurityCredentialHome(environment);
    await mkdir(home, { recursive: true, mode: 0o700 });
    await writeCredentialHomeConfig(home, {
      cli_auth_credentials_store: "auto",
    });
    // A successful keyring login removes auth.json. A later status check can
    // copy a different account's ambient file into the dedicated home.
    await setCodexSecurityCredentialLogout(home, false);
    await expect(readCloudCredentials(environment)).rejects.toThrow(
      loginRequired,
    );
    await writeFile(join(home, "auth.json"), JSON.stringify(login), {
      mode: 0o600,
    });
    await expect(readCloudCredentials(environment)).rejects.toThrow(
      loginRequired,
    );
  });

  test("uses ~/.codex when CODEX_HOME is blank", async () => {
    const { root, environment } = await credentialFixture(".codex");
    expect(
      await readCloudCredentials({
        ...environment,
        CODEX_HOME: "  ",
        HOME: root,
        USERPROFILE: root,
      }),
    ).toMatchObject({ account_id: login.tokens.account_id });
  });

  test("requires explicit ambient file storage before trusting auth.json", async () => {
    const { home, environment } = await credentialFixture();
    const config = join(home, "config.toml");
    await rm(config);
    await expect(readCloudCredentials(environment)).rejects.toThrow(
      loginRequired,
    );
    for (const settings of [
      "[features]\nplugins = true",
      'cli_auth_credentials_store = "keyring"',
      'cli_auth_credentials_store = "auto"',
    ]) {
      await writeFile(config, settings);
      await expect(readCloudCredentials(environment)).rejects.toThrow(
        loginRequired,
      );
    }
    await writeFile(
      config,
      'cli_auth_credentials_store = "file"\n[ghost_snapshot]\nignore_large_untracked_files = 9223372036854775807\n',
    );
    expect(await readCloudCredentials(environment)).toMatchObject({
      account_id: login.tokens.account_id,
    });
  });

  test("reports the same login guidance for absent, invalid and unsupported credentials", async () => {
    const { home, environment } = await credentialFixture();
    const path = join(home, "auth.json");
    await rm(path);
    const missing = await readCloudCredentials(environment).catch(
      (error: unknown) => error,
    );
    expect(missing).toBeInstanceOf(Error);
    expect((missing as Error).message).toContain(loginRequired);
    for (const data of [
      "malformed-synthetic-secret",
      JSON.stringify({ ...login, OPENAI_API_KEY: "synthetic-secret" }),
      JSON.stringify({ ...login, auth_mode: "personal_access_token" }),
      JSON.stringify({
        ...login,
        tokens: { access_token: "synthetic-secret" },
      }),
    ]) {
      await writeFile(path, data, { mode: 0o600 });
      await expect(readCloudCredentials(environment)).rejects.toMatchObject({
        message: (missing as Error).message,
      });
    }
  });

  test.each([
    [401, "Sign in with ChatGPT again"],
    [403, "not authorized"],
    [404, "not available for this account"],
    [503, "not retried"],
  ] as const)(
    "reports an actionable HTTP %i error without leaking the response",
    async (status, advice) => {
      const { environment } = await credentialFixture();
      const csvPath = await csvFixture();
      const fetch = mock(responding("synthetic-access-token", status));
      const upload = publishFindingsCsvToCloud(csvPath, { environment, fetch });
      await expect(upload).rejects.toThrow(`HTTP ${status}`);
      await expect(upload).rejects.toThrow(advice);
      await expect(upload).rejects.toMatchObject({
        message: expect.not.stringContaining("synthetic-access-token"),
      });
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  test("identifies an unconfirmed transport failure and preserves its cause without retrying", async () => {
    const { environment } = await credentialFixture();
    const csvPath = await csvFixture();
    const cause = new Error("connection reset");
    const fetch = mock(async () => {
      throw cause;
    });
    await expect(
      publishFindingsCsvToCloud(csvPath, { environment, fetch }),
    ).rejects.toMatchObject({
      message: expect.stringContaining("not confirmed: connection reset"),
      cause,
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  test.each(["request", "receipt"])(
    "propagates the caller's cancellation during the %s",
    async (stage) => {
      const { environment } = await credentialFixture();
      const csvPath = await csvFixture();
      const controller = new AbortController();
      const cancellation = new Error("publication cancelled");
      let observed: AbortSignal | undefined;
      const interrupt = async () => {
        controller.abort(cancellation);
        throw new Error("connection closed");
      };
      await expect(
        publishFindingsCsvToCloud(csvPath, {
          environment,
          signal: controller.signal,
          fetch: async (_url, options) => {
            observed = options.signal ?? undefined;
            if (stage === "request") return interrupt();
            const response = Response.json(receipt);
            response.json = interrupt;
            return response;
          },
        }),
      ).rejects.toBe(cancellation);
      expect(observed?.reason).toBe(cancellation);
    },
  );

  test("requires a complete acceptance receipt with one distinct Cloud ID per submitted finding", async () => {
    const path = await csvFixture(
      `${csvHeader}\n${csvRow}\n${csvRow.replace("occ_e79cb19591e696572a1c22be", "occ_000000000000000000000002")}`,
    );
    const { environment } = await credentialFixture();
    const accepted = {
      status: "accepted",
      finding_count: 2,
      finding_ids: ["first", "second"],
    };
    for (const response of [
      Response.json(accepted, { status: 202 }),
      Response.json({ ...accepted, status: "queued" }),
      Response.json({ ...accepted, finding_count: 1 }),
      Response.json({ ...accepted, finding_ids: ["first"] }),
      Response.json({ ...accepted, finding_ids: ["first", "first"] }),
      Response.json({ ...accepted, finding_ids: ["first", " \t "] }),
    ]) {
      await expect(
        publishFindingsCsvToCloud(path, {
          environment,
          fetch: async () => response,
        }),
      ).rejects.toThrow("invalid acceptance receipt");
    }
  });
});
describe("native Cloud publication", () => {
  test("uploads complete artifact bytes with saved SCM identity and confirms retention", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const result = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(cloud.create).toMatchObject({
      protocol_version: 1,
      repository_remote: "https://github.com/example/repo",
      base_commit: "a".repeat(40),
      snapshot_digest: expect.stringMatching(/^[a-f0-9]{64}$/),
      coverage_mode: "full_repository",
    });
    expect(result.publication).toMatchObject({
      upload_status: "accepted",
      finalized_at: "2026-06-01T00:02:00Z",
    });
    expect(result.findingIds).toEqual([]);
    expect(cloud.calls.filter((item) => item.method === "PUT")).toHaveLength(4);
    const reportBytes = await readFile(join(scan, "report.md"));
    expect(cloud.create?.artifacts).toContainEqual({
      name: "report.md",
      size_bytes: reportBytes.byteLength,
      sha256: createHash("sha256").update(reportBytes).digest("hex"),
    });
    expect(
      Buffer.from(
        cloud.calls.find(
          (item) => item.method === "PUT" && item.url.endsWith("report.md"),
        )!.body as Uint8Array,
      ),
    ).toEqual(reportBytes);
    expect(
      cloud.calls.every((item) => !item.url.includes("cli/findings")),
    ).toBe(true);
  });
  test.each(["repository", "deep_repository"] as const)(
    "publishes the original inline %s review without unsealed files",
    async (mode) => {
      const { scan, environment } = await fixture(undefined, "completed-scan");
      const file = join(scan, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(file, "utf8"));
      manifest.scan.mode = mode;
      const bytes = JSON.stringify(manifest);
      await writeFile(file, bytes);
      await writeFile(join(scan, "coverage.json"), "unsealed");
      const cloud = server();
      await publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch: cloud.fetch,
      });
      expect(cloud.create?.artifacts.map((a) => a.name)).toEqual([
        "scan-manifest.json",
        "findings.json",
      ]);
      expect(cloud.create?.artifacts[0]?.sha256).toBe(hash("sha256", bytes));
    },
  );

  test("publishes a BOM-prefixed validated manifest without changing its bytes", async () => {
    const { scan, environment } = await fixture();
    const path = join(scan, "scan-manifest.json");
    const bytes = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      await readFile(path),
    ]);
    await writeFile(path, bytes);
    const cloud = server();
    await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(
      Buffer.from(
        cloud.calls.find(
          (item) =>
            item.method === "PUT" && item.url.endsWith("scan-manifest.json"),
        )!.body as Uint8Array,
      ),
    ).toEqual(bytes);
  });
  test("publishes supported external scans without an optional report", async () => {
    const { scan, environment } = await fixture(undefined, "completed-scan");
    await rm(join(scan, "report.md"));
    const cloud = server();
    await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(cloud.calls.filter((item) => item.method === "PUT")).toHaveLength(2);
  });
  test.skipIf(process.platform === "win32")(
    "rejects a report symlink before creating an upload",
    async () => {
      const { scan, environment } = await fixture();
      await rm(join(scan, "report.md"));
      await symlink(join(scan, "findings.json"), join(scan, "report.md"));
      const cloud = server();
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          fetch: cloud.fetch,
        }),
      ).rejects.toThrow();
      expect(cloud.calls).toHaveLength(0);
    },
  );
  test("resumes interrupted upload, skips verified objects and returns the same publication", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ rejectPutOnce: true });
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: cloud.fetch,
      }),
    ).rejects.toThrow("resume");
    const result = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(result.publication?.imported_scan_id).toBe("import-1");
    expect(
      cloud.calls.filter(
        (item) =>
          item.method === "PUT" && item.url.endsWith("scan-manifest.json"),
      ),
    ).toHaveLength(1);
  });
  test("republication of accepted content does not reupload", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ accepted: true });
    await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(cloud.calls.map((item) => item.method)).toEqual(["GET", "POST"]);
  });
  test("does not report success before artifact retention is confirmed", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ finalizeStatus: "finalizing" });
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: cloud.fetch,
      }),
    ).rejects.toThrow("resume finalization");
  });
  test("resumes finalizing publication without reupload", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ finalizing: true });
    const result = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(result.publication?.upload_status).toBe("accepted");
    expect(cloud.calls.map((item) => item.method)).toEqual([
      "GET",
      "POST",
      "POST",
    ]);
    expect(cloud.calls.at(-1)?.url).toEndWith("/finalize");
  });
  test("repairs failed preacceptance retention with the same declared artifact bytes", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({
      retentionFailed: true,
    });
    const result = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    expect(result.publication?.imported_scan_id).toBe("import-1");
    expect(result.publication?.upload_status).toBe("accepted");
    expect(cloud.calls.filter((item) => item.method === "PUT")).toHaveLength(4);
    expect(cloud.calls.at(-1)?.url).toEndWith("/finalize");
  });
  test.each(["accepted", "expired"] as const)(
    "stops repair immediately on a receipt marked %s",
    async (status) => {
      const { scan, environment } = await fixture();
      const controller = new AbortController();
      const cloud = server({ retentionFailed: true });
      const result = publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        signal: controller.signal,
        fetch: async (url, options) => {
          const response = await cloud.fetch(url, options);
          if (options.method !== "PUT") return response;
          const payload = await response.json();
          if (status === "accepted") controller.abort(new Error("canceled"));
          return Response.json({
            ...payload,
            upload_status: status,
            failure_code: null,
            finalized_at: status === "accepted" ? "2026-06-01T00:02:00Z" : null,
          });
        },
      });
      if (status === "accepted")
        expect((await result).publication?.upload_status).toBe("accepted");
      else await expect(result).rejects.toThrow("expired");
      expect(cloud.calls.map((c) => c.method)).toEqual(["GET", "POST", "PUT"]);
    },
  );

  test.each([
    ["connector_id", "other-connector"],
    ["base_commit", "b".repeat(40)],
    ["target_kind", "git_revision"],
    ["snapshot_digest", null],
    ["repository_remote", "https://github.com/example/other"],
    ["scan_completed_at", "2020-01-01T00:01:00Z"],
  ] as const)(
    "rejects a changed %s before sending any artifacts",
    async (field, value) => {
      const { scan, environment } = await fixture();
      const cloud = server();
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          fetch: async (url, request) => {
            const reply = await cloud.fetch(url, request);
            if (request.method === "GET") return reply;
            return Response.json({ ...(await reply.json()), [field]: value });
          },
        }),
      ).rejects.toThrow("incompatible scan import receipt");
      expect(cloud.calls.map((c) => c.method)).toEqual(["GET", "POST"]);
    },
  );

  test("rejects acceptance with an unretained artifact", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ accepted: true });
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch: async (url, request) => {
          const reply = await cloud.fetch(url, request);
          if (request.method === "GET") return reply;
          const payload = await reply.json();
          payload.artifacts[0].uploaded = false;
          return Response.json(payload);
        },
      }),
    ).rejects.toThrow("incompatible scan import receipt");
  });

  test("a lost creation reply still counts toward batch deduplication", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const attemptedPayloads = new Set<string>();
    const options = {
      environment,
      cloudEnvironment: "env-1",
      attemptedPayloads,
      fetch: async (url: string, request: RequestInit) => {
        const reply = await cloud.fetch(url, request);
        if (request.method === "POST") throw new Error("connection lost");
        return reply;
      },
    };
    await expect(publishScanToCloud(scan, options)).rejects.toThrow(
      "connection lost",
    );
    const directory = join(await temporaryDirectory(), "copy");
    await cp(scan, directory, { recursive: true });
    const manifestFile = join(directory, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
    await writeFile(manifestFile, JSON.stringify(manifest, null, 2));
    await expect(publishScanToCloud(directory, options)).rejects.toThrow(
      "duplicate upload",
    );
    expect(cloud.calls.filter((item) => item.method === "POST")).toHaveLength(
      1,
    );
  });

  test("retains large evidence in the full findings artifact", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const path = join(scan, "findings.json"),
      document = JSON.parse(await readFile(path, "utf8"));
    document.findings[0].summary = "Large artifact-backed evidence. ".repeat(
      12000,
    );
    await writeFile(path, JSON.stringify(document));
    const manifestPath = join(scan, "scan-manifest.json"),
      manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.scan.artifacts.find(
      (item: { path: string }) => item.path === "findings.json",
    ).sha256 = createHash("sha256")
      .update(await readFile(path))
      .digest("hex");
    await writeFile(manifestPath, JSON.stringify(manifest));
    await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch: cloud.fetch,
    });
    const uploaded = cloud.calls.find(
      (item) => item.method === "PUT" && item.url.endsWith("findings.json"),
    )!;
    expect(
      Buffer.from(uploaded.body as Uint8Array).equals(await readFile(path)),
    ).toBe(true);
    expect((uploaded.body as Uint8Array).byteLength).toBeGreaterThan(
      256 * 1024,
    );
  });
  test("rejects old synchronous proxy success instead of treating it as native acceptance", async () => {
    const { scan, environment } = await fixture();
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async (url) =>
          url.includes("destinations")
            ? Response.json({
                protocol_version: 1,
                destinations: [destination],
              })
            : Response.json({
                status: "accepted",
                finding_ids: ["legacy"],
                finding_count: 1,
              }),
      }),
    ).rejects.toThrow("incompatible scan import receipt");
  });
  test("zero findings is a valid publication", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const path = join(scan, "findings.json");
    const document = JSON.parse(await readFile(path, "utf8"));
    document.findings = [];
    await writeFile(path, JSON.stringify(document));
    const manifestPath = join(scan, "scan-manifest.json"),
      manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.scan.artifacts.find(
      (item: { path: string }) => item.path === "findings.json",
    ).sha256 = createHash("sha256")
      .update(await readFile(path))
      .digest("hex");
    await writeFile(manifestPath, JSON.stringify(manifest));
    expect(
      (
        await publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          fetch: cloud.fetch,
        })
      ).findingCount,
    ).toBe(0);
  });
  test("no matching environment fails before creating an upload", async () => {
    const { scan, environment } = await fixture();
    const cloud = server({ destinations: [] });
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: cloud.fetch,
      }),
    ).rejects.toThrow("No existing authorized");
    expect(cloud.calls).toHaveLength(1);
  });
  test("no legacy fallback on unsupported server", async () => {
    const { scan, environment } = await fixture();
    let calls = 0;
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async () => {
          calls++;
          return new Response("", { status: 404 });
        },
      }),
    ).rejects.toThrow("no legacy publication");
    expect(calls).toBe(1);
  });
  test("dry-run requires eligible provenance but neither credentials nor network", async () => {
    const { scan } = await fixture();
    const result = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      dryRun: true,
      environment: {},
      fetch: async () => {
        throw new Error("unexpected network");
      },
    });
    expect(result.dryRun).toBe(true);
  });
  test.each([true, false])(
    "rejects an oversized artifact before network (dry-run: %s)",
    async (dryRun) => {
      const { scan } = await fixture();
      await truncate(join(scan, "report.md"), 64 * 1024 * 1024 + 1);
      const path = join(scan, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(path, "utf8"));
      manifest.scan.artifacts.find(
        (file: { path: string }) => file.path === "report.md",
      ).sha256 = createHash("sha256")
        .update(await readFile(join(scan, "report.md")))
        .digest("hex");
      await writeFile(path, JSON.stringify(manifest));
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          dryRun,
          environment: {},
          fetch: async () => {
            throw new Error("unexpected network");
          },
        }),
      ).rejects.toThrow("does not satisfy the Cloud import contract");
    },
  );
  test.each([true, false])(
    "rejects an unsupported commit format before network (dry-run: %s)",
    async (dryRun) => {
      const { scan } = await fixture();
      const path = join(scan, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(path, "utf8"));
      manifest.scan.target.revision = "a".repeat(64);
      await writeFile(path, JSON.stringify(manifest));
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          dryRun,
          environment: {},
          fetch: async () => {
            throw new Error("unexpected network");
          },
        }),
      ).rejects.toThrow("does not satisfy the Cloud import contract");
    },
  );
  test("allows artifact upload and finalization beyond the metadata request deadline", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    let elapsed = 0;
    const deadlines: { at: number; controller: AbortController }[] = [];
    const timeout = spyOn(AbortSignal, "timeout").mockImplementation(
      (delay) => {
        const controller = new AbortController();
        deadlines.push({ at: elapsed + delay, controller });
        return controller.signal;
      },
    );
    try {
      const result = await publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async (url, options) => {
          // A supported 64 MiB artifact takes about 54 seconds at 10 Mbps.
          if (options.method === "PUT") elapsed += 54_000;
          if (url.endsWith("/finalize")) elapsed += 60_000;
          for (const deadline of deadlines) {
            if (deadline.at <= elapsed)
              deadline.controller.abort(
                new DOMException("Timed out", "TimeoutError"),
              );
          }
          options.signal?.throwIfAborted();
          return cloud.fetch(url, options);
        },
      });
      expect(result.publication?.upload_status).toBe("accepted");
      expect(cloud.calls.filter((call) => call.method === "PUT")).toHaveLength(
        4,
      );
    } finally {
      timeout.mockRestore();
    }
  });
  test("caller cancellation prevents subsequent artifact upload", async () => {
    const { scan, environment } = await fixture();
    const controller = new AbortController();
    const cloud = server();
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        signal: controller.signal,
        fetch: async (url, options) => {
          const response = await cloud.fetch(url, options);
          if (options.method === "PUT") controller.abort(new Error("canceled"));
          return response;
        },
      }),
    ).rejects.toThrow("canceled");
    expect(cloud.calls.filter((item) => item.method === "PUT")).toHaveLength(1);
  });
  test("rejects a scoped target before network", async () => {
    const { scan, environment } = await fixture();
    const path = join(scan, "scan-manifest.json"),
      manifest = JSON.parse(await readFile(path, "utf8"));
    manifest.scan.target.repositoryPath = "src";
    await writeFile(path, JSON.stringify(manifest));
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async () => {
          throw new Error("unexpected network");
        },
      }),
    ).rejects.toThrow("full-repository");
  });
  test("old scans lacking frozen repository provenance fail rather than using cwd", async () => {
    const { scan, environment } = await fixture();
    const path = join(scan, "scan-manifest.json"),
      manifest = JSON.parse(await readFile(path, "utf8"));
    delete manifest.scan.target.remote;
    await writeFile(path, JSON.stringify(manifest));
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async () => {
          throw new Error("unexpected network");
        },
      }),
    ).rejects.toThrow("saved SCM provenance");
  });
});

describe("native Cloud preflight and diagnostics", () => {
  test.each(["failed", "canceled", "interrupted"] as const)(
    "rejects a sealed zero-finding %s directory before credentials or network",
    async (status) => {
      const { scan } = await fixture();
      const manifestPath = join(scan, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
      manifest.scan.status = status;
      for (const name of ["findings.json", "coverage.json"]) {
        const path = join(scan, name);
        const document = JSON.parse(await readFile(path, "utf8"));
        if (name === "findings.json") document.findings = [];
        else {
          document.completeness = "partial";
          document.surfaces = [];
        }
        const contents = JSON.stringify(document);
        await writeFile(path, contents);
        manifest.scan.artifacts.find(
          (item: { path: string }) => item.path === name,
        ).sha256 = createHash("sha256").update(contents).digest("hex");
      }
      await writeFile(manifestPath, JSON.stringify(manifest));
      const loaded = await loadContract(scan, { pluginRoot: PLUGIN_ROOT });
      expect(loaded.manifest.scan.status).toBe(status);
      expect(loaded.findings.findings).toEqual([]);
      for (const dryRun of [true, false]) {
        await expect(
          publishScanToCloud(scan, {
            cloudEnvironment: "env-1",
            dryRun,
            environment: {},
            fetch: async () => {
              throw new Error("unexpected network");
            },
          }),
        ).rejects.toThrow(`requires a completed scan; this scan is ${status}`);
      }
    },
  );

  test.each(["broken-success", "malformed-success", "broken-error"] as const)(
    "retains response failure detail and recovery guidance for %s",
    async (scenario) => {
      const { scan, environment } = await fixture();
      const cloud = server();
      const failure = new Error("synthetic response body transport failure");
      let caught: unknown;
      try {
        await publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          fetch: async (url, request) => {
            if (request.method === "GET") return cloud.fetch(url, request);
            if (scenario === "malformed-success")
              return new Response('{"protocol_version":');
            return new Response(
              new ReadableStream({
                pull(body) {
                  body.error(failure);
                },
              }),
              { status: scenario === "broken-error" ? 503 : 200 },
            );
          },
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(CodexSecurityError);
      const error = caught as CodexSecurityError;
      expect(error.cause).toBeInstanceOf(Error);
      expect(error.message).toContain((error.cause as Error).message);
      expect(error.message).toContain("Repeat the same publication to resume");
      expect(error.message).toContain(
        scenario === "broken-error" ? "HTTP 503" : "not confirmed",
      );
      if (scenario !== "malformed-success") expect(error.cause).toBe(failure);
    },
  );

  test.each([200, 503])(
    "preserves cancellation when an HTTP %i body fails",
    async (status) => {
      const { scan, environment } = await fixture();
      const cloud = server();
      const controller = new AbortController();
      const cancellation = new Error("synthetic cancellation reason");
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          signal: controller.signal,
          fetch: async (url, request) => {
            if (request.method === "GET") return cloud.fetch(url, request);
            return new Response(
              new ReadableStream({
                pull(body) {
                  controller.abort(cancellation);
                  body.error(
                    new Error("synthetic body failure after cancellation"),
                  );
                },
              }),
              { status },
            );
          },
        }),
      ).rejects.toBe(cancellation);
    },
  );

  test("resumes an accepted finalization after losing its response body without reupload", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    let dropped = false;
    const fetch = async (url: string, request: RequestInit) => {
      const response = await cloud.fetch(url, request);
      if (url.endsWith("/finalize") && !dropped) {
        dropped = true;
        return new Response(
          new ReadableStream({
            pull(body) {
              body.error(new Error("synthetic lost finalization response"));
            },
          }),
        );
      }
      return response;
    };
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch,
      }),
    ).rejects.toThrow("resume its immutable upload session");
    expect(cloud.calls.filter((call) => call.method === "PUT")).toHaveLength(4);
    const before = cloud.calls.length;
    const replay = await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment,
      fetch,
    });
    expect(replay.publication?.upload_status).toBe("accepted");
    expect(cloud.calls.slice(before).map((call) => call.method)).toEqual([
      "GET",
      "POST",
    ]);
  });

  test("reports a rejected create request with the service detail and no uploads", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const calls: string[] = [];
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: async (url, request) => {
          calls.push(request.method!);
          if (request.method === "POST")
            return Response.json(
              {
                detail: "Artifact declaration does not match the saved scan.",
                code: "invalid_artifacts",
              },
              { status: 422 },
            );
          return cloud.fetch(url, request);
        },
      }),
    ).rejects.toThrow(
      /HTTP 422.*Artifact declaration does not match.*invalid_artifacts.*Resolve this rejection/s,
    );
    expect(calls).toEqual(["GET", "POST"]);
  });

  test("rejects the aggregate artifact limit before credentials for dry-run and publication", async () => {
    const { scan } = await fixture();
    const manifestPath = join(scan, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    const size = 45 * 1024 * 1024;
    for (const name of ["findings.json", "coverage.json", "report.md"]) {
      const path = join(scan, name);
      const original = await readFile(path);
      const padded = Buffer.concat([
        original,
        Buffer.alloc(size - original.byteLength, " "),
      ]);
      await writeFile(path, padded);
      const artifact = manifest.scan.artifacts.find(
        (item: { path: string }) => item.path === name,
      );
      if (artifact)
        artifact.sha256 = createHash("sha256").update(padded).digest("hex");
    }
    await writeFile(manifestPath, JSON.stringify(manifest));
    for (const dryRun of [true, false]) {
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          dryRun,
          environment: {},
          fetch: async () => {
            throw new Error("unexpected network");
          },
        }),
      ).rejects.toThrow(/artifacts total \d+ bytes.*134217728 bytes/);
    }
    expect((await readFile(join(scan, "report.md"))).byteLength).toBe(size);
  });

  test.skipIf(process.platform === "win32")(
    "preserves significant whitespace in the credential home",
    async () => {
      const { scan, home, environment } = await fixture(" home ");
      await mkdir(home.trim(), { mode: 0o700 });
      await writeFile(
        join(home.trim(), "config.toml"),
        'cli_auth_credentials_store = "file"\n',
      );
      await writeFile(
        join(home.trim(), "auth.json"),
        JSON.stringify({
          auth_mode: "chatgpt",
          tokens: {
            access_token: "wrong-trimmed-home-token",
            account_id: "wrong-account",
          },
        }),
        { mode: 0o600 },
      );
      const cloud = server();
      const result = await publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        fetch: cloud.fetch,
      });
      expect(result.publication?.upload_status).toBe("accepted");
    },
  );

  test("a confirmed rejection survives cancellation at the response", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const controller = new AbortController();
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        signal: controller.signal,
        fetch: async (url, options) => {
          if (options.method === "GET") return cloud.fetch(url, options);
          controller.abort("SIGTERM");
          return new Response(null, { status: 403 });
        },
      }),
    ).rejects.toThrow(/HTTP 403.*not authorized/i);
  });

  test("a gone upload reports an expired session after creation", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch: async (url, request) =>
          request.method === "PUT"
            ? new Response("gone", { status: 410 })
            : cloud.fetch(url, request),
      }),
    ).rejects.toThrow(/HTTP 410.*upload session is unavailable or expired/i);
  });

  test("keeps interactive destination selection tied to the same account and deployment", async () => {
    const { scan, environment, home } = await fixture();
    const session = {};
    const cloud = server();
    const options = {
      environment,
      fetch: cloud.fetch,
      session,
      cloudEnvironment: "env-1",
    };
    await listCloudDestinations(options);
    await expect(
      publishScanToCloud(scan, {
        ...options,
        environment: {
          ...environment,
          CODEX_SECURITY_CLOUD_BASE_URL: "https://different.example",
        },
      }),
    ).rejects.toThrow("deployment changed");
    await writeFile(
      join(home, "auth.json"),
      JSON.stringify({
        ...login,
        tokens: { ...login.tokens, account_id: "other" },
      }),
    );
    await expect(publishScanToCloud(scan, options)).rejects.toThrow(
      "account changed",
    );
    expect(cloud.calls.map((c) => c.method)).toEqual(["GET"]);
  });

  test("an account change during repository selection does not count as an upload", async () => {
    const { scan, environment, home } = await fixture();
    const cloud = server();
    const attemptedPayloads = new Set<string>();
    await expect(
      publishScanToCloud(scan, {
        environment,
        attemptedPayloads,
        fetch: cloud.fetch,
        selectDestination: async () => {
          await writeFile(
            join(home, "auth.json"),
            JSON.stringify({
              ...login,
              tokens: { ...login.tokens, account_id: "other" },
            }),
          );
          return destination;
        },
      }),
    ).rejects.toThrow("account changed");
    expect(attemptedPayloads.size).toBe(0);
    expect(cloud.calls.map((c) => c.method)).toEqual(["GET"]);
  });

  test("a credential refresh can rotate the token but cannot switch accounts during upload", async () => {
    const { scan, environment, home } = await fixture();
    const cloud = server();
    const auth = join(home, "auth.json");
    await writeFile(
      auth,
      JSON.stringify({
        ...login,
        tokens: { ...login.tokens, access_token: "previous-token" },
      }),
    );
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch: async (url, request) => {
          if (request.method === "GET") {
            expect(new Headers(request.headers).get("Authorization")).toBe(
              "Bearer previous-token",
            );
            await writeFile(auth, JSON.stringify(login));
            return Response.json({
              protocol_version: 1,
              destinations: [destination],
            });
          }
          const response = await cloud.fetch(url, request);
          await writeFile(
            auth,
            JSON.stringify({
              ...login,
              tokens: { ...login.tokens, account_id: "other" },
            }),
          );
          return response;
        },
      }),
    ).rejects.toThrow("account changed");
    expect(cloud.calls.map((c) => c.method)).toEqual(["POST"]);
  });

  test("refuses unsafe or legacy deployment settings before discovery", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    for (const [key, value] of [
      ["CODEX_SECURITY_CLOUD_BASE_URL", "http://remote.example"],
      ["CODEX_SECURITY_CLOUD_PUBLISH_URL", "https://legacy.example/path"],
    ] as const) {
      await expect(
        publishScanToCloud(scan, {
          environment: { ...environment, [key]: value },
          fetch: cloud.fetch,
        }),
      ).rejects.toThrow(key);
    }
    expect(cloud.calls).toHaveLength(0);
  });

  test("honors the configured native import base URL", async () => {
    const { scan, environment } = await fixture();
    const cloud = server();
    const base = "http://127.0.0.1:12345/imported-scans/v1";
    await publishScanToCloud(scan, {
      cloudEnvironment: "env-1",
      environment: {
        ...environment,
        CODEX_SECURITY_CLOUD_BASE_URL: "http://127.0.0.1:12345",
      },
      fetch: async (url, request) => {
        expect(url.startsWith(base)).toBe(true);
        return cloud.fetch(url, request);
      },
    });
  });

  test("rejects malformed and unsupported credentials before discovery", async () => {
    const { scan, home, environment } = await fixture();
    for (const credentials of [
      { auth_mode: "apikey", OPENAI_API_KEY: "synthetic-api-secret" },
      {
        auth_mode: "personal_access_token",
        tokens: {
          access_token: "synthetic-token",
          account_id: "synthetic-account",
        },
      },
      { tokens: { access_token: "synthetic-token" } },
      {},
    ]) {
      await writeFile(join(home, "auth.json"), JSON.stringify(credentials), {
        mode: 0o600,
      });
      await expect(
        publishScanToCloud(scan, {
          cloudEnvironment: "env-1",
          environment,
          fetch: async () => {
            throw new Error("unexpected network");
          },
        }),
      ).rejects.toThrow("ChatGPT login");
    }
  });

  test("rejects artifact tampering before credentials or discovery", async () => {
    const { scan } = await fixture();
    await writeFile(join(scan, "findings.json"), "{}");
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment: {},
        fetch: async () => {
          throw new Error("unexpected network");
        },
      }),
    ).rejects.toThrow();
  });

  test("preserves cancellation while reading a response", async () => {
    const { scan, environment } = await fixture();
    const controller = new AbortController();
    const cancellation = new Error("response canceled");
    await expect(
      publishScanToCloud(scan, {
        cloudEnvironment: "env-1",
        environment,
        signal: controller.signal,
        fetch: async () => {
          const response = Response.json({});
          response.json = async () => {
            controller.abort(cancellation);
            throw controller.signal.reason;
          };
          return response;
        },
      }),
    ).rejects.toBe(cancellation);
  });
});

describe("independent Cloud destination authorization", () => {
  async function savedRecord(scan: string) {
    const manifest = JSON.parse(
      await readFile(join(scan, "scan-manifest.json"), "utf8"),
    );
    return {
      scanId: manifest.scan.id as string,
      scanDir: scan,
      sealManifestDigest:
        "sha256:" +
        createHash("sha256")
          .update(await readFile(join(scan, "scan-manifest.json")))
          .digest("hex"),
      progress: { status: "complete" },
      repositoryProvenance: {
        remote: "https://github.com/example/repo",
        repositoryPath: ".",
      },
    };
  }

  test.each([false, true])(
    "a scan cannot silently select even one authorized destination (saved: %s)",
    async (saved) => {
      const { scan, environment } = await fixture();
      const cloud = server();
      await expect(
        publishScanToCloud(scan, {
          environment,
          fetch: cloud.fetch,
          ...(saved ? { savedScan: await savedRecord(scan) } : {}),
        }),
      ).rejects.toThrow("independently selected Cloud repository");
      expect(cloud.calls.map((item) => item.method)).toEqual(["GET"]);
      expect(cloud.calls[0]!.url).toEndWith("/destinations");
    },
  );

  test("an explicit multi-repository environment does not authorize manifest-selected routing", async () => {
    const { scan, environment } = await fixture();
    const other = {
      ...destination,
      repository_id: "repo-2",
      repository_full_name: "example/other",
      repository_remote: "https://github.com/example/other",
    };
    const cloud = server();
    const fetch = async (url: string, request: RequestInit) =>
      url.endsWith("/destinations")
        ? Response.json({
            protocol_version: 1,
            destinations: [destination, other],
          })
        : cloud.fetch(url, request);
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch,
      }),
    ).rejects.toThrow("independently selected Cloud repository");
    expect(cloud.calls).toHaveLength(0);
  });

  test("external artifacts cannot change an independently chosen repository", async () => {
    const { scan, environment } = await fixture();
    const path = join(scan, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(path, "utf8"));
    manifest.scan.target.remote = "https://github.com/example/other";
    await writeFile(path, JSON.stringify(manifest));
    const cloud = server();
    await expect(
      publishScanToCloud(scan, {
        environment,
        cloudEnvironment: "env-1",
        fetch: cloud.fetch,
      }),
    ).rejects.toThrow("does not match the independently selected");
    expect(cloud.calls.map((item) => item.method)).toEqual(["GET"]);
  });

  test.each([false, true])(
    "interactive publication uses an explicit repository choice (saved: %s)",
    async (saved) => {
      const { scan, environment } = await fixture();
      const cloud = server();
      let prompted = false;
      await publishScanToCloud(scan, {
        environment,
        fetch: cloud.fetch,
        ...(saved ? { savedScan: await savedRecord(scan) } : {}),
        selectDestination: async (choices) => {
          prompted = true;
          return choices[0]!;
        },
      });
      expect(prompted).toBe(true);
      expect(cloud.create?.repository_id).toBe(destination.repository_id);
    },
  );

  test.each([
    { repository_id: "other" },
    { connector_id: "other" },
    { repository_remote: "https://github.com/example/other" },
  ])(
    "revalidates the selected repository when destination discovery changes (%j)",
    async (changed) => {
      const { scan, environment } = await fixture();
      const cloud = server({ destinations: [{ ...destination, ...changed }] });
      await expect(
        publishScanToCloud(scan, {
          environment,
          fetch: cloud.fetch,
          selectDestination: async () => destination,
        }),
      ).rejects.toThrow("not an authorized destination");
      expect(cloud.calls.map((c) => c.method)).toEqual(["GET"]);
    },
  );

  test("saved repository provenance cannot override an independently chosen destination", async () => {
    const { scan, environment } = await fixture();
    const other = {
      ...destination,
      repository_id: "repo-2",
      repository_full_name: "example/other",
      repository_remote: "https://github.com/example/other",
    };
    const cloud = server({ destinations: [destination, other] });
    await expect(
      publishScanToCloud(scan, {
        environment,
        fetch: cloud.fetch,
        cloudEnvironment: "env-1",
        savedScan: await savedRecord(scan),
        selectDestination: async () => other,
      }),
    ).rejects.toThrow("does not match the independently selected");
    expect(cloud.calls.map((item) => item.method)).toEqual(["GET"]);
  });

  test.each(["revision", "scope", "findings"] as const)(
    "rejects a replacement %s even when local artifact hashes match",
    async (field) => {
      const { scan, environment } = await fixture(undefined, "completed-scan");
      const manifestPath = join(scan, "scan-manifest.json");
      const original = await readFile(manifestPath, "utf8");
      const manifest = JSON.parse(original);
      if (field === "scope") {
        manifest.scan.scope.includePaths = ["src"];
        manifest.scan.mode = "scoped_path";
        await writeFile(manifestPath, JSON.stringify(manifest));
        await loadContract(scan, { pluginRoot: PLUGIN_ROOT });
      }
      const savedScan = await savedRecord(scan);
      if (field === "scope") {
        await writeFile(manifestPath, original);
      } else {
        if (field === "revision")
          manifest.scan.target.revision = "b".repeat(40);
        else {
          const file = join(scan, "findings.json");
          const findings = JSON.parse(await readFile(file, "utf8"));
          findings.findings[0].summary = "replacement finding";
          const bytes = JSON.stringify(findings);
          await writeFile(file, bytes);
          manifest.scan.artifacts.find(
            (f: { path: string }) => f.path === "findings.json",
          ).sha256 = hash("sha256", bytes);
        }
        await writeFile(manifestPath, JSON.stringify(manifest));
      }
      await loadContract(scan, { pluginRoot: PLUGIN_ROOT });
      const cloud = server();
      await expect(
        publishScanToCloud(scan, {
          environment,
          cloudEnvironment: "env-1",
          fetch: cloud.fetch,
          savedScan,
        }),
      ).rejects.toThrow("manifest changed after completion");
      expect(cloud.calls).toHaveLength(0);
    },
  );

  test("requires a saved manifest seal and publishes only independently sealed reports", async () => {
    const { scan, environment } = await fixture(undefined, "completed-scan");
    const savedScan = await savedRecord(scan);
    const cloud = server();
    const options = {
      environment,
      cloudEnvironment: "env-1",
      fetch: cloud.fetch,
    };
    await expect(
      publishScanToCloud(scan, {
        ...options,
        savedScan: { ...savedScan, sealManifestDigest: null },
      }),
    ).rejects.toThrow("no sealed manifest digest");
    const file = join(scan, "report.md");
    const bytes = await readFile(file);
    const saved = {
      ...savedScan,
      sealReportDigest: "sha256:" + hash("sha256", bytes),
    };
    await writeFile(file, "replacement");
    await expect(
      publishScanToCloud(scan, { ...options, savedScan: saved }),
    ).rejects.toThrow("report.md");
    expect(cloud.calls).toHaveLength(0);
    await publishScanToCloud(scan, { ...options, savedScan });
    expect(cloud.create?.artifacts.map((a) => a.name)).not.toContain(
      "report.md",
    );
    await writeFile(file, bytes);
    const next = server();
    await publishScanToCloud(scan, {
      ...options,
      fetch: next.fetch,
      savedScan: saved,
    });
    expect(next.create?.artifacts.map((a) => a.name)).toContain("report.md");
  });

  test.each(["directory", "remote", "repositoryPath", "status"])(
    "rejects a saved-scan %s mismatch before network",
    async (field) => {
      const { scan, environment } = await fixture();
      const savedScan = await savedRecord(scan);
      if (field === "directory") {
        const other = join(await temporaryDirectory(), "claimed-existing-id");
        await cp(scan, other, { recursive: true });
        savedScan.scanDir = other;
      } else if (field === "status") savedScan.progress.status = "running";
      else if (field === "remote")
        savedScan.repositoryProvenance.remote =
          "https://github.com/example/other";
      else savedScan.repositoryProvenance.repositoryPath = "nested";
      const cloud = server();
      await expect(
        publishScanToCloud(scan, {
          environment,
          fetch: cloud.fetch,
          savedScan,
        }),
      ).rejects.toThrow("saved repository provenance");
      expect(cloud.calls).toHaveLength(0);
    },
  );
});
