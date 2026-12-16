import { sha256 } from "./support/finding-identity.js";
import { readJson, writeJson } from "./support/json.js";
import { reseal } from "./support/sealed-scan.js";
import type { FindingsDocument } from "../src/models.js";
import { VERSION } from "../src/version.js";
import { responding } from "./support/responses.js";
import { rejecting } from "./support/errors.js";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, test, mock } from "bun:test";
import {
  publishFindingsCsvToCloud,
  publishScanToCloud,
  readCloudCredentials,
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

  test.each(["repository", "deep_repository", "scoped_path"])(
    "publishes inline %s review metadata without a coverage file",
    async (mode) => {
      const { scan, environment, metadata } = await inlineFixture({
        mode,
        scope: {
          includePaths: [mode === "scoped_path" ? "src" : "."],
          excludePaths: ["generated/**"],
        },
      });
      const fetch = mock((_url: string, _options: RequestInit) =>
        receiptResponse(),
      );
      await publishScanToCloud(scan, { environment, fetch });
      expect(fetch).toHaveBeenCalledTimes(1);
      const payload = JSON.parse(String(fetch.mock.lastCall?.[1].body));
      expect(payload.scan).toEqual({
        ...metadata,
        sealedAt: metadata.completedAt,
      });
    },
  );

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

  test("forwards supplied affected assets in order", async () => {
    const { scan, environment } = await fixture(undefined, "completed-scan");
    const path = join(scan, "findings.json");
    const document = await readJson<FindingsDocument>(path);
    const assets = [
      { name: "archive-worker", type: "service" },
      { name: "archive-parser", type: "package" },
    ];
    document.findings[0]!.affectedAssets = assets;
    await writeJson(path, document);
    await reseal(scan);

    const fetch = mock((_url: string, _options: RequestInit) =>
      receiptResponse(),
    );
    await publishScanToCloud(scan, { environment, fetch });
    const payload = JSON.parse(String(fetch.mock.lastCall?.[1].body));
    expect(payload.findings[0].affectedAssets).toEqual(assets);
  });

  test("posts validated findings and scan provenance with only ChatGPT access credentials", async () => {
    const { scan, environment } = await fixture(
      process.platform === "win32" ? "home" : " home ",
    );
    const manifest = JSON.parse(
      await readFile(join(scan, "scan-manifest.json"), "utf8"),
    );
    const findings = JSON.parse(
      await readFile(join(scan, "findings.json"), "utf8"),
    );
    const fetchMock = mock(async (url: string, options: RequestInit) => {
      expect(new URL(String(url)).origin).toBe("https://chatgpt.com");
      expect(options).toMatchObject({
        method: "POST",
        redirect: "error",
        headers: {
          Authorization: "Bearer synthetic-access-token",
          "ChatGPT-Account-ID": "synthetic-account",
          "Content-Type": "application/json",
          Accept: "application/json",
        },
      });
      expect(JSON.parse(String(options!.body))).toEqual({
        schemaVersion: "1.0",
        scan: { ...manifest.scan, sealedAt: manifest.scan.completedAt },
        findings: findings.findings,
      });
      expect(JSON.stringify(options)).not.toContain("synthetic-refresh-token");
      expect(JSON.stringify(options)).not.toContain("synthetic-id-token");
      expect(options!.signal).toBeInstanceOf(AbortSignal);
      return Response.json(
        { ...receipt, finding_ids: ["opaque-cloud-id"] },
        { status: 201 },
      );
    });
    const result = await publishScanToCloud(scan, {
      environment: { ...environment, OPENAI_API_KEY: "synthetic-api-key" },
      fetch: fetchMock,
    });
    expect(result).toEqual({
      scanId: manifest.scan.id,
      findingIds: ["opaque-cloud-id"],
      findingCount: 1,
    });
    delete manifest.scan.sealedAt;
    await writeFile(join(scan, "scan-manifest.json"), JSON.stringify(manifest));
    await publishScanToCloud(scan, { environment, fetch: fetchMock });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(
      JSON.parse(await readFile(join(scan, "scan-manifest.json"), "utf8")).scan,
    ).not.toHaveProperty("sealedAt");
  });

  test("uses the shared Cloud API base while preserving the publication URL override", async () => {
    const { scan, environment } = await fixture();
    const cloudBase = "https://cloud.example.test/pilot/backend-api/aardvark";
    const urls: string[] = [];
    const fetch = (url: string) => {
      urls.push(url);
      return receiptResponse();
    };
    const publishUrl = "https://other-cloud.example.test/publish";
    const loopback = "http://127.1.2.3:8080/%23a%3Fb?route=a%2Fb";
    for (const endpoint of ["", publishUrl, loopback]) {
      await publishScanToCloud(scan, {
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
    const { scan, home, environment } = await fixture();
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
        publishScanToCloud(scan, { environment: env, fetch }),
      ).rejects.toThrow(key);
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  test("reuses the dedicated Codex Security login and honors an explicit logout", async () => {
    const { scan, environment } = await fixture();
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
    await publishScanToCloud(scan, { environment, fetch: send });
    await setCodexSecurityCredentialLogout(home, true);
    await expect(
      publishScanToCloud(scan, { environment, fetch: send }),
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
      const { scan, environment } = await fixture();
      const fetch = mock(responding("synthetic-access-token", status));
      const upload = publishScanToCloud(scan, { environment, fetch });
      await expect(upload).rejects.toThrow(`HTTP ${status}`);
      await expect(upload).rejects.toThrow(advice);
      await expect(upload).rejects.toMatchObject({
        message: expect.not.stringContaining("synthetic-access-token"),
      });
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  test("identifies an unconfirmed transport failure and preserves its cause without retrying", async () => {
    const { scan, environment } = await fixture();
    const cause = new Error("connection reset");
    const fetch = mock(async () => {
      throw cause;
    });
    await expect(
      publishScanToCloud(scan, { environment, fetch }),
    ).rejects.toMatchObject({
      message: expect.stringContaining("not confirmed: connection reset"),
      cause,
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  test.each(["request", "receipt"])(
    "propagates the caller's cancellation during the %s",
    async (stage) => {
      const { scan, environment } = await fixture();
      const controller = new AbortController();
      const cancellation = new Error("publication cancelled");
      let observed: AbortSignal | undefined;
      const interrupt = async () => {
        controller.abort(cancellation);
        throw new Error("connection closed");
      };
      await expect(
        publishScanToCloud(scan, {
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
