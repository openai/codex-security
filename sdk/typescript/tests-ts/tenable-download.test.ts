import { afterEach, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  download,
  tenableRequest,
} from "../../../examples/tenable-one/download.mts";
import { asset, repositoryUrl } from "./support/tenable.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const temporary = createTemporaryDirectoriesSync(true);
afterEach(temporary.cleanup);
const base = "/api/v1/t1/inventory/export/";
const id = asset.asset_id,
  finding = "8a907774-2830-44f8-98ff-530a128ca621";
const assets = `asset_id,asset_class,asset_name\n${id},CODE_REPOSITORY,example/repo\n`;
const header =
  "finding_id,asset_id,finding_name,finding_severity,state,file_path,code_line_number\n";
const csv = header + `${finding},${id},Sample,HIGH,ACTIVE,src/main.py,7\n`;
const skipWait = async () => {};
const second = "abc07774-2830-44f8-98ff-530a128ca621";

function job(export_id: string, ...chunks: string[]) {
  return [
    JSON.stringify({ export_id }),
    JSON.stringify({ export_id, status: "PROCESSING" }),
    JSON.stringify({
      export_id,
      status: "FINISHED",
      chunks_available: chunks.map((_, i) => i + 3),
    }),
    ...chunks,
  ];
}

test("requests only selected IDs, polls each job and reads all chunks in order", async () => {
  const dir = temporary.create("tenable-");
  const responses = [
    ...job(finding, assets),
    ...job(second, header, csv),
    ...job(id, csv.replace(finding, second)),
  ];
  const calls: [string, string, unknown?][] = [];
  let polls = 0;
  const output = join(dir, "selection.json");
  const count = await download(
    id,
    [finding, second],
    repositoryUrl,
    output,
    async (...args) => {
      calls.push(args);
      return Buffer.from(responses.shift()!);
    },
    async () => {
      polls++;
    },
  );
  for (const [kind, selected, jobId, chunks, fields] of [
    ["assets", id, finding, [3], ["asset_id", "asset_class", "asset_name"]],
    [
      "findings",
      finding,
      second,
      [3, 4],
      [
        "asset_id",
        "finding_id",
        "finding_name",
        "finding_severity",
        "state",
        "finding_description",
        "finding_solution",
        "file_path",
        "code_line_number",
      ],
    ],
    [
      "findings",
      second,
      id,
      [3],
      [
        "asset_id",
        "finding_id",
        "finding_name",
        "finding_severity",
        "state",
        "finding_description",
        "finding_solution",
        "file_path",
        "code_line_number",
      ],
    ],
  ] as const) {
    const [method, path, body] = calls.shift()!;
    const url = new URL(path, "https://cloud.tenable.com");
    expect(method).toBe("POST");
    expect(url.pathname).toBe(base + kind);
    expect(url.searchParams.get("file_format")).toBe("CSV");
    expect(url.searchParams.get("use_readable_name")).toBe("false");
    expect(url.searchParams.get("properties")).toBe(fields.join(","));
    expect(body).toEqual({
      filters: [
        {
          property: kind === "assets" ? "asset_id" : "finding_id",
          operator: "=",
          value: [selected],
        },
      ],
    });
    for (const suffix of [
      "status",
      "status",
      ...chunks.map((index) => "download/" + index),
    ]) {
      expect(calls.shift()).toEqual(["GET", base + jobId + "/" + suffix]);
    }
  }
  expect(calls).toBeEmpty();
  expect(count).toBe(2);
  expect(polls).toBe(3);
  if (process.platform !== "win32")
    expect(statSync(output).mode & 0o777).toBe(0o600);
  expect(JSON.parse(readFileSync(output, "utf8"))).toEqual({
    format: "tenable-one-code-repository/v1",
    asset: {
      asset_id: id,
      asset_class: "CODE_REPOSITORY",
      asset_name: "example/repo",
    },
    repository_url: repositoryUrl,
    findings: [finding, second].map((finding_id) => ({
      asset_id: id,
      finding_id,
      finding_name: "Sample",
      severity: "HIGH",
      state: "ACTIVE",
      code_file_path: "src/main.py",
      code_line_number: 7,
    })),
  });
});

test("rejects unexpected rows and malformed job responses before publishing", async () => {
  const dir = temporary.create("tenable-");
  const output = join(dir, "selection.json");
  for (const responses of [
    job(finding, assets.replace(id, finding)),
    job(finding, assets + `${second},CODE_REPOSITORY,other/repo\n`),
    ...[
      header,
      csv + csv.slice(header.length).replace(finding, second),
      csv.replace(id, finding),
      csv.replace(finding, id),
    ].map((data) => [...job(finding, assets), ...job(id, data)]),
    ...[[true], [-1], [2, 2], ["../../status"]].map((chunks_available) => [
      JSON.stringify({ export_id: id }),
      JSON.stringify({ export_id: id, status: "FINISHED", chunks_available }),
    ]),
    [
      JSON.stringify({ export_id: id }),
      JSON.stringify({ export_id: finding, status: "QUEUED" }),
    ],
  ]) {
    let extra = false;
    await expect(
      download(
        id,
        [finding],
        repositoryUrl,
        output,
        async () => {
          if (!responses.length) extra = true;
          return Buffer.from(responses.shift()!);
        },
        skipWait,
      ),
    ).rejects.toThrow();
    expect(extra).toBe(false);
    expect(existsSync(output)).toBe(false);
  }
});

test("does not publish a partial selection when a later export fails", async () => {
  const output = join(temporary.create("tenable-"), "selection.json");
  const responses = [
    ...job(finding, assets),
    ...job(second, csv),
    JSON.stringify({ export_id: id }),
    JSON.stringify({ export_id: id, status: "ERROR" }),
  ];
  await expect(
    download(
      id,
      [finding, second],
      repositoryUrl,
      output,
      async () => Buffer.from(responses.shift()!),
      skipWait,
    ),
  ).rejects.toThrow("ERROR");
  expect(existsSync(output)).toBe(false);
});

test("checks output and selection before making any requests", async () => {
  const dir = temporary.create("tenable-");
  const existing = join(dir, "prior");
  writeFileSync(existing, "keep");
  symlinkSync(dir, join(dir, "alias"));
  symlinkSync(join(dir, "missing"), join(dir, "broken"));
  let calls = 0;
  const request = async () => {
    calls++;
    return Buffer.alloc(0);
  };
  for (const path of ["prior", "broken", "alias/selection"])
    await expect(
      download(id, [finding], repositoryUrl, join(dir, path), request),
    ).rejects.toThrow();
  for (const url of [
    "https://user:pass@example.org/x",
    "https://example.org/",
    "https://example.org/repo/%2e%2e",
    "http://example.org/x",
    "https://example.org/x?secret",
    "https://exa\nmple.org/x",
  ])
    await expect(
      download(id, [finding], url, join(dir, "new"), request),
    ).rejects.toThrow();
  for (const ids of [[], [finding, finding]])
    await expect(
      download(id, ids, repositoryUrl, join(dir, "new"), request),
    ).rejects.toThrow();
  expect(calls).toBe(0);
  expect(readFileSync(existing, "utf8")).toBe("keep");
});

test("rejects parent substitution, permission changes and racing writers", async () => {
  const dir = temporary.create("tenable-");
  const reports = join(dir, "reports");
  const moved = join(dir, "moved");
  mkdirSync(reports, { mode: 0o700 });
  const output = join(reports, "selection.json");
  for (const change of [
    () => {
      renameSync(reports, moved);
      mkdirSync(reports, { mode: 0o700 });
    },
    ...(process.platform === "win32" ? [] : [() => chmodSync(reports, 0o777)]),
    () => writeFileSync(output, "keep"),
  ]) {
    const responses = [...job(finding, assets), ...job(id, csv)];
    await expect(
      download(
        id,
        [finding],
        repositoryUrl,
        output,
        async () => {
          if (responses.length === 1) change();
          return Buffer.from(responses.shift()!);
        },
        skipWait,
      ),
    ).rejects.toThrow();
    expect(responses).toBeEmpty();
    expect(readdirSync(moved)).toEqual([]);
    if (process.platform !== "win32") chmodSync(reports, 0o700);
  }
  expect(readdirSync(reports)).toEqual(["selection.json"]);
  expect(readFileSync(output, "utf8")).toBe("keep");
});

test("names the timed-out export and stops after 60 polls", async () => {
  const output = join(temporary.create("tenable-"), "selection.json");
  let polls = 0;
  const pending = Buffer.from(
    JSON.stringify({ export_id: id, status: "QUEUED" }),
  );
  const result = download(
    id,
    [finding],
    repositoryUrl,
    output,
    async (method) => {
      if (method === "GET") polls++;
      return pending;
    },
    skipWait,
  );
  await expect(result).rejects.toThrow(
    `Tenable export ${id} did not finish within 60 polls`,
  );
  expect(polls).toBe(60);
  expect(existsSync(output)).toBe(false);
});

test("validates API keys and never follows redirects", async () => {
  for (const bad of ["private\r\nheader", "private\u00e9"])
    for (const [access, secret] of [
      [bad, "secret"],
      ["access", bad],
    ] as const)
      expect(() => tenableRequest(access, secret)).toThrow(
        /^Tenable API keys must be printable ASCII header values$/u,
      );
  const request = tenableRequest("access", "private", async (url, init) => {
    expect(url).toBe("https://cloud.tenable.com" + base + "assets");
    expect(init.redirect).toBe("manual");
    expect(new Headers(init.headers).get("X-ApiKeys")).toBe(
      "accessKey=access;secretKey=private",
    );
    return new Response("private", {
      status: 302,
      headers: { Location: "https://other.example/private" },
    });
  });
  await expect(request("GET", base + "assets")).rejects.toThrow(
    /^Tenable returned HTTP 302 for GET \/api\/v1\/t1\/inventory\/export\/assets$/u,
  );
});

test("preserves the original transport and response stream diagnostics", async () => {
  const error = new Error("Connection failed for token=fixture", {
    cause: new Error("ECONNRESET"),
  });
  const transport = tenableRequest("access", "secret", async () => {
    throw error;
  });
  await expect(transport("GET", base + "assets")).rejects.toBe(error);

  const stream = tenableRequest(
    "access",
    "secret",
    async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.error(error);
          },
        }),
      ),
  );
  await expect(stream("GET", base + "download/0")).rejects.toBe(error);
});

test("retries only pending downloads, caps retries and limits response bytes", async () => {
  for (const [method, path, statuses] of [
    ["GET", "download/0", [204, 204, 200]],
    ["GET", "download/0", [204, 204, 204, 204, 204]],
    ["GET", "status", [204]],
    ["POST", "assets", [204]],
  ] as const) {
    let calls = 0,
      waits = 0;
    const request = tenableRequest(
      "access",
      "secret",
      async () => new Response(null, { status: statuses[calls++]! }),
      async () => {
        waits++;
      },
    );
    const result = request(method, base + path);
    if (statuses.at(-1) === 200) expect(await result).toHaveLength(0);
    else await expect(result).rejects.toThrow("HTTP 204");
    expect(calls).toBe(statuses.length);
    expect(waits).toBe(calls - 1);
  }
  const oversized = tenableRequest(
    "access",
    "secret",
    async () => new Response(new Uint8Array(20 * 1024 * 1024 + 1)),
  );
  await expect(oversized("GET", base + "download/0")).rejects.toThrow(
    "chunk size",
  );
});
