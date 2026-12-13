import { afterEach, expect, test } from "bun:test";
import {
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
import { runNodePython } from "./support/python-probe.js";
import { useTestPython } from "./support/python.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const python = useTestPython();
const temporary = createTemporaryDirectoriesSync(true);
afterEach(temporary.cleanup);
const examples = join(import.meta.dir, "../../../examples/tenable-one");
const base = "/api/v1/t1/inventory/export/";
const id = asset.asset_id,
  finding = "8a907774-2830-44f8-98ff-530a128ca621";
const assets = `asset_id,asset_class,asset_name\n${id},CODE_REPOSITORY,example/repo\n`;
const header =
  "finding_id,asset_id,finding_name,finding_severity,state,file_path,code_line_number\n";
const csv = header + `${finding},${id},Sample,HIGH,ACTIVE,src/main.py,7\n`;
const skipWait = async () => {};
const linux = test.skipIf(process.platform !== "linux");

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

linux(
  "requests and writes the same selection as Python from selected API chunks",
  async () => {
    const dir = temporary.create("tenable-");
    const responses = [...job(finding, assets), ...job(id, header, csv)];
    const py = runNodePython(
      python()!,
      [
        "-c",
        `
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from download import download
calls = []
responses = iter(json.load(sys.stdin))
def request(*args):
    calls.append(args)
    return next(responses).encode()
download(sys.argv[2], [sys.argv[3]], sys.argv[4], Path(sys.argv[5]), request, lambda _: None)
print(json.dumps(calls))
`,
        examples,
        id,
        finding,
        repositoryUrl,
        join(dir, "python.json"),
      ],
      { input: JSON.stringify(responses) },
    );
    expect(py.status, py.stderr).toBe(0);
    const calls: unknown[] = [];
    let polls = 0;
    const output = join(dir, "selection.json");
    const count = await download(
      id,
      [finding],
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
    expect(calls).toEqual(JSON.parse(py.stdout));
    expect(count).toBe(1);
    expect(polls).toBe(2);
    expect(statSync(output).mode & 0o777).toBe(0o600);
    expect(readFileSync(output)).toEqual(
      readFileSync(join(dir, "python.json")),
    );
  },
);

linux(
  "rejects unexpected rows and malformed job responses before publishing",
  async () => {
    const dir = temporary.create("tenable-");
    const output = join(dir, "selection.json");
    for (const responses of [
      job(finding, assets.replace(id, finding)),
      ...[header, csv.replace(id, finding), csv.replace(finding, id)].map(
        (data) => [...job(finding, assets), ...job(id, data)],
      ),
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
  },
);

linux("checks output and selection before making any requests", async () => {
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
    "http://example.org/x",
    "https://example.org/x?secret",
    "https://exa\nmple.org/x",
  ])
    await expect(
      download(id, [finding], url, join(dir, "new"), request),
    ).rejects.toThrow();
  await expect(
    download(id, [finding, finding], repositoryUrl, join(dir, "new"), request),
  ).rejects.toThrow();
  expect(calls).toBe(0);
  expect(readFileSync(existing, "utf8")).toBe("keep");
});

linux(
  "does not follow a replaced parent or overwrite a racing writer",
  async () => {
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
    }
    expect(readdirSync(reports)).toEqual(["selection.json"]);
    expect(readFileSync(output, "utf8")).toBe("keep");
  },
);

linux("names the timed-out export and stops after 60 polls", async () => {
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
    expect(() => tenableRequest("access", bad)).toThrow(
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
