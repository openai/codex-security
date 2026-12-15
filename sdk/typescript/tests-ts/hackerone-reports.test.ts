import { afterEach, expect, mock, test } from "bun:test";
import {
  chmod,
  readFile,
  readdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { exportHackerOneReports } from "../src/hackerone-reports.js";
import { dependencies } from "./cli-fixtures.js";
import projection from "./fixtures/hackerone-reports-v1.json";
import { expectCliExit } from "./support/cli-expect.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("h1-export-");
afterEach(cleanup);

const environment = {
  HACKERONE_API_USERNAME: "example",
  HACKERONE_API_TOKEN: "synthetic",
};
function report(id = "7101", program = "11", title = "Example title") {
  return {
    type: "report",
    id,
    attributes: {
      title,
      state: "triaged",
      vulnerability_information: "omitted narrative",
      last_activity_at: "2026-10-01T12:00:00.000187Z",
    },
    relationships: {
      program: { data: { type: "program", id: program } },
      severity: {
        data: { attributes: { rating: id === "7101" ? "medium" : "none" } },
      },
      reporter: { data: { attributes: { username: "omitted-user" } } },
    },
  };
}

function selection(dir: string) {
  return {
    environment,
    programId: "11",
    reportIds: "7101",
    output: join(dir, "reports.json"),
    fetch: mock(async () => Response.json({ data: report() })),
  };
}

const args = [
  "hackerone",
  "export",
  "--program-id",
  "11",
  "--output",
  "reports.json",
  "--report-ids",
];

test("the CLI exports only the selected fields and prints only the count and path", async () => {
  const dir = await temporaryDirectory();
  await writeFile(join(dir, "capture.txt"), "test.capture.ticket\n");
  const ids = ["7101", "9007199254740993"];
  const requested: string[] = [];
  const { stdout, stderr } = await expectCliExit(
    0,
    [...args, ids.join(","), "--capture", "capture.txt", "--json"],
    {
      ...dependencies({ currentDirectory: dir, environment }),
      async hostedScannerFetch(url, init) {
        requested.push(url.href);
        expect(init).toMatchObject({
          method: "GET",
          redirect: "error",
          cache: "no-store",
        });
        expect(new Headers(init.headers).get("authorization")).toBe(
          "Basic " + Buffer.from("example:synthetic").toString("base64"),
        );
        return Response.json({ data: report(url.pathname.split("/").at(-1)) });
      },
    },
  );
  expect(requested).toEqual(
    ids.map((id) => `https://api.hackerone.com/v1/reports/${id}`),
  );
  const output = join(dir, "reports.json");
  expect(JSON.parse(stdout)).toEqual({ reports: 2, output });
  expect(stderr).toBe("");
  expect(JSON.parse(await readFile(output, "utf8"))).toEqual({
    capture: "test.capture.ticket",
    projection,
  });
  if (process.platform !== "win32")
    expect((await stat(output)).mode & 0o777).toBe(0o600);
});

test("rejects invalid capture files before fetching reports", async () => {
  const dir = await temporaryDirectory();
  const path = join(dir, "capture.txt");
  const { fetch } = selection(dir);
  const check = async (file: string, error: string) => {
    const { stderr } = await expectCliExit(
      2,
      [...args, "7101", "--capture", file],
      {
        ...dependencies({ currentDirectory: dir, environment }),
        hostedScannerFetch: fetch,
      },
    );
    expect(stderr).toContain(error);
  };
  await writeFile(path, Buffer.from([0xff]));
  await check(path, "UTF-8");
  await writeFile(path, "first second");
  await check(path, "one signed capture ticket");
  await check(dir, "regular files");
  if (process.platform !== "win32") {
    await writeFile(path, "ticket");
    await symlink(path, join(dir, "link"));
    await check("link", "regular files");
  }
  expect(fetch).not.toHaveBeenCalled();
});

test("rejects invalid selections and occupied output paths before fetching", async () => {
  const options = selection(await temporaryDirectory());
  for (const reportIds of ["7101,7101", "7101,", "../7101"])
    await expect(
      exportHackerOneReports({ ...options, reportIds }),
    ).rejects.toThrow("distinct decimal");
  await writeFile(options.output, "existing");
  await expect(exportHackerOneReports(options)).rejects.toMatchObject({
    code: "EEXIST",
  });
  expect(options.fetch).not.toHaveBeenCalled();
  expect(await readFile(options.output, "utf8")).toBe("existing");
});

test("preserves a competing file created while reports are in flight", async () => {
  const dir = await temporaryDirectory();
  const options = selection(dir);
  options.fetch.mockImplementation(async () => {
    await writeFile(options.output, "other export", { flag: "wx" });
    return Response.json({ data: report() });
  });
  await expect(exportHackerOneReports(options)).rejects.toMatchObject({
    code: "EEXIST",
  });
  expect(await readdir(dir)).toEqual(["reports.json"]);
  expect(await readFile(options.output, "utf8")).toBe("other export");
});

test("an invalid or inaccessible second report leaves no partial export", async () => {
  const dir = await temporaryDirectory();
  const invalid = Buffer.from(JSON.stringify({ data: report("7102") }));
  invalid[invalid.indexOf("Example")] = 0xff;
  for (const second of [
    Response.json({ data: report("7102", "22") }),
    Response.json({ data: report() }),
    Response.json({ data: report("7102", "11", "a".repeat(513)) }),
    Response.json({ data: report("7102", "11", "bad\0title") }),
    new Response(null, { status: 403 }),
    new Response("invalid JSON"),
    new Response(invalid),
  ]) {
    await expect(
      exportHackerOneReports({
        ...selection(dir),
        reportIds: "7101,7102",
        fetch: async (url) =>
          url.pathname.endsWith("/7101")
            ? Response.json({ data: report() })
            : second,
      }),
    ).rejects.toThrow();
    expect(await readdir(dir)).toEqual([]);
  }
});

test.skipIf(process.platform === "win32")(
  "refuses a replaceable destination before reading a report",
  async () => {
    const dir = await temporaryDirectory();
    const options = selection(dir);
    await chmod(dir, 0o777);
    await expect(exportHackerOneReports(options)).rejects.toThrow();
    expect(options.fetch).not.toHaveBeenCalled();
    expect(await readdir(dir)).toEqual([]);
  },
);

test("projects scope and CVEs without exporting a large activity history", async () => {
  const options = selection(await temporaryDirectory());
  const source = report();
  const data = {
    ...source,
    attributes: {
      ...source.attributes,
      cve_ids: ["CVE-2025-1234", "CVE-2024-1234", "CVE-2025-1234"],
    },
    relationships: {
      ...source.relationships,
      severity: {},
      structured_scope: {
        data: {
          id: "42",
          attributes: { asset_type: "URL", asset_identifier: "omitted" },
        },
      },
      activities: {
        data: Array.from({ length: 260 }, () => ({
          attributes: { message: "x".repeat(8 * 1024) },
        })),
      },
    },
  };
  await exportHackerOneReports({
    ...options,
    fetch: async () => Response.json({ data }),
  });
  const { severity_rating, ...fields } = projection.reports[0]!;
  expect(JSON.parse(await readFile(options.output, "utf8"))).toEqual({
    ...projection,
    reports: [
      {
        ...fields,
        cve_ids: ["CVE-2024-1234", "CVE-2025-1234"],
        scope: { id: "42", asset_type: "URL" },
      },
    ],
  });
});

test.skipIf(process.platform === "win32").each([0o400, 0o700])(
  "keeps private exports readable and staging traversable under umask %i",
  async (umask) => {
    const dir = await temporaryDirectory();
    const options = selection(dir);
    const previousUmask = process.umask(umask);
    try {
      await exportHackerOneReports(options);
      expect((await stat(options.output)).mode & 0o777).toBe(0o600);
      expect(
        JSON.parse(await readFile(options.output, "utf8")).reports,
      ).toHaveLength(1);
      expect(await readdir(dir)).toEqual(["reports.json"]);
    } finally {
      process.umask(previousUmask);
    }
  },
);
