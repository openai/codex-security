import { afterEach, expect, mock, test } from "bun:test";
import {
  chmod,
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { exportHackerOneReports } from "../src/hackerone-reports.js";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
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
        data: {
          type: "severity",
          attributes: { rating: id === "7101" ? "medium" : "none" },
        },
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

const command = ["hackerone", "export", "--program-id", "11", "--report-ids"];
const outputArgs = ["--output", "reports.json"];

test("the CLI exports only the selected fields and prints only the count and path", async () => {
  const dir = await temporaryDirectory();
  await writeFile(join(dir, "capture.txt"), "test.capture.ticket\n");
  const ids = projection.reports.map(({ id }) => id);
  const requested: string[] = [];
  const { stdout, stderr } = await expectCliExit(
    0,
    [
      ...command,
      ids.join(","),
      ...outputArgs,
      "--capture",
      "capture.txt",
      "--json",
    ],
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

test("rejects unsafe output and capture files before fetching reports", async () => {
  const dir = await temporaryDirectory();
  const outside = await temporaryDirectory();
  const { fetch } = selection(dir);
  const cli = {
    ...dependencies({ currentDirectory: dir, environment }),
    hostedScannerFetch: fetch,
  };
  const check = async (error: string, ...args: string[]) => {
    const { stderr } = await expectCliExit(
      2,
      [...command, "7101", ...args],
      cli,
    );
    expect(stderr).toContain(error);
  };
  await symlink(outside, join(dir, "link"), "junction");
  await check(
    "cannot traverse a repository symlink",
    "--output",
    "link/reports.json",
  );
  expect(await readdir(outside)).toEqual([]);
  const capture = (error: string, path: string) =>
    check(error, ...outputArgs, "--capture", path);
  const path = join(dir, "capture.txt");
  await writeFile(path, Buffer.from([0xff]));
  await capture("UTF-8", path);
  await writeFile(path, "first second");
  await capture("one signed capture ticket", path);
  await capture("regular files", dir);
  if (process.platform !== "win32") {
    await writeFile(path, "ticket");
    await symlink(path, join(dir, "ticket-link"));
    await capture("regular files", "ticket-link");
  }
  expect(fetch).not.toHaveBeenCalled();
});

test.skipIf(process.platform === "win32")(
  "checks checkout links before resolving parent traversals and external aliases",
  async () => {
    const dir = await temporaryDirectory();
    const outside = await temporaryDirectory();
    const child = join(outside, "child");
    await mkdir(child);
    await symlink(child, join(dir, "jump"));
    const alias = join(outside, "alias");
    await symlink(join(dir, "jump"), alias);
    const options = { ...selection(dir), currentDirectory: dir };
    await writeFile(join(dir, "ticket"), "wrong.ticket");
    await writeFile(join(outside, "ticket"), "external.ticket");
    await expect(
      exportHackerOneReports({ ...options, capture: "jump/../ticket" }),
    ).rejects.toThrow("repository directory links");
    for (const output of ["jump/../reports.json", join(alias, "reports.json")])
      await expect(
        exportHackerOneReports({ ...options, output }),
      ).rejects.toThrow("cannot traverse a repository symlink");
    expect(options.fetch).not.toHaveBeenCalled();
  },
);

test("refuses a parent redirected during the request", async () => {
  const dir = await temporaryDirectory();
  const outside = await temporaryDirectory();
  const parent = join(dir, "out");
  await mkdir(parent);
  const options = selection(parent);
  options.fetch.mockImplementation(async () => {
    await rename(parent, join(dir, "previous"));
    await symlink(outside, parent, "junction");
    return Response.json({ data: report() });
  });
  await expect(exportHackerOneReports(options)).rejects.toThrow("changed");
  expect(await readdir(outside)).toEqual([]);
});

test("interruption cancels the request and discards the batch", async () => {
  const dir = await temporaryDirectory();
  const signals = new FakeSignals();
  const requested: string[] = [];
  let requestSignal: AbortSignal | null | undefined;
  await expectCliExit(130, [...command, "7101,7102", ...outputArgs], {
    ...dependencies({ environment, currentDirectory: dir, signals }),
    async hostedScannerFetch(url, init) {
      requested.push(url.pathname);
      requestSignal = init.signal;
      signals.emit("SIGINT");
      return Response.json({ data: report() });
    },
  });
  expect(requestSignal?.aborted).toBe(true);
  expect(requested).toEqual(["/v1/reports/7101"]);
  expect(await readdir(dir)).toEqual([]);
});

test("reports which request failed without publishing earlier reports", async () => {
  const dir = await temporaryDirectory();
  await expect(
    exportHackerOneReports({
      ...selection(dir),
      reportIds: "7101,7102",
      fetch: async (url) => {
        if (url.pathname.endsWith("/7102")) throw new Error("fetch failed");
        return Response.json({ data: report() });
      },
    }),
  ).rejects.toThrow(/7102.*fetch failed/u);
  expect(await readdir(dir)).toEqual([]);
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
  const wrongType = report("7102");
  wrongType.relationships.severity.data.type = "program";
  for (const second of [
    Response.json({ data: wrongType }),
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
  const scope = {
    type: "structured-scope",
    id: "42",
    attributes: { asset_type: "URL", asset_identifier: "omitted" },
  };
  const comment = { attributes: { message: "x".repeat(8 * 1024) } };
  const cve_ids = ["CVE-2025-1234", "CVE-2024-1234", "CVE-2025-1234"];
  const data = {
    ...source,
    attributes: { ...source.attributes, cve_ids },
    relationships: {
      ...source.relationships,
      severity: {},
      structured_scope: { data: scope },
      activities: { data: Array(260).fill(comment) },
    },
  };
  options.fetch.mockResolvedValue(Response.json({ data }));
  await exportHackerOneReports(options);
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
