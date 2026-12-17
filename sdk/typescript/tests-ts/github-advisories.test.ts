import { expect, mock, test } from "bun:test";
import {
  importGitHubAdvisories,
  type GitHubAdvisoryImportOptions,
} from "../src/github-advisories.js";
import { main } from "../src/cli.js";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import {
  importedAdvisory,
  githubClient,
  secondaryRateLimit,
} from "./support/github-import-fixtures.js";

const repository = "example/project";
const defaultAdvisory = importedAdvisory();
const id = defaultAdvisory.ghsaId;
const path = "/repos/example/project/security-advisories";
const argv = ["import", "github-advisories", repository];
function collect(
  respond: (url: URL) => Response,
  options: Partial<GitHubAdvisoryImportOptions> = {},
) {
  return importGitHubAdvisories(
    { repository, ...options },
    { environment: {}, createGitHub: async () => githubClient(respond) },
  );
}

test.each([
  [403, "GitHub denied security advisory access", {}],
  [403, "rate limited", { "retry-after": "60" }],
  [404, "GitHub repository or security advisory was not found", {}],
] as const)(
  "reports advisory guidance for HTTP %i (%s)",
  async (status, message, headers) => {
    await expect(
      collect(() => Response.json({}, { status, headers })),
    ).rejects.toThrow(message);
  },
);

test("distinguishes a secondary rate limit from an advisory permission error", async () => {
  await expect(collect(() => secondaryRateLimit())).rejects.toThrow(
    "rate limited",
  );
});

test("carries only the next cursor onto the authenticated repository route", async () => {
  const target =
    "https://elsewhere.test/repositories/1/security-advisories?state=draft";
  const next = `<${target}&after=two%3D>; rel="next"`;
  const prev = `<${target}&before=one%3D>; rel="prev"`;
  const first = defaultAdvisory.advisory;
  const second = { ...first, ghsa_id: "GHSA-2222-3333-4444" };
  const third = { ...first, ghsa_id: "GHSA-3333-4444-5555" };
  const pages = (middle: string, middleStatus = 200) => {
    const pending = [
      { after: null, link: next, advisory: first },
      { after: "two=", link: middle, advisory: second, status: middleStatus },
      { after: "three=", link: prev, advisory: third },
    ];
    return collect((url) => {
      const { after, link, advisory, status = 200 } = pending.shift()!;
      expect(url.origin + url.pathname).toBe("https://api.github.com" + path);
      expect(url.searchParams.get("state")).toBe("published");
      expect(url.searchParams.get("per_page")).toBe("100");
      expect(url.searchParams.get("after")).toBe(after);
      return Response.json([advisory], { status, headers: { link } });
    });
  };
  const rows = await pages(`<${target}&after=three%3D>; rel="next", ${prev}`);
  expect(rows.map((row) => row.advisory)).toEqual([first, second, third]);
  for (const link of [next, `<${target}>; rel="next"`])
    await expect(pages(link)).rejects.toThrow("invalid advisory pagination");
  await expect(pages(prev, 429)).rejects.toThrow("rate limited");
});

test.each([
  ["repository", id, "GHSA-2222-3333-4444"],
  ["global", id, "GHSA-2222-3333-4444"],
  ["repository", "GHSA-2345-6789-kfgh", "GHSA-2345-6789-Kfgh"],
] as const)(
  "an exact %s advisory %s must reject %s",
  async (source, requested, returned) => {
    const other = { ...defaultAdvisory.advisory, ghsa_id: returned };
    await expect(
      collect(() => Response.json(other), { source, advisoryIds: [requested] }),
    ).rejects.toThrow("advisory ID");
  },
);

test("an explicit repository ID can retrieve a private draft", async () => {
  const draft = { ...defaultAdvisory.advisory, state: "draft" as const };
  const rows = await collect(
    (url) => {
      expect(url.pathname).toBe(
        `/repos/Example/Project/security-advisories/${id}`,
      );
      expect(url.searchParams.has("state")).toBe(false);
      return Response.json(draft);
    },
    { repository: "Example/Project", advisoryIds: [` ${id} `] },
  );
  expect(rows[0]!.advisory).toEqual(draft);
});

test("invalid advisory selectors fail before GitHub authentication", async () => {
  const createGitHub = mock(async () => githubClient(() => Response.json([])));
  for (const [options, message] of [
    [{ source: "global" }, "explicit GHSA IDs"],
    [{ advisoryIds: [id], state: "draft" }, "only filters repository lists"],
    [{ repository: "Example/Kit" }, "OWNER/REPO"],
    [{ repository: "ſample/project" }, "OWNER/REPO"],
    [{ advisoryIds: ["GHſA-2345-6789-cfgh"] }, "GHSA-xxxx"],
    [{ advisoryIds: ["GHSA-2345-6789-Kfgh"] }, "GHSA-xxxx"],
  ] as const)
    await expect(
      importGitHubAdvisories({ repository, ...options }, { createGitHub }),
    ).rejects.toThrow(message);
  expect(createGitHub).not.toHaveBeenCalled();
});

test("advisory CLI selects each exact public ID once", async () => {
  const expected = importedAdvisory("global");
  const { runCli, stdout } = createCliTest(main);
  const requests: string[] = [];
  const flags = [
    "--github-advisory-source",
    "global",
    "--github-advisory",
    id.toUpperCase(),
    "--github-advisory",
    id.toLowerCase(),
    "--json",
  ];
  const sdk = dependencies({
    importGitHubAdvisories: (options) =>
      collect((url) => {
        requests.push(url.pathname);
        return Response.json(expected.advisory);
      }, options),
  });
  expect(await runCli([...argv, ...flags], sdk)).toBe(0);
  expect(requests).toEqual(["/advisories/" + id]);
  expect(JSON.parse(stdout.text())).toEqual([expected]);
});

test("advisory CLI documents repository list defaults", async () => {
  const { runCli, stdout } = createCliTest(main);
  expect(
    await runCli(
      ["import", "github-advisories", "--schema", "--json"],
      dependencies(),
    ),
  ).toBe(0);
  expect(JSON.parse(stdout.text()).options.properties).toMatchObject({
    githubAdvisorySource: { default: "repository" },
    githubState: { default: "published" },
  });
});

test.each([
  ["advisory request failed", 2, ["--json", "--full-output"]],
  ["SIGTERM", 143, ["--format", "jsonl", "--full-output"]],
  ["SIGINT", 130, []],
] as const)(
  "advisory CLI reports %s and releases signal handlers",
  async (message, code, flags) => {
    const signals = new FakeSignals();
    const { stdout, stderr, runCli } = createCliTest(main);
    const sdk = dependencies({
      signals,
      importGitHubAdvisories: async ({ signal }) => {
        if (message === "SIGTERM" || message === "SIGINT") {
          signals.emit(message);
          signal!.throwIfAborted();
          return [];
        }
        throw new Error(message);
      },
    });
    expect(await runCli([...argv, ...flags], sdk)).toBe(code);
    if (message === "SIGINT")
      expect(stderr.text()).toContain("GitHub advisory import canceled");
    else
      expect(JSON.parse(stdout.text())).toMatchObject({
        ok: false,
        error: { code: "GITHUB_IMPORT_FAILED", message },
      });
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  },
);

test("rejects malformed successful advisory lists", async () => {
  for (const body of ["bad data", [null], [{}], [{ ghsa_id: "invalid" }]])
    await expect(
      collect(() =>
        typeof body === "string" ? new Response(body) : Response.json(body),
      ),
    ).rejects.toThrow("invalid advisory");
});
