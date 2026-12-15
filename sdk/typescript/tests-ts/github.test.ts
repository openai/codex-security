import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import {
  createAuthenticatedGitHub,
  importGitHubCodeScanningAlerts,
  type GitHubCodeScanningImportOptions,
} from "../src/github.js";
import { dependencies, FakeSignals, type OnCodex } from "./cli-fixtures.js";
import {
  createCliTest,
  runCapturedCli,
  captureCli,
} from "./support/cli-run.js";
import {
  githubClient,
  importedAlert,
} from "./support/github-import-fixtures.js";
import { nodeCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const repository = "example/project";
const path = "/repos/example/project/code-scanning/alerts";
const argv = ["import", "github", repository];
const review = "refs/heads/review";
function alert(number: number) {
  const data = importedAlert().alert;
  return {
    ...data,
    number,
    html_url:
      "https://github.com/example/project/security/code-scanning/" + number,
  };
}
function collect(
  respond: (url: URL) => Response,
  options: Partial<GitHubCodeScanningImportOptions> = {},
) {
  return importGitHubCodeScanningAlerts(
    { repository, ...options },
    { createGitHub: async () => githubClient(respond) },
  );
}

test("paginates open alerts and combines ref-specific instances with default-branch rule detail", async () => {
  const instance = { ref: review, commit_sha: "b".repeat(40) };
  const rows = await collect(
    (url) => {
      if (url.pathname !== path)
        return Response.json(alert(Number(url.pathname.split("/").at(-1))));
      expect(url.searchParams.get("ref")).toBe(review);
      expect(url.searchParams.get("state")).toBe("open");
      const number = Number(url.searchParams.get("page"));
      const headers =
        number === 1
          ? { link: '<https://api.github.com/alerts?page=2>; rel="next"' }
          : undefined;
      return Response.json([{ number, most_recent_instance: instance }], {
        headers,
      });
    },
    { ref: review },
  );
  expect(rows.map((row) => row.alert)).toEqual(
    [1, 2].map((number) => ({
      ...alert(number),
      most_recent_instance: instance,
    })),
  );
});

test("fetches each exact number once in requested order, including dismissals", async () => {
  const paths: string[] = [];
  const dismissed = {
    state: "dismissed",
    dismissed_reason: "false positive",
    dismissed_comment: "Evidence",
  };
  const rows = await collect(
    (url) => {
      paths.push(url.pathname);
      return Response.json({
        ...alert(Number(url.pathname.split("/").at(-1))),
        ...dismissed,
      });
    },
    { alertNumbers: [42, 7, 42] },
  );
  expect(paths).toEqual([path + "/42", path + "/7"]);
  expect(rows.map(({ number }) => number)).toEqual([42, 7]);
  expect(rows[0]!.alert).toMatchObject(dismissed);
});

test.each([
  ["all", null],
  ["dismissed", "dismissed"],
] as const)("lists state %s on the default branch", async (state, value) => {
  const requests: URL[] = [];
  await collect(
    (url) => {
      requests.push(url);
      return Response.json([]);
    },
    { state },
  );
  expect(requests[0]!.searchParams.get("state")).toBe(value);
  expect(requests[0]!.searchParams.has("ref")).toBe(false);
});

test("an exact alert must match the returned detail", async () => {
  await expect(
    collect(() => Response.json(alert(9)), { alertNumbers: [7] }),
  ).rejects.toThrow("alert number");
});

test("a selected ref requires a matching listed instance and accepts short branch names", async () => {
  const list = (ref: string, instance?: { ref: string }) =>
    collect(
      (url) =>
        url.pathname === path
          ? Response.json([{ number: 7, most_recent_instance: instance }])
          : Response.json(alert(7)),
      { ref, alertNumbers: [7] },
    );
  await expect(list(review, { ref: "refs/heads/main" })).rejects.toThrow(
    "requested reference",
  );
  await expect(list(review)).rejects.toThrow("requested reference");
  const rows = await list("review", { ref: review });
  expect(rows[0]!.alert.most_recent_instance?.ref).toBe(review);
});

test("a selected number missing on the requested ref cannot fall back to the default branch", async () => {
  await expect(
    collect(() => Response.json([]), { alertNumbers: [7], ref: "missing" }),
  ).rejects.toThrow("not found on the requested reference");
});

test.each([
  [401, "authentication failed", {}],
  [403, "denied code scanning access", {}],
  [403, "denied code scanning access", { "retry-after": "nonsense" }],
  [403, "rate limited", { "retry-after": "0" }],
  [403, "rate limited", { "x-ratelimit-remaining": "0" }],
  [404, "not found or is not accessible", {}],
  [429, "rate limited", {}],
] as const)(
  "replaces HTTP %i response details with %s",
  async (status, message, headers) => {
    const request = collect(() =>
      Response.json({ message: "SYNTHETIC_GITHUB_TOKEN" }, { status, headers }),
    );
    await expect(request).rejects.toThrow(message);
    await expect(request).rejects.not.toThrow("SYNTHETIC_GITHUB_TOKEN");
  },
);

test("recognizes secondary rate limits with primary requests remaining", async () => {
  await expect(
    collect(() =>
      Response.json(
        {
          message:
            "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
        },
        { status: 403, headers: { "x-ratelimit-remaining": "42" } },
      ),
    ),
  ).rejects.toThrow("rate limited");
});

test("preserves unclassified HTTP and transport error messages", async () => {
  const message = "Connection failed: token=SYNTHETIC_DIAGNOSTIC_VALUE";
  await expect(
    collect(() => Response.json({ message }, { status: 503 })),
  ).rejects.toThrow("HTTP 503): " + message);
  const failure = Object.assign(new Error(message), {
    request: { headers: { authorization: "SYNTHETIC_REQUEST_HEADER" } },
  });
  await expect(
    importGitHubCodeScanningAlerts(
      { repository },
      { createGitHub: () => Promise.reject(failure) },
    ),
  ).rejects.toHaveProperty(
    "message",
    "GitHub code scanning request failed: " + message,
  );
});

test("invalid selectors and pre-canceled requests never authenticate", async () => {
  const createGitHub = mock(async () => githubClient(() => Response.json([])));
  for (const [options, message] of [
    [{ repository: "example/.." }, "OWNER/REPO"],
    [{ alertNumbers: [0] }, "positive integers"],
    [{ alertNumbers: [1.5] }, "positive integers"],
    [{ ref: " " }, "reference must not be empty"],
    [{ githubHost: "" }, "host must not be empty"],
    [{ alertNumbers: [1], state: "all" }, "only filters lists"],
    [{ signal: AbortSignal.abort(new Error("Canceled")) }, "Canceled"],
  ] as const)
    await expect(
      importGitHubCodeScanningAlerts(
        { repository, ...options },
        { createGitHub },
      ),
    ).rejects.toThrow(message);
  expect(createGitHub).not.toHaveBeenCalled();
});

test("cancellation after listing prevents the detail request", async () => {
  const controller = new AbortController();
  const paths: string[] = [];
  const request = collect(
    (url) => {
      paths.push(url.pathname);
      controller.abort(new Error("Canceled after list"));
      return Response.json([alert(1)]);
    },
    { signal: controller.signal },
  );
  await expect(request).rejects.toThrow("Canceled after list");
  expect(paths).toEqual([path]);
});

test("normalizes the Enterprise hostname and port sent to gh auth token", async () => {
  await using dir = await scopedTemporaryDirectory("github-auth-");
  const repository = join(dir.path, "repo");
  await mkdir(repository);
  const script = join(dir.path, "gh.mjs");
  await symlink(
    nodeCommand().command,
    join(dir.path, process.platform === "win32" ? "gh.exe" : "gh"),
    "file",
  );
  await writeFile(
    script,
    `import {basename} from "node:path";
console.log([basename(process.argv[1]), ...process.argv.slice(2)].join(" ")); process.exit(0);`,
  );
  const client = await createAuthenticatedGitHub("GitHub.Example.Com:8443", {
    currentDirectory: repository,
    environment: {
      PATH: dir.path,
      SystemRoot: process.env["SystemRoot"],
      NODE_OPTIONS: "--import=" + pathToFileURL(script).href,
    },
  });
  expect(await client.auth()).toMatchObject({
    token: "auth token --hostname github.example.com:8443",
  });
});

test("rejects a blank explicit GitHub token", async () => {
  await expect(
    createAuthenticatedGitHub("github.com", { token: " " }),
  ).rejects.toThrow("must not be empty");
});

test.each([
  ["GitHub.Com", "https://api.github.com", "/graphql"],
  ["Example.GHE.COM", "https://api.example.ghe.com", "/graphql"],
  [
    "GitHub.Example.Com:8443",
    "https://github.example.com:8443/api/v3",
    "/api/graphql",
  ],
])(
  "SDK token uses the REST and GraphQL endpoints for %s",
  async (host, baseUrl, graphqlPath) => {
    const client = await createAuthenticatedGitHub(host, {
      token: "SYNTHETIC_SDK_TOKEN",
      environment: {},
    });
    expect(await client.auth()).toMatchObject({ token: "SYNTHETIC_SDK_TOKEN" });
    expect(client.request.endpoint("GET /user")).toMatchObject({
      url: baseUrl + "/user",
    });
    await client.graphql("query { viewer { login } }", {
      request: {
        fetch: async (url: string | URL | Request) => {
          expect(String(url)).toBe(new URL(baseUrl).origin + graphqlPath);
          return Response.json({ data: { viewer: { login: "synthetic" } } });
        },
      },
    });
  },
);

test("CLI exports the requested numbers on the selected ref for later file validation", async () => {
  const { runCli, stdout } = createCliTest(main);
  const unexpected = mock(() => 0);
  const sdk = dependencies({
    onCodex: unexpected,
    onRun: unexpected,
    importGitHubAlerts: (options) =>
      collect((url) => {
        if (url.pathname === path) {
          expect(url.searchParams.get("ref")).toBe(review);
          expect(url.searchParams.has("state")).toBe(false);
          return Response.json(
            [7, 8, 12].map((number) => ({
              number,
              most_recent_instance: {
                ref: number === 8 ? "refs/heads/main" : review,
              },
            })),
          );
        }
        return Response.json(alert(Number(url.pathname.split("/").at(-1))));
      }, options),
  });
  const flags = [
    "--github-alert",
    "12",
    "--github-alert",
    "7",
    "--github-ref",
    review,
    "--json",
  ];
  expect(await runCli([...argv, ...flags], sdk)).toBe(0);
  expect(unexpected).not.toHaveBeenCalled();
  expect(JSON.parse(stdout.text())).toEqual(
    [12, 7].map((number) => ({
      source: "github-code-scanning",
      repository,
      number,
      url: alert(number).html_url,
      alert: { ...alert(number), most_recent_instance: { ref: review } },
    })),
  );
  await using dir = await scopedTemporaryDirectory("github-export-");
  const file = join(dir.path, "alerts.json");
  await writeFile(file, stdout.text());
  const onCodex = mock<OnCodex>().mockReturnValue(0);
  expect(
    await runCapturedCli(
      main,
      ["validate", file],
      dependencies({ currentDirectory: dir.path, onCodex }),
    ),
  ).toBe(0);
  expect(onCodex.mock.lastCall?.[3]).toContain(JSON.stringify([stdout.text()]));
});

test("documents selectors and state defaults", async () => {
  const schema = captureCli(main, "stdout");
  expect(
    await schema.run(
      ["import", "github", "--schema", "--format", "json"],
      dependencies(),
    ),
  ).toBe(0);
  expect(JSON.parse(schema.text())).toMatchObject({
    args: { required: ["repository"] },
    options: {
      properties: {
        githubAlert: { type: "array" },
        githubRef: { type: "string" },
        githubState: {
          default: "open",
          enum: ["open", "closed", "dismissed", "fixed", "all"],
        },
      },
    },
  });
});

test("rejects invalid GitHub CLI selectors before calling the collector", async () => {
  const importGitHubAlerts = mock(async () => []);
  for (const args of [
    ["import", "github"],
    [...argv, "extra"],
    [...argv, "--github-alert"],
    [...argv, "--github-alert", "0"],
    [...argv, "--github-alert", "1.5"],
    [...argv, "--github-state", "unknown"],
  ])
    expect(
      await runCapturedCli(main, args, dependencies({ importGitHubAlerts })),
    ).toBe(2);
  expect(importGitHubAlerts).not.toHaveBeenCalled();
});
test("returns cancellation and removes signal handlers", async () => {
  const signals = new FakeSignals();
  const stderr = captureCli(main, "stderr");
  expect(
    await stderr.run(
      ["import", "github", "example/repository"],
      dependencies({
        signals,
        importGitHubAlerts: async ({ signal }) => {
          signals.emit("SIGINT");
          signal!.throwIfAborted();
          return [];
        },
      }),
    ),
  ).toBe(130);
  expect(stderr.text()).toContain("canceled");
  expect(signals.listeners.get("SIGINT")?.size).toBe(0);
  expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
});

test("rejects malformed successful alert lists before requesting details", async () => {
  for (const body of [
    "bad data",
    [null],
    [{}],
    [{ number: "2" }],
    [{ number: 0 }],
  ]) {
    let calls = 0;
    await expect(
      collect(() => {
        calls++;
        return typeof body === "string"
          ? new Response(body)
          : Response.json(body);
      }),
    ).rejects.toThrow("invalid code scanning alert");
    expect(calls).toBe(1);
  }
});
