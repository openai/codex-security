import {
  lstat,
  mkdir,
  readdir,
  readFile,
  realpath,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { Octokit } from "@octokit/core";
import { afterEach, describe, expect, mock, test } from "bun:test";
import {
  createTerminalPrompt,
  runBulkScanWizard,
  type BulkScanDiscoveryDependencies,
  type BulkScanPrompt,
} from "../src/bulk-scan-discovery.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-bulk-discovery-",
  false,
);
const NOW = Date.parse("2026-07-22T12:00:00.000Z");
const REVISION = "0123456789abcdef0123456789abcdef01234567";

function page(names: string[], next: string | null = null) {
  return {
    nodes: names.map((nameWithOwner) => ({
      nameWithOwner,
      pushedAt: "2026-07-20T00:00:00Z",
      defaultBranchRef: { target: { oid: REVISION } },
    })),
    pageInfo: { hasNextPage: next !== null, endCursor: next },
  };
}

function wizard(root: string, firstPage = page(["personal/one"])) {
  const organizations = mock((_page: number) =>
    Response.json([{ login: "acme" }]),
  );
  const repositories = mock(
    (_query: string, _owner: string, _cursor: string | null): unknown =>
      firstPage,
  );
  const createGitHub = mock(
    async (_host: string) =>
      new Octokit({
        request: {
          fetch: async (
            resource: Parameters<typeof fetch>[0],
            init?: Parameters<typeof fetch>[1],
          ) => {
            const url = new URL(
              resource instanceof Request ? resource.url : resource,
            );
            if (url.pathname === "/user")
              return Response.json({ login: "personal" });
            if (url.pathname === "/user/orgs")
              return organizations(Number(url.searchParams.get("page") ?? 1));
            if (url.pathname !== "/graphql")
              throw new Error(`Unexpected GitHub path ${url.pathname}`);
            const {
              query,
              variables: { owner, cursor },
            } = JSON.parse(String(init?.body));
            return Response.json({
              data: {
                repositoryOwner: {
                  repositories: repositories(query, owner, cursor),
                },
              },
            });
          },
        },
      }),
  );
  const choices: string[] = [];
  const labels: string[][] = [];
  const signals: (AbortSignal | undefined)[] = [];
  const messages: string[] = [];
  const prompt: BulkScanPrompt = {
    isInteractive: () => true,
    write: (message) => messages.push(message),
    async confirm(_question, _fallback, signal) {
      signals.push(signal);
      return true;
    },
    async input(_question, fallback = "", signal) {
      signals.push(signal);
      return fallback;
    },
    async select(_question, options, _presentation, signal) {
      signals.push(signal);
      labels.push(options.map((option) => option.label));
      const selected = choices.shift() ?? options[0]!.value;
      return options.find((option) => option.value === selected)!.value;
    },
    async checkbox() {
      throw new Error("Unexpected checkbox");
    },
  };
  const dependencies: BulkScanDiscoveryDependencies = {
    prompt,
    now: () => NOW,
    currentDirectory: () => root,
    createGitHub,
  };
  return {
    dependencies,
    prompt,
    organizations,
    repositories,
    createGitHub,
    choices,
    labels,
    signals,
    messages,
  };
}

describe("bulk scan repository discovery", () => {
  test("lists each active owned repository once across pages up to the cutoff", async () => {
    const root = await temporaryDirectory();
    const {
      dependencies,
      organizations,
      repositories,
      choices,
      createGitHub,
      labels,
      messages,
    } = wizard(root);
    organizations.mockImplementation((page) =>
      page === 1
        ? Response.json([{ login: "acme" }], {
            headers: {
              link: '<https://api.github.com/user/orgs?page=2>; rel="next"',
            },
          })
        : Response.json([{ login: "team" }]),
    );
    choices.push("team");
    const first = page(["team/one"], "next-repositories");
    const node = first.nodes[0]!;
    const sparse = [
      null,
      { ...node, defaultBranchRef: null },
      { ...node, nameWithOwner: "team/undated", pushedAt: null },
      { ...node, defaultBranchRef: { target: null } },
    ];
    const second = page(["team/ONE", "team/two", "team/old"], "too-old");
    second.nodes[0]!.defaultBranchRef.target.oid = "b".repeat(40);
    second.nodes[1]!.pushedAt = "2026-04-23T12:00:00Z";
    second.nodes[2]!.pushedAt = "2026-04-23T11:59:59Z";
    repositories
      .mockImplementationOnce(() => ({ ...first, nodes: [...sparse, node] }))
      .mockImplementationOnce(() => second);
    dependencies.githubHost = "github.acme.example";
    const result = await runBulkScanWizard(dependencies);

    expect(labels[0]).toEqual(["acme", "personal", "team"]);
    expect(createGitHub.mock.calls[0]![0]).toBe("github.acme.example");
    const requests = repositories.mock.calls;
    expect(requests.map(([, owner, cursor]) => [owner, cursor])).toEqual([
      ["team", null],
      ["team", "next-repositories"],
    ]);
    const query = requests[0]![0];
    expect(query).not.toContain("privacy:");
    expect(query).toMatch(/isArchived:\s*false/);
    expect(query).toMatch(/isFork:\s*false/);
    expect(query).toMatch(/ownerAffiliations:\s*\[OWNER\]/);
    expect(query).toMatch(
      /orderBy:\s*\{\s*field:\s*PUSHED_AT,?\s*direction:\s*DESC/,
    );
    const outputDir = join(root, "security-scans");
    expect(result).toEqual({
      inputPath: join(outputDir, "repositories.csv"),
      outputDir,
      githubHost: "github.acme.example",
    });
    const csv = await readFile(result!.inputPath, "utf8");
    expect(csv.trim().split(/\r?\n/u).slice(1)).toEqual([
      `team--one,https://github.acme.example/team/one.git,${REVISION}`,
      `team--two,https://github.acme.example/team/two.git,${REVISION}`,
    ]);
    expect(messages.join("")).toContain("Found 2 repositories");
  });

  test("rejects an absent repository list before writing a partial inventory", async () => {
    const root = await temporaryDirectory();
    const { dependencies, repositories } = wizard(root);
    repositories.mockReturnValueOnce(page(["acme/one"], "next"));
    repositories.mockReturnValueOnce({ ...page([]), nodes: null });
    await expect(runBulkScanWizard(dependencies)).rejects.toThrow(
      "GitHub could not list repositories",
    );
    expect(await readdir(root)).toEqual([]);
  });

  test("queries the personal account directly when it has no organizations", async () => {
    const { dependencies, organizations, messages, labels, repositories } =
      wizard(await temporaryDirectory());
    organizations.mockReturnValueOnce(Response.json([]));
    const result = await runBulkScanWizard(dependencies);
    expect(result!.githubHost).toBe("github.com");
    expect(repositories.mock.calls[0]![1]).toBe("personal");
    expect(labels).toEqual([["All repositories", "personal/one"]]);
    expect(messages.join("")).toContain("Found 1 repository.");
    expect(messages.join("")).toContain("Ready to scan 1 repository?");
  });

  test("selects the personal account alongside organizations and writes only its chosen repositories", async () => {
    const root = await temporaryDirectory();
    const { dependencies, choices, labels, signals, messages, repositories } =
      wizard(
        root,
        page(["personal/owl", "personal/openai", "personal/unrelated"]),
      );
    choices.push("personal", "personal/owl", "personal/openai", "");
    const signal = new AbortController().signal;
    const result = await runBulkScanWizard(
      dependencies,
      signal,
      "./custom-results",
    );
    expect(result?.outputDir).toBe(join(root, "custom-results"));
    expect(messages.join("")).toContain("Ready to scan 2 repositories?");
    expect(repositories.mock.calls[0]![1]).toBe("personal");
    expect(labels).toEqual([
      ["acme", "personal"],
      [
        "All 3 repositories",
        "personal/owl",
        "personal/openai",
        "personal/unrelated",
      ],
      ["Done (1 selected)", "personal/openai", "personal/unrelated"],
      ["Done (2 selected)", "personal/unrelated"],
    ]);
    expect(signals).toHaveLength(6);
    for (const received of signals) expect(received).toBe(signal);
    const csv = await readFile(result!.inputPath, "utf8");
    expect(csv).toContain("personal--owl");
    expect(csv).toContain("personal--openai");
    expect(csv).not.toContain("unrelated");
  });

  test.skipIf(process.platform !== "win32")(
    "expands a backslash home-relative output directory",
    async () => {
      const home = await temporaryDirectory();
      const currentDirectory = join(home, "current");
      await mkdir(currentDirectory);
      const { dependencies, prompt } = wizard(currentDirectory);
      prompt.input = async () => "~\\bulk-results";
      const previousUserProfile = process.env["USERPROFILE"];
      process.env["USERPROFILE"] = home;
      try {
        const result = await runBulkScanWizard(dependencies);

        expect(result?.outputDir).toBe(join(home, "bulk-results"));
      } finally {
        if (previousUserProfile === undefined) {
          delete process.env["USERPROFILE"];
        } else {
          process.env["USERPROFILE"] = previousUserProfile;
        }
      }
    },
  );

  test.each(["declined", "empty", "aborted"])(
    "writes nothing when discovery is %s",
    async (outcome) => {
      const root = await temporaryDirectory();
      const { dependencies, prompt } = wizard(
        root,
        outcome === "empty" ? page([]) : undefined,
      );
      const controller = new AbortController();
      const canceled = new Error("Setup canceled");
      prompt.confirm = async () => {
        if (outcome === "aborted") controller.abort(canceled);
        return outcome !== "declined";
      };
      const result = runBulkScanWizard(dependencies, controller.signal);
      if (outcome === "aborted") await expect(result).rejects.toBe(canceled);
      else expect(await result).toBeNull();
      await expect(lstat(join(root, "security-scans"))).rejects.toHaveProperty(
        "code",
        "ENOENT",
      );
    },
  );

  test.each(["repositories.csv", "manifest.json", "results.jsonl"])(
    "rejects an existing scan containing %s",
    async (name) => {
      const root = await temporaryDirectory();
      const output = join(root, "existing-results");
      const inventory = join(output, name);
      await mkdir(output);
      await writeFile(inventory, "do not overwrite\n");
      const { dependencies, prompt } = wizard(root);
      prompt.input = async () => "./existing-results";

      await expect(runBulkScanWizard(dependencies)).rejects.toThrow(
        "already contains a repository list or scan",
      );
      expect(await readFile(inventory, "utf8")).toBe("do not overwrite\n");
    },
  );

  test.skipIf(process.platform === "win32")(
    "writes the inventory under the physical parent of an output alias",
    async () => {
      const root = await realpath(await temporaryDirectory());
      const parent = join(root, "physical");
      await mkdir(join(parent, "child"), { recursive: true });
      await symlink(join(parent, "child"), join(root, "alias"));
      const { dependencies, prompt } = wizard(root);
      prompt.input = async () => "alias/../campaign";
      const result = await runBulkScanWizard(dependencies);
      expect(result?.inputPath).toBe(
        join(parent, "campaign", "repositories.csv"),
      );
      expect(await readFile(result!.inputPath, "utf8")).toContain(REVISION);
      await expect(lstat(join(root, "campaign"))).rejects.toHaveProperty(
        "code",
        "ENOENT",
      );
    },
  );

  test.each([
    ["missing", [null]],
    ["empty", [""]],
    ["cyclic", ["first", "second", "first"]],
  ] as const)(
    "stops before writing an inventory when the repository cursor is %s",
    async (_, cursors) => {
      const root = await temporaryDirectory();
      const { dependencies, repositories } = wizard(root);
      for (const endCursor of cursors)
        repositories.mockReturnValueOnce({
          ...page(["acme/one"]),
          pageInfo: { hasNextPage: true, endCursor },
        });
      await expect(runBulkScanWizard(dependencies)).rejects.toThrow(
        "GitHub returned invalid repository pagination",
      );
      expect(repositories).toHaveBeenCalledTimes(cursors.length);
      expect(await readdir(root)).toEqual([]);
    },
  );

  test("requires an interactive terminal and honors cancellation", async () => {
    const root = await temporaryDirectory();
    const { dependencies, prompt, createGitHub } = wizard(root);
    prompt.isInteractive = () => false;
    await expect(runBulkScanWizard(dependencies)).rejects.toThrow(
      "requires a terminal",
    );
    prompt.isInteractive = () => true;
    await expect(
      runBulkScanWizard(dependencies, AbortSignal.abort()),
    ).rejects.toThrow();
    expect(createGitHub).not.toHaveBeenCalled();
  });

  test("finds composed and decomposed names in the terminal picker", async () => {
    const search = { ...(await import("@inquirer/search")) };
    let term: string | undefined;
    mock.module("@inquirer/search", () => ({
      ...search,
      default: async (config: Parameters<typeof search.default>[0]) =>
        config.source(term, { signal: new AbortController().signal }),
    }));
    try {
      const prompt = createTerminalPrompt({ write: () => true });
      const names = ["acme/plain", "acme/Résumé", "acme/설정"];
      for (const stored of ["NFC", "NFD"]) {
        const options = names.flatMap((name) => [
          { label: name.normalize(stored), value: name },
          {
            label: "clipped…",
            searchText: name.normalize(stored),
            value: name,
          },
        ]);
        const found = async (typed?: string) => {
          term = typed;
          const choices: unknown = await prompt.select("Repository", options);
          return (choices as { value: string }[]).map(({ value }) => value);
        };
        expect(await found()).toEqual(names.flatMap((name) => [name, name]));
        expect(await found("PLAIN")).toEqual(["acme/plain", "acme/plain"]);
        expect(await found("re")).toEqual([]);
        for (const typed of ["NFC", "NFD"]) {
          expect(await found("RÉSUMÉ".normalize(typed))).toEqual([
            "acme/Résumé",
            "acme/Résumé",
          ]);
          expect(await found("설정".normalize(typed))).toEqual([
            "acme/설정",
            "acme/설정",
          ]);
        }
      }
    } finally {
      mock.module("@inquirer/search", () => search);
    }
  });
});
