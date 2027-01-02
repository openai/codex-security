import {
  isBreakingChange,
  nextReleaseVersion,
  createReleasePlan,
  updateReleaseNotes,
  createGitRepository,
  createGitHubClient,
  reconcileReleasePullRequest,
} from "../scripts/release-pr.mjs";
import { parseReviewedReleaseNotes } from "../scripts/release-automation.mjs";
import type { setTimeout as delay } from "node:timers/promises";
import { expression, interpolate, workflow } from "./support/workflow.js";
import { gitText, nodeCommand, runCommand } from "./support/shell.js";
import { cpSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { check } from "prettier";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

type Fetcher = (url: string, options: RequestInit) => Promise<Response>;
const script = new URL("../scripts/release-pr.mjs", import.meta.url);
const packagePath = "sdk/typescript/package.json";
const actionPackagePath = "github-action/package.json";
const actionLockPath = "github-action/package-lock.json";
const citationPath = "CITATION.cff";
const exampleWorkflowPath = "examples/github-actions/codex-security.yml";
const azurePipelinePath = "examples/azure-pipelines/azure-pipelines.yml";
const notesPath = ".github/release-notes.md";
type Sleep = (ms: number) => Promise<void>;
type Proposal = {
  action: string;
  reason?: string;
  headSha?: string;
  pull?: number;
  reviewRequested?: boolean;
  plan: ReturnType<typeof createReleasePlan>;
};
function testClient(fetcher: Fetcher, sleep?: Sleep) {
  return createGitHubClient(
    repository,
    token,
    fetcher as typeof fetch,
    sleep as typeof delay | undefined,
  );
}
const template = readFileSync(
  new URL("../../../.github/PULL_REQUEST_TEMPLATE.md", import.meta.url),
  "utf8",
);
const directories = createTemporaryDirectoriesSync(true);
afterEach(directories.cleanup);
const templates = createTemporaryDirectoriesSync();
afterAll(templates.cleanup);
let baseRepository: string | undefined;

function packageText(version = "0.1.23", dependencies = {}) {
  return `${JSON.stringify({ name: "@openai/codex-security", version, dependencies }, null, 2)}\n`;
}

function exampleWorkflowText(version = "0.1.23", name = "Code scan") {
  return `name: ${name}\r\nenv:\r\n  CODEX_SECURITY_VERSION: '${version}' # CLI\r\n  OTHER_VERSION: '0.1.23'\r\n`;
}

const runtimePath = "github-action/runtime/package.json";
function releaseMetadata(
  version: string,
  dependency = "1.2.3",
  name = "Code scan",
) {
  const manifest = {
    name: "codex-security-action",
    version,
    dependencies: { example: dependency },
  };
  const lock = {
    version,
    lockfileVersion: 3,
    packages: { "": manifest, "node_modules/example": { version: dependency } },
  };
  return {
    [actionPackagePath]: JSON.stringify(manifest) + "\n",
    [actionLockPath]: JSON.stringify(lock, null, 2) + "\n",
    [runtimePath]: '{"dependencies":{"@openai/codex-security":"0.1.23"}}',
    [exampleWorkflowPath]: exampleWorkflowText(version, name),
    [azurePipelinePath]: `variables:\n  codexSecurityVersion: "${version}" # CLI\n`,
    [citationPath]: `cff-version: 1.2.0\ntitle: ${name}\nversion: "${version}" # Software release\nreferences:\n  - version: "0.1.23"\n`,
  };
}

function change(title: string, number = 1) {
  return {
    title,
    number,
    breaking: isBreakingChange({ title }),
    url: `https://github.com/${repository}/pull/${number}`,
  };
}

function history(changes: ReturnType<typeof change>[]) {
  return {
    baseVersion: "0.1.23",
    baseCommit: "a".repeat(40),
    mainSha: "b".repeat(40),
    packageText: packageText(),
    changes,
  };
}

class Fixture {
  private static initialPull?: ReturnType<typeof Fixture.createInitialPull>;

  private static async createInitialPull() {
    const fixture = new Fixture();
    fixture.merge("feat: initial feature", releaseMetadata("0.1.23"));
    const first = await fixture.run();
    const directory = templates.create("initial release proposal ");
    cpSync(fixture.directory, directory, { recursive: true });
    return { directory, first, pulls: fixture.github.pulls };
  }

  static async withInitialPull() {
    Fixture.initialPull ??= Fixture.createInitialPull();
    const { directory, first, pulls } = structuredClone(
      await Fixture.initialPull,
    );
    const fixture = new Fixture(directory);
    fixture.github.pulls.push(...pulls);
    const pull = fixture.github.pull(first.pull);
    return { fixture, first, pull };
  }

  readonly directory = directories.create("release pr test ");
  readonly environment: NodeJS.ProcessEnv = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    ComSpec: process.env["ComSpec"],
    PATHEXT: process.env["PATHEXT"],
    HOME: this.directory,
    USERPROFILE: this.directory,
    GIT_CONFIG_NOSYSTEM: "1",
  };
  readonly repo = createGitRepository(this.directory, this.environment);
  readonly github = new FakeGitHub(this);
  readonly git = this.repo.git;

  constructor(repositoryTemplate = baseRepository) {
    if (repositoryTemplate !== undefined) {
      cpSync(repositoryTemplate, this.directory, { recursive: true });
      return;
    }
    this.git("init", "--template=", "-b", "main");
    this.git("config", "user.name", "Release Test");
    this.git("config", "user.email", "release-test@example.invalid");
    this.git("config", "commit.gpgsign", "false");
    this.commit(
      "main",
      {
        [packagePath]: packageText(),
        [notesPath]:
          "<!-- release-version: 0.1.23 -->\n\nPreviously reviewed release.\n",
        ".github/PULL_REQUEST_TEMPLATE.md": template,
        "sdk/typescript/src/example.ts": "export const initial = true;\n",
      },
      "release: bump to 0.1.23",
    );
    baseRepository = templates.create("release pr template ");
    cpSync(this.directory, baseRepository, { recursive: true });
  }

  head(branch = "main") {
    try {
      return this.git("rev-parse", "--verify", `refs/heads/${branch}`).trim();
    } catch {
      return null;
    }
  }

  tree(base: string | null, files: Record<string, string | null>) {
    const entries = Object.entries(files);
    if (base !== null && entries.length === 0)
      return this.git("rev-parse", `${base}^{tree}`).trim();

    this.git("read-tree", base ?? "--empty");
    const edits: string[] = [];
    for (const [path, content] of entries) {
      if (content === null) {
        edits.push(`./${path}`);
      } else {
        const blob = gitText(["hash-object", "-w", "--stdin"], {
          cwd: this.directory,
          env: this.environment,
          input: content,
          stdio: ["pipe", "pipe", "pipe"],
        }).trim();
        edits.push("--cacheinfo", "100644", blob, path);
      }
    }
    if (edits.length > 0) {
      // --cacheinfo stages blobs; --force-remove applies to plain path arguments.
      this.git("update-index", "--add", "--force-remove", ...edits);
    }
    return this.git("write-tree").trim();
  }

  commit(
    branch: string,
    files: Record<string, string | null>,
    message: string,
  ) {
    const from = this.head(branch);
    const tree = this.tree(from, files);
    const sha = this.commitTree(tree, from ? [from] : [], message);
    this.git("update-ref", `refs/heads/${branch}`, sha);
    return sha;
  }

  commitTree(tree: string, parents: string[], message: string) {
    return this.git(
      "commit-tree",
      tree,
      ...parents.flatMap((p) => ["-p", p]),
      "-m",
      message,
    ).trim();
  }

  merge(
    title: string,
    files: Record<string, string | null> = {},
    labels: string[] = [],
  ) {
    const sha = this.commit("main", files, title);
    const pull = this.github.addPull(
      `change/${this.github.pulls.length + 1}`,
      title,
      sha,
    );
    pull.state = "closed";
    pull.merged_at = "2026-01-01T00:00:00Z";
    pull.labels = labels.map((name) => ({ name }));
    return sha;
  }

  run(dryRun = false, waitForHead?: Sleep): Promise<Proposal> {
    return reconcileReleasePullRequest({
      repo: this.repo,
      github: this.github.client,
      dryRun,
      ...(waitForHead && { waitForHead: waitForHead as typeof delay }),
    });
  }
}

const apiRoot = "https://api.github.com/";
const repository = "example/release-fixture";
const token = "synthetic-release-token";

function newPull(number: number, ref: string, title: string, sha: string) {
  return {
    number,
    title,
    body: "",
    state: "open",
    draft: false,
    merged_at: null as string | null,
    merge_commit_sha: sha,
    head: { ref, sha, repo: { full_name: repository } },
    base: { ref: "main" },
    html_url: `https://github.com/${repository}/pull/${number}`,
    labels: [] as { name: string }[],
    commits: [sha],
    comments: [] as { body: string }[],
  };
}

class FakeGitHub {
  readonly pulls: ReturnType<typeof newPull>[] = [];
  readonly commitLookups: string[] = [];
  readonly writes: string[] = [];
  readonly after = new Map<string, () => void>();
  stale = false;
  reviewPage?: (after: string | null, openAfter: string | null) => object;
  readonly client = testClient(async (url, options) => {
    if (new Headers(options.headers).get("Authorization") !== "Bearer " + token)
      return new Response(null, { status: 401 });
    const method = options.method!;
    const body = String(options.body ?? "{}");
    if (url === apiRoot + "graphql" && method === "POST") {
      const { after, openAfter, number, ref } = JSON.parse(body).variables;
      expect(ref).toBe("refs/heads/" + this.pull(number).head.ref);
      return Response.json({
        data: { repository: this.reviewPage!(after, openAfter) },
      });
    }
    const root = apiRoot + "repos/" + repository + "/";
    if (!url.startsWith(root)) throw new Error("Unexpected repository " + url);
    const path = url.slice(root.length).split("?")[0]!;
    const route = `${method} ${path}`;
    if (method !== "GET") this.writes.push(route);
    const response = this.respond(
      method,
      path,
      new URL(url).searchParams,
      body,
    );
    const hook = this.after.get(route);
    this.after.delete(route);
    hook?.();
    return response;
  });

  constructor(readonly fixture: Fixture) {}

  pull(number: number | undefined) {
    const pull = this.pulls.find((p) => p.number === number);
    if (!pull) throw new Error("Unexpected PR #" + number);
    return pull;
  }

  get open() {
    return this.pulls.filter((p) => p.state === "open");
  }

  addPull(branch: string, title: string, sha: string) {
    const pull = newPull(this.pulls.length + 1, branch, title, sha);
    this.pulls.push(pull);
    return pull;
  }

  private respond(
    method: string,
    path: string,
    query: URLSearchParams,
    json: string,
  ): Response {
    const body = JSON.parse(json);
    const [resource, id, subresource] = path.split("/");
    if (resource === "issues" && subresource === "comments") {
      const { comments } = this.pull(Number(id));
      if (method === "GET") return Response.json(comments);
      if (method === "POST") {
        comments.push({ body: body.body });
        return Response.json({});
      }
    }
    if (resource === "pulls" && id) {
      const pull = this.pull(Number(id));
      if (method === "PATCH") Object.assign(pull, body);
      if (method === "PATCH" || method === "GET") {
        const sha = this.stale
          ? pull.head.sha
          : this.fixture.head(pull.head.ref);
        return Response.json({ ...pull, head: { ...pull.head, sha } });
      }
    }
    if (method === "GET" && path.startsWith("git/ref/heads/")) {
      const sha = this.fixture.head(path.slice("git/ref/heads/".length));
      return sha
        ? Response.json({ object: { sha } })
        : new Response(null, { status: 404 });
    }
    if (method === "GET" && resource === "commits" && subresource === "pulls") {
      this.commitLookups.push(id!);
      return Response.json(this.pulls.filter((p) => p.commits.includes(id!)));
    }
    if (method === "GET" && path === "pulls") {
      const head = query.get("head");
      const base = query.get("base");
      return Response.json(
        this.pulls.filter(
          (p) =>
            p.state === (query.get("state") ?? "open") &&
            (!head ||
              head ===
                `${p.head.repo.full_name.split("/")[0]}:${p.head.ref}`) &&
            (!base || p.base.ref === base),
        ),
      );
    }
    const invalid = () => new Response(null, { status: 422 });
    if (method === "POST" && path === "pulls") {
      const sha = this.fixture.head(body.head);
      if (!sha || !this.fixture.head(body.base)) return invalid();
      const pull = this.addPull(body.head, body.title, sha);
      pull.base.ref = body.base;
      pull.body = body.body;
      pull.draft = body.draft ?? false;
      return Response.json(pull);
    }
    if (method === "POST" && path === "git/trees") {
      const files: Record<string, string | null> = {};
      for (const { path, sha, content, mode, type } of body.tree) {
        if (mode !== "100644" || type !== "blob") return invalid();
        if (sha === null) files[path] = null;
        else if (typeof content === "string") files[path] = content;
        else return invalid();
      }
      return Response.json({ sha: this.fixture.tree(body.base_tree, files) });
    }
    if (method === "POST" && path === "git/commits") {
      return Response.json({
        sha: this.fixture.commitTree(body.tree, body.parents, body.message),
      });
    }
    if (
      (method === "POST" && path === "git/refs") ||
      (method === "PATCH" && path.startsWith("git/refs/heads/"))
    ) {
      const ref = method === "POST" ? body.ref : path.slice(4);
      const current = this.fixture.head(ref.slice("refs/heads/".length));
      if (method === "POST" && current) return invalid();
      try {
        if (method === "PATCH" && !body.force)
          this.fixture.git("merge-base", "--is-ancestor", current!, body.sha);
        this.fixture.git("update-ref", ref, body.sha);
      } catch {
        return invalid();
      }
      return Response.json({ object: { sha: body.sha } });
    }
    throw new Error("Unexpected request " + method + " " + path);
  }
}

// The REST listing still shows the original pull head after the fake ref moves.
async function laggingPull(title: string) {
  const { fixture, first, pull } = await Fixture.withInitialPull();
  const main = fixture.merge(title);
  const { github } = fixture;
  github.stale = true;
  const { comments } = pull;
  const page = () => {
    const branch = fixture.head(first.plan.branch)!;
    const last = { hasNextPage: false, endCursor: null as string | null };
    return {
      main: { target: { oid: main } },
      branch: { target: { oid: branch } as { oid: string } | null },
      open: {
        nodes: github.open.map((p) => ({
          number: p.number,
          title: p.title,
          baseRefName: p.base.ref,
          headRefName: p.head.ref,
          headRefOid: p.head.sha,
          headRepository: { nameWithOwner: p.head.repo.full_name },
        })),
        pageInfo: last,
      },
      pullRequest: {
        state: "OPEN",
        baseRefName: pull.base.ref,
        headRefName: pull.head.ref,
        headRefOid: branch,
        headRepository: { nameWithOwner: repository },
        comments: {
          nodes: comments.map(({ body }, i) => ({ id: String(i + 1), body })),
          pageInfo: last,
        },
      },
    };
  };
  return { fixture, first, pull, comments, page };
}

describe("GitHub request transport", () => {
  function retryClient(fetcher: Fetcher) {
    const calls = { requests: 0, delays: [] as number[] };
    const github = testClient(
      (url, options) => {
        calls.requests++;
        return fetcher(url, options);
      },
      async (ms) => {
        calls.delays.push(ms);
      },
    );
    return { github, calls };
  }
  test("retries the read-only review query with both cursors and rejects partial results", async () => {
    const { github, calls } = retryClient(async (url, options) => {
      expect(url).toBe("https://api.github.com/graphql");
      expect(options.method).toBe("POST");
      const { query, variables } = JSON.parse(String(options.body));
      expect(query).toMatch(/^\s*query\b/u);
      expect(variables).toEqual({
        owner: "example",
        name: "release-fixture",
        number: 42,
        ref: "refs/heads/release/next",
        after: "page-2",
        openAfter: "open-3",
      });
      if (calls.requests === 1) return new Response(null, { status: 503 });
      return Response.json({
        data: { repository: { pullRequest: null } },
        errors: [{ message: "Review page unavailable" }],
      });
    });
    await expect(
      github.releaseReviewPage(42, "release/next", "page-2", "open-3"),
    ).rejects.toThrow("Review page unavailable");
    expect(calls).toEqual({ requests: 2, delays: [1000] });
  });

  const interruptedJsonResponse = (error: Error, status = 200) =>
    new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('[{"number":'));
        },
        pull(controller) {
          controller.error(error);
        },
      }),
      { status },
    );

  test("waits before retrying only the interrupted page and preserves the original query", async () => {
    const pages: string[] = [];
    const waiting = Promise.withResolvers<number>();
    const resume = Promise.withResolvers<void>();
    const error = new TypeError("terminated");
    const first = "?state=open&per_page=30&page=1";
    const second = "?state=open&per_page=30&page=2";
    const github = testClient(
      async (url, options) => {
        expect(options.method).toBe("GET");
        pages.push(new URL(url).search);
        if (pages.length === 1) {
          return Response.json([{ number: 14 }], {
            headers: { link: `<${new URL(second, url)}>; rel="next"` },
          });
        }
        if (pages.length === 2) return interruptedJsonResponse(error, 500);
        if (pages.length === 3) return interruptedJsonResponse(error);
        return Response.json([{ number: 27 }]);
      },
      (delay) => {
        waiting.resolve(delay);
        return resume.promise;
      },
    );
    const result = github.list("pulls?state=open&per_page=30");
    expect(await Promise.race([waiting.promise, result])).toBe(1000);
    expect(pages).toEqual([first, second]);
    resume.resolve();
    expect(await result).toEqual([{ number: 14 }, { number: 27 }]);
    expect(pages).toEqual([first, second, second, second]);
  });

  test("exhausts a single retry budget across HTTP, fetch and body errors", async () => {
    const final = new TypeError("connection closed");
    const { github, calls } = retryClient(async () => {
      if (calls.requests === 1) return new Response(null, { status: 503 });
      if (calls.requests === 2) throw new TypeError("fetch failed");
      return interruptedJsonResponse(final);
    });
    await expect(github.request("GET", "pulls")).rejects.toBe(final);
    expect(calls).toEqual({ requests: 3, delays: [1000, 2000] });
  });

  test("does not replay a PATCH after losing the response body", async () => {
    const error = new TypeError("response interrupted");
    const { github, calls } = retryClient(async () =>
      interruptedJsonResponse(error),
    );
    await expect(github.request("PATCH", "pulls/1")).rejects.toBe(error);
    expect(calls.requests).toBe(1);
  });

  test("does not retry malformed JSON in a successful response", async () => {
    const { github, calls } = retryClient(async () => new Response("{"));
    await expect(github.list("pulls")).rejects.toBeInstanceOf(SyntaxError);
    expect(calls.requests).toBe(1);
  });

  test.each([
    ["GET", 503, "1", [1000, 2000]],
    ["GET", 503, "120", []],
    ["GET", 503, "Fri, 01 Jan 2100 00:00:00 GMT", []],
    ["GET", 403, "", []],
    ["GET", 404, "", []],
    ["POST", 500, "", []],
  ] as const)(
    "respects the retry limit for %s HTTP %d (Retry-After %j)",
    async (method, status, retry, delays) => {
      const { github, calls } = retryClient(
        async () =>
          new Response(null, {
            status,
            headers: retry ? { "Retry-After": retry } : {},
          }),
      );
      await expect(github.request(method, "pulls")).rejects.toMatchObject({
        status,
        message: expect.stringContaining(
          retry
            ? "Retry-After: " + retry
            : `${method} pulls failed with HTTP ${status}`,
        ),
      });
      expect(calls).toEqual({
        requests: delays.length + 1,
        delays: [...delays],
      });
    },
  );
});

describe("release workflow controls", () => {
  const { permissions, jobs, concurrency } = workflow("node-release-pr");

  test("manual release runs keep their place during a burst of main pushes", () => {
    const slot = (event_name: string, run_id: number) =>
      interpolate(concurrency!.group, { github: { event_name, run_id } });
    const push = slot("push", 10);
    expect(slot("push", 11)).toBe(push);
    const slots = [
      push,
      slot("workflow_dispatch", 12),
      slot("workflow_dispatch", 13),
    ];
    expect(new Set(slots).size).toBe(slots.length);
    expect(concurrency!["cancel-in-progress"]).toBe(false);
    expect(slots).not.toContain(jobs["reconcile"]?.concurrency?.group);
    expect(jobs["reconcile"]?.concurrency).toEqual({
      group: "node-release-pr",
      queue: "max",
    });
    expect(jobs["preview"]?.concurrency).toEqual(
      jobs["reconcile"]?.concurrency,
    );
  });

  test("keeps preview permissions read-only and enables the writer's app token when configured", () => {
    const preview = jobs["preview"]!;
    const writer = jobs["reconcile"]!;
    expect(preview.permissions ?? permissions).toEqual({
      contents: "read",
      "pull-requests": "read",
    });
    expect(preview.steps!.some((step) => step.id === "app-token")).toBe(false);
    expect(writer.permissions).toEqual({
      contents: "write",
      "pull-requests": "write",
    });
    const token = writer.steps!.find((step) => step.id === "app-token")!;
    for (const clientId of ["", "configured"]) {
      const context = {
        vars: { RELEASE_APP_CLIENT_ID: clientId },
        github: {
          token: "workflow-token",
          repository_owner: "org",
          event: { repository: { name: "sdk" } },
        },
        steps: {
          "app-token": { outputs: { token: clientId ? "app-token" : "" } },
        },
      };
      expect(expression(token.if!, context)).toBe(!!clientId);
      const reconcile = writer.steps!.find((step) =>
        step.run?.includes("scripts/release-pr.mjs"),
      )!;
      expect(interpolate(String(reconcile.env?.["GH_TOKEN"]), context)).toBe(
        clientId ? "app-token" : "workflow-token",
      );
      expect(interpolate(String(token.with?.["repositories"]), context)).toBe(
        "sdk",
      );
      expect(interpolate(String(token.with?.["owner"]), context)).toBe("org");
    }
  });

  const source = {
    repository: "openai/codex-security",
    ref: "refs/heads/main",
  };
  test.each([
    ["push", undefined, undefined, source, ["true"]],
    ["push", "false", undefined, source, ["true"]],
    ["push", "true", undefined, source, ["false"]],
    ["workflow_dispatch", "true", true, source, ["true"]],
    ["workflow_dispatch", "false", false, source, ["false"]],
    ["push", "true", undefined, { ...source, repository: "example/fork" }, []],
    [
      "workflow_dispatch",
      "true",
      false,
      { ...source, ref: "refs/tags/main" },
      [],
    ],
  ] as const)(
    "chooses the release mode for %s enabled=%s preview=%s %j",
    (event, enabled, preview, origin, expected) => {
      const context = {
        github: { event_name: event, ...origin },
        inputs: { dry_run: preview },
        vars: { RELEASE_PR_ENABLED: enabled },
      };
      const selected = Object.values(jobs).filter((job) =>
        expression(job.if!, context),
      );
      expect(selected.map((job) => job.env?.["RELEASE_PR_DRY_RUN"])).toEqual([
        ...expected,
      ]);
    },
  );
});

describe("pre-1.0 release policy", () => {
  test.each([
    { title: "feat(sdk)!: remove an option" },
    {
      title: "fix: correct behavior",
      body: "Details.\n\nBREAKING CHANGE: old option removed",
    },
    {
      title: "chore: update behavior",
      body: "BREAKING-CHANGE: config changed",
    },
    {
      title: "fix: update options",
      body: "Details.\r\n\r\nRefs #42\r\nBREAKING CHANGE: removed --old.\r\nUse --new instead.\r\nReviewed-by: Example\r\n",
    },
    {
      title: "fix: update the configuration",
      body: 'BREAKING CHANGE: migrate to this configuration.\n```json\n{"newOption": true}\n```',
    },
    {
      title: "fix: replace the flag",
      body: "BREAKING CHANGE:\n```text\nReplace --old with --new.\n```",
    },
    {
      title: "fix: move the configuration",
      body: "BREAKING CHANGE:\n\n~~~sh\nmv old.conf new.conf\n~~~",
    },
    {
      title: "fix: retire a flag",
      body: "BREAKING CHANGE:\n\n  Remove --old.\n\n  Use --new instead.",
    },
    {
      title: "fix: change defaults",
      body: "Details.\n\nBREAKING CHANGE: remove the old flag\n\nSigned-off-by: Example",
    },
    {
      title: "fix: rename option",
      body: "```--old``` is deprecated.\n\nBREAKING-CHANGE:\n  Use --new instead.",
    },
  ])("bumps the minor for %j", (breaking) => {
    expect(
      nextReleaseVersion("0.1.23", [{ title: "fix: first fix" }, breaking]),
    ).toBe("0.2.0");
  });

  test.each([
    "Example:\n\n```text\nBREAKING CHANGE: sample\n```\n\nNo behavior changed.",
    "~~~text\n\nBREAKING-CHANGE: sample\n~~~",
    "Refs #42\n```text\nBREAKING CHANGE: example\n```",
    "BREAKING CHANGE:\n~~~text\n  \n~~~",
    "BREAKING CHANGE:\nSigned-off-by: Example",
    "BREAKING-CHANGE:\n\nRefs #42",
    "> BREAKING CHANGE: quoted example",
    "Example:\nBREAKING CHANGE: sample",
    "BREAKING CHANGE: sample\n\nNo behavior changed.",
  ])("keeps a patch release for a body example %j", (body) => {
    expect(
      nextReleaseVersion("0.1.23", [{ title: "docs: explain footers", body }]),
    ).toBe("0.1.24");
  });

  test("generates formatted release notes", async () => {
    for (const changes of [
      [],
      [change("fix: repair behavior"), change("fix!: change behavior", 2)],
    ]) {
      const notes = createReleasePlan(history(changes)).files[notesPath]!;
      expect(await check(notes, { parser: "markdown" })).toBe(true);
    }
  });

  test("leaves an empty cycle at the merged version and does not invent a 1.x policy", () => {
    expect(nextReleaseVersion("0.1.23", [])).toBe("0.1.23");
    expect(() =>
      nextReleaseVersion("1.0.0", [change("feat: add behavior")]),
    ).toThrow("policy");
  });

  test("excludes release preparation while preserving visible and breaking changes", () => {
    const plan = createReleasePlan(
      history([
        change("chore(release): 0.1.24", 1),
        change("release: prepare legacy release", 2),
        change("test: extend coverage", 3),
        change("chore(deps): update dependencies", 4),
        change("docs(release): explain publishing", 5),
        change("chore(release)!: require migration", 6),
      ]),
    );
    expect(plan.version).toBe("0.2.0");
    expect(plan.title).toBe("chore(release): 0.2.0");
    expect(plan.generated.highlights).not.toContain("0.1.24");
    expect(plan.generated.highlights).not.toContain("prepare legacy release");
    expect(plan.generated.highlights).not.toContain("extend coverage");
    expect(plan.generated.highlights).toContain("update dependencies");
    expect(plan.generated.highlights).toContain("explain publishing");
    expect(plan.generated.highlights).not.toContain("require migration");
    expect(plan.generated.upgrades).toContain("require migration");
  });

  test("changes only the package's top-level version after a nested and escaped version", () => {
    const text =
      '{"config":{"version":"legacy \\"0.1.23\\""}, "version": "0.1.23"}\n';
    const plan = createReleasePlan({
      ...history([change("fix: repair output")]),
      packageText: text,
    });
    expect(plan.files[packagePath]).toBe(
      '{"config":{"version":"legacy \\"0.1.23\\""}, "version": "0.1.24"}\n',
    );
  });

  test.each([
    [exampleWorkflowPath, "exampleWorkflowText", "CODEX_SECURITY_VERSION"],
    [azurePipelinePath, "azurePipelineText", "codexSecurityVersion"],
  ])("updates only the CLI version pin in %s", (path, field, key) => {
    const source = readFileSync(
      new URL(`../../../${path}`, import.meta.url),
      "utf8",
    );
    const plan = createReleasePlan({
      ...history([change("fix: repair output")]),
      [field]: source,
    });
    const pin = `${key}: "0.1.24"`;
    const workflow = (plan.files as Record<string, string>)[path];
    expect(workflow).toContain(pin);
    expect(workflow).toBe(
      source.replace(new RegExp(`${key}: "[^"]+"`, "u"), pin),
    );
  });

  test.each([
    "name: No CLI pin\n",
    'env:\n  CODEX_SECURITY_VERSION: "latest"\n',
    exampleWorkflowText() + exampleWorkflowText(),
  ])("rejects an example without one exact CLI pin (%#)", (source) => {
    expect(() =>
      createReleasePlan({
        ...history([change("fix: repair output")]),
        exampleWorkflowText: source,
      }),
    ).toThrow("Unable to update only the GitHub Actions example CLI version");
  });
});

describe("human note ownership", () => {
  // Upgrade section and saved ownership metadata at release 0.8.1 (1f2f96d562).
  const migration =
    "No additional migration steps are documented for this release.";
  const original = `<!-- release-section: upgrades:start -->

## Upgrade notes

${migration}

<!-- release-section: upgrades:end -->`;
  const upgrades = {
    generatedHash:
      "f0e089f37da057fc30882ef40dfe50f6b52abdc17018bf2d70c34afb22c66fe2",
    humanOwned: false,
  };
  const suggestion = "Set up the new token";
  const refresh = (notes: string, sections: object) =>
    updateReleaseNotes(
      "0.9.0",
      { highlights: "Feature", upgrades: suggestion },
      notes,
      sections,
    );
  const link = "[Guide](https://example.com/v0.8.1)";
  const header = "<!-- release-version: 0.9.0 -->\n\n";

  test("refreshes a generated section from 0.8.1 while retaining the reviewed link", () => {
    const previous =
      "<!-- release-version: 0.8.1 -->\n\n" + link + "\n" + original;
    const updated = refresh(previous, { upgrades });
    const summary = parseReviewedReleaseNotes("0.9.0", updated.notes);
    expect(summary).toContain(link);
    expect(summary).toContain(suggestion);
    expect(summary).not.toContain(migration);
  });

  test("keeps a human edit sticky even when the writer restores the original text", () => {
    const edited = original.replace(migration, "Use token A.");
    const first = refresh(edited, { upgrades });
    expect(first.notes).toBe(header + edited);
    const restored = refresh(original, first.sections);
    expect(restored.notes).toBe(header + original);
  });

  test.each([
    ["deleted section", link, { upgrades }],
    [
      "edited end marker",
      original.replace("upgrades:end", "upgrades:stop"),
      { upgrades },
    ],
    ["missing section metadata", original, {}],
  ] as const)("preserves %s until an explicit reset", (_, text, state) => {
    const kept = refresh(text, state);
    expect(kept.notes).toBe(header + text);
    const reset = refresh(text, { upgrades: { reset: true } });
    expect(reset.notes).toContain(suggestion);
    if (text === link) expect(reset.notes).toContain(link);
    expect(reset.sections).toMatchObject({ upgrades: { humanOwned: false } });
  });
});

test("defaults the maintainer CLI to preview without writing to Git or GitHub", async () => {
  const fixture = new Fixture();
  const main = fixture.merge("feat: initial feature");
  const refs = fixture.git("show-ref");
  const preload = join(fixture.directory, "github-reads.mjs");
  writeFileSync(
    preload,
    `
    globalThis.fetch = async (url, { method }) => {
      if (method !== "GET") throw new Error("Unexpected GitHub write: " + method);
      const path = new URL(url).pathname;
      if (path.endsWith("/git/ref/heads/main")) return Response.json({ object: { sha: ${JSON.stringify(main)} } });
      if (path.includes("/git/ref/heads/")) return new Response(null, { status: 404 });
      if (path.endsWith("/pulls")) return Response.json([]);
      throw new Error("Unexpected GitHub read: " + path);
    };
  `,
  );
  const result = await runCommand(
    nodeCommand().command,
    ["--import", pathToFileURL(preload).href, fileURLToPath(script)],
    {
      env: {
        ...fixture.environment,
        GH_TOKEN: token,
        GITHUB_REPOSITORY: repository,
        GIT_DIR: join(fixture.directory, ".git"),
        GIT_WORK_TREE: fixture.directory,
      },
      timeout: 30_000,
    },
  );
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout)).toMatchObject({
    action: "would-create",
    dryRun: true,
    plan: { version: "0.1.24", title: "chore(release): 0.1.24" },
  });
  expect(fixture.git("show-ref")).toBe(refs);
});

describe("rolling release reconciliation", () => {
  test("opens a ready PR and refreshes its pins from main while preserving the maintainer's description and draft", async () => {
    const fixture = new Fixture();
    fixture.merge("feat: initial feature");
    const maintenance = fixture.github.addPull(
      "maintenance-release",
      "release: prepare a maintenance release",
      fixture.head()!,
    );
    maintenance.base.ref = "maintenance";
    const first = await fixture.run();
    expect(first).toMatchObject({ action: "created", reviewRequested: true });
    expect(first.pull).not.toBe(maintenance.number);
    const pull = fixture.github.pull(first.pull);
    expect(pull).toMatchObject({
      draft: false,
      title: "chore(release): 0.1.24",
      head: { ref: "release/next-0.1.23" },
      base: { ref: "main" },
    });
    expect(pull.body).toContain("- [ ]");
    expect(pull.body).toContain("current commit");
    pull.body = "Reviewed by a maintainer.";
    pull.draft = true;

    fixture.merge("feat: add examples", releaseMetadata("0.1.23"));
    const added = await fixture.run();
    for (const [path, text] of Object.entries(releaseMetadata("0.1.24")))
      expect(fixture.repo.readFile(added.headSha!, path)).toBe(text);

    fixture.merge(
      "fix: internal change",
      releaseMetadata("0.1.23", "0.1.23", "Daily scan"),
      ["breaking-change", "skip-release-notes"],
    );
    const updated = await fixture.run();
    expect(updated).toMatchObject({
      action: "updated",
      pull: first.pull,
      plan: { version: "0.2.0" },
    });
    expect(fixture.github.open).toHaveLength(2);
    expect(maintenance).toMatchObject({
      state: "open",
      base: { ref: "maintenance" },
    });
    expect(pull).toMatchObject({
      title: "chore(release): 0.2.0",
      body: "Reviewed by a maintainer.",
      draft: true,
    });
    const head = fixture.head("release/next-0.1.23")!;
    expect(fixture.git("show", "-s", "--format=%s", head).trim()).toBe(
      "chore(release): 0.2.0",
    );
    fixture.git("merge-base", "--is-ancestor", first.headSha!, head);
    const notes = parseReviewedReleaseNotes(
      "0.2.0",
      fixture.repo.readFile(head, notesPath)!,
    );
    expect(notes).toContain("initial feature");
    expect(notes).not.toContain("internal change");
    expect(fixture.repo.readFile(head, packagePath)).toBe(packageText("0.2.0"));
    for (const [path, text] of Object.entries(
      releaseMetadata("0.2.0", "0.1.23", "Daily scan"),
    ))
      expect(fixture.repo.readFile(head, path)).toBe(text);
  });

  test("previews a title update then applies it without a new commit", async () => {
    const { fixture, first, pull } = await Fixture.withInitialPull();
    pull.title = "release: proposal";
    expect(await fixture.run(true)).toMatchObject({
      action: "would-update",
      plan: { title: "chore(release): 0.1.24" },
    });
    expect(fixture.github.writes).toEqual([]);
    expect(await fixture.run()).toMatchObject({
      action: "updated",
      headSha: first.headSha,
    });
    expect(pull.title).toBe("chore(release): 0.1.24");
    expect(fixture.github.writes).toEqual(["PATCH pulls/" + pull.number]);
  });

  test("incorporates main-only changes without another review or repeated commits", async () => {
    const { fixture, pull } = await Fixture.withInitialPull();
    const path = "tests/example.test.ts";
    const main = fixture.merge("test: add coverage", {
      [path]: "// Additional coverage.\n",
    });
    const updated = await fixture.run();
    expect(updated).toMatchObject({
      action: "updated",
      reviewRequested: false,
    });
    expect(pull.comments).toHaveLength(1);
    expect(fixture.repo.readFile(updated.headSha!, path)).toBe(
      "// Additional coverage.\n",
    );
    fixture.git("merge-base", "--is-ancestor", main, updated.headSha!);
    const count = fixture.github.writes.length;
    expect(await fixture.run()).toMatchObject({
      action: "unchanged",
      reviewRequested: false,
    });
    expect(fixture.github.writes).toHaveLength(count);
  });

  test("keeps a concurrent edit, requests review of it once and posts later suggestions separately", async () => {
    const { fixture, first, pull } = await Fixture.withInitialPull();
    fixture.merge("fix: later fix");
    let humanSha = "";
    fixture.github.after.set("POST git/commits", () => {
      const notes = first.plan.files[notesPath];
      humanSha = fixture.commit(
        first.plan.branch,
        {
          [notesPath]: notes.replace(
            "initial feature",
            "Human-reviewed release note",
          ),
        },
        "docs: review release notes",
      );
    });
    const updated = await fixture.run();
    expect(updated.pull).toBe(first.pull);
    expect(updated.plan.humanOwned).toEqual(["highlights"]);
    expect(fixture.repo.readFile(updated.headSha!, notesPath)).toContain(
      "Human-reviewed release note",
    );
    expect(updated.reviewRequested).toBe(true);
    fixture.git("merge-base", "--is-ancestor", humanSha, updated.headSha!);
    const reviewed = pull.comments.at(-1)!.body;
    expect(reviewed).toContain("later fix");
    expect(reviewed).toContain(
      "@codex review the current head " + updated.headSha,
    );
    fixture.merge("feat: another feature");
    const next = await fixture.run();
    expect(next.reviewRequested).toBe(false);
    expect(fixture.repo.readFile(next.headSha!, notesPath)).toContain(
      "Human-reviewed release note",
    );
    const suggestion = pull.comments.at(-1)!.body;
    expect(suggestion).toContain("another feature");
    expect(suggestion).not.toContain("@codex review");
    expect(pull.comments).toHaveLength(3);
  });

  test("resumes after losing the response to each committed write without duplicating the branch, PR or review", async () => {
    const fixture = new Fixture();
    fixture.merge("feat: initial feature");
    const { github } = fixture;
    const writes = ["POST git/refs", "POST pulls", "POST issues/2/comments"];
    for (const route of writes) {
      const lost = new TypeError("connection lost after " + route);
      github.after.set(route, () => {
        throw lost;
      });
      await expect(fixture.run()).rejects.toBe(lost);
    }
    const result = await fixture.run();
    expect(github.open).toHaveLength(1);
    const pull = github.pull(result.pull);
    expect(result.headSha).toBe(pull.head.sha);
    expect(pull.comments).toHaveLength(1);
    expect(pull.comments[0]!.body).toContain(
      "@codex review the current head " + result.headSha,
    );
    expect(result.reviewRequested).toBe(true);
    for (const route of [...writes, "POST git/commits"])
      expect(github.writes.filter((write) => write === route)).toHaveLength(1);
  });

  test("recovers review on a manual rerun after GitHub exposes the updated head", async () => {
    const { fixture, first, pull, page, comments } =
      await laggingPull("fix!: later fix");
    fixture.github.reviewPage = () => {
      const snapshot = page();
      snapshot.pullRequest.headRefOid = first.headSha!;
      return snapshot;
    };
    const delays: number[] = [];
    const pending = await fixture.run(false, async (ms) => {
      expect(pull.title).toBe("chore(release): 0.2.0");
      delays.push(ms);
    });
    expect(pending.reviewRequested).toBe(false);
    expect(pending.reason).toContain("Rerun");
    expect(delays).toEqual([1000, 2000, 4000]);
    expect(comments).toHaveLength(1);
    const count = fixture.github.writes.length;
    expect((await fixture.run()).reviewRequested).toBe(false); // No new ref write to wait for.
    expect(fixture.github.writes).toHaveLength(count);
    fixture.github.stale = false;
    const recovered = await fixture.run();
    expect(recovered.action).toBe("unchanged");
    expect(recovered.headSha).toBe(pending.headSha);
    expect(recovered.reviewRequested).toBe(true);
    expect(comments).toHaveLength(2);
  });

  test("requests review using the latest comment across both paginated connections when the PR catches up", async () => {
    const { fixture, first, comments, page } = await laggingPull(
      "test: more coverage",
    );
    const initial = comments[0]!.body;
    const newer = initial.replace(
      /release-pr-proposal: [a-f0-9]+/,
      `release-pr-proposal: ${"0".repeat(64)}`,
    );
    const cursors: [string | null, string | null][] = [];
    let visible = false;
    fixture.github.reviewPage = (after, openAfter) => {
      const snapshot = page();
      if (!visible) {
        snapshot.pullRequest.headRefOid = first.headSha!;
        return snapshot;
      }
      cursors.push([after, openAfter]);
      const connection = snapshot.pullRequest.comments;
      if (!after)
        connection.pageInfo = { hasNextPage: true, endCursor: "older" };
      if (openAfter !== "last") {
        snapshot.open.pageInfo = {
          hasNextPage: true,
          endCursor: openAfter ? "last" : "more",
        };
      } else {
        // A new comment arrived on the final read. Number would round these IDs to equality.
        connection.nodes = [
          { id: "9007199254740993", body: newer },
          { id: "9007199254740992", body: initial },
        ];
      }
      return snapshot;
    };
    const result = await fixture.run(false, async () => {
      visible = true;
    });
    expect(cursors).toEqual([
      [null, null],
      ["older", "more"],
      ["older", "last"],
    ]);
    expect(result.reviewRequested).toBe(true);
    expect(comments).toHaveLength(2);
    expect(comments[1]!.body).toContain(
      `@codex review the current head ${result.headSha}.`,
    );
  });

  test.each([
    "release moved",
    "main moved",
    "retargeted",
    "competing PR",
    "competing head",
  ])(
    "holds an updated proposal if GitHub reports %s on the final page",
    async (change) => {
      const { fixture, first, comments, page } = await laggingPull(
        "fix!: change the interface",
      );
      fixture.github.reviewPage = (after) => {
        if (after && change === "competing PR")
          fixture.github.addPull(
            "manual",
            "release: alternate",
            first.headSha!,
          );
        const snapshot = page();
        if (!after)
          snapshot.pullRequest.comments.pageInfo = {
            hasNextPage: true,
            endCursor: "more",
          };
        else if (change === "release moved") snapshot.branch.target = null;
        else if (change === "main moved")
          snapshot.main.target.oid = first.headSha!;
        else if (change === "retargeted")
          snapshot.pullRequest.baseRefName = "maintenance";
        else if (change === "competing head")
          snapshot.open.nodes[0]!.headRefOid = "c".repeat(40);
        return snapshot;
      };
      const result = await fixture.run();
      expect(result.action).toBe("held");
      expect(result.reviewRequested).toBe(false);
      expect(comments).toHaveLength(1);
    },
  );

  test("requests review when the proposal changes back to previously reviewed content", async () => {
    const { fixture, first } = await Fixture.withInitialPull();
    const mergedPull = fixture.github.pull(1);
    mergedPull.title = "feat: reworded feature";
    expect((await fixture.run()).reviewRequested).toBe(true);
    mergedPull.title = "feat: initial feature";
    const restored = await fixture.run();
    expect(restored.plan.files).toEqual(first.plan.files);
    expect(restored.headSha).not.toBe(first.headSha);
    expect(restored.reviewRequested).toBe(true);
    expect(fixture.github.pull(first.pull!).comments).toHaveLength(3);
  });

  test("recomputes when main moves during the update", async () => {
    const fixture = new Fixture();
    fixture.merge("feat: initial feature");
    fixture.github.after.set("POST git/commits", () => {
      fixture.merge("fix: concurrent change");
      fixture.github.pull(2).body =
        "Details.\n\nBREAKING CHANGE: config changes";
    });
    const result = await fixture.run();
    expect(result.plan.version).toBe("0.2.0");
    expect(result.plan.mainSha).toBe(fixture.head()!);
    expect(fixture.github.open).toHaveLength(1);
  });

  test.each(["closed", "retargeted"])(
    "does not request review after a PR is %s during its final checks",
    async (change) => {
      const { fixture, pull } = await Fixture.withInitialPull();
      const commentCount = pull.comments.length;
      fixture.merge("fix: another fix");
      fixture.github.after.set("GET pulls/" + pull.number, () => {
        if (change === "closed") pull.state = "closed";
        else pull.base.ref = "maintenance";
      });
      const held = await fixture.run();
      expect(held.action).toBe("held");
      expect(held.reason).toContain("closed or retargeted");
      expect(pull.comments).toHaveLength(commentCount);
    },
  );

  test("waits for changes after a squash merge and starts a fresh release cycle", async () => {
    const { fixture, first, pull } = await Fixture.withInitialPull();
    fixture.merge(first.plan.title, first.plan.files);
    pull.state = "closed";
    pull.merged_at = "2026-01-01T00:00:00Z";
    expect(await fixture.run()).toMatchObject({
      action: "unchanged",
      plan: { version: "0.1.24", changes: [] },
    });
    expect(fixture.github.writes).toEqual([]);
    fixture.merge("feat: next feature");
    const next = await fixture.run();
    expect(next.action).toBe("created");
    expect(fixture.github.open).toHaveLength(1);
    expect(fixture.github.pull(next.pull)).toMatchObject({
      title: "chore(release): 0.1.25",
      head: { ref: "release/next-0.1.24" },
    });
  });

  test("respects deletions of notes on the proposal and optional metadata on main", async () => {
    const { fixture, first } = await Fixture.withInitialPull();
    fixture.commit(
      first.plan.branch,
      { [notesPath]: null },
      "docs: remove draft notes",
    );
    fixture.merge("docs: remove example", { [exampleWorkflowPath]: null });
    const next = await fixture.run();
    expect(
      fixture.repo.readFile(next.headSha!, exampleWorkflowPath),
    ).toBeNull();
    expect(fixture.repo.readFile(next.headSha!, notesPath)).toBeNull();
    expect(next.plan.humanOwned).toEqual(["highlights", "upgrades"]);
  });
});

describe("read-only release previews and Git history", () => {
  test("checks PR and commit footers independently", async () => {
    const fixture = new Fixture();
    fixture.merge("fix: change configuration\n\nUpdate the default key.");
    const pull = fixture.github.pull(1);
    pull.title = "fix: change configuration";
    pull.body = "BREAKING CHANGE: remove the old key";
    fixture.merge("docs: explain options");
    fixture.github.pull(2).body = "```\nBREAKING CHANGE: example\n```";
    fixture.commit("main", {}, "fix!: retire the old mode\r\n\r\nDetails.\r\n");
    fixture.commit("main", {}, "docs: show a marker\nBREAKING CHANGE: sample");
    fixture.commit(
      "main",
      {},
      "fix: retire flags\n\nBREAKING CHANGE: remove --a.\nBREAKING-CHANGE:\n\nUse --b.",
    );
    const { plan } = await fixture.run(true);
    expect(plan.changes).toMatchObject([
      { number: 1, breaking: true },
      { number: 2, breaking: false },
      { number: null, breaking: true },
      { number: null, breaking: false },
      { number: null, breaking: true },
    ]);
  });

  test("reads merged PRs together and resolves other commits individually", async () => {
    const fixture = new Fixture();
    const first = fixture.merge("feat: use <key> and [origin]");
    const pull = fixture.github.pull(1);
    const second = fixture.commit(
      "main",
      {},
      "fix: amend\n\nBREAKING CHANGE: config changes",
    );
    pull.commits.push(second);
    pull.merge_commit_sha = second;
    const squash = fixture.merge("fix: repair output");
    const direct = fixture.commit(
      "main",
      {},
      "fix: direct commit\n\nBREAKING CHANGE: runtime changes",
    );
    const { plan } = await fixture.run(true);
    expect(plan.changes).toMatchObject([
      { sha: first, number: pull.number, breaking: true },
      { sha: squash, number: 2, breaking: false },
      { sha: direct, number: null, breaking: true },
    ]);
    expect(fixture.github.commitLookups).toEqual([first, direct]);
    expect(plan.generated.upgrades).toContain(
      "use \\<key\\> and \\[origin\\] ([#1](" + pull.html_url + "))",
    );
    expect(plan.generated.upgrades).toContain(
      `([${direct.slice(0, 7)}](https://github.com/${repository}/commit/${direct}))`,
    );
    expect(JSON.stringify(plan.changes)).not.toContain("BREAKING CHANGE:");
  });

  test("uses the merge commit as the boundary for a release merged without squashing", async () => {
    const { fixture, first } = await Fixture.withInitialPull();
    const releaseTree = fixture
      .git("rev-parse", `${first.headSha}^{tree}`)
      .trim();
    const merged = fixture.commitTree(
      releaseTree,
      [fixture.head()!, first.headSha!],
      first.plan.title,
    );
    fixture.git("update-ref", "refs/heads/main", merged);
    fixture.merge("fix: next change");
    const { plan } = await fixture.run(true);
    expect(plan).toMatchObject({
      baseCommit: merged,
      baseVersion: "0.1.24",
      changes: [{ title: "fix: next change" }],
      version: "0.1.25",
    });
  });
});

describe("release proposal pauses", () => {
  const edited = releaseMetadata("0.1.24", "2.0.0", "Human title");
  test.each([
    ["src/main.ts", "Human implementation", "other file edits"],
    [packagePath, packageText("0.1.24", { example: "2.0.0" }), "package edits"],
    [actionPackagePath, edited[actionPackagePath], "package edits"],
    [actionLockPath, edited[actionLockPath], "package edits"],
    [actionLockPath, null, "package edits"],
    [citationPath, edited[citationPath], "citation edits"],
    [
      exampleWorkflowPath,
      exampleWorkflowText("0.1.24").replace("'0.1.24'", '"0.1.24"'),
      "example edits",
    ],
    [exampleWorkflowPath, null, "example edits"],
    [azurePipelinePath, null, "example edits"],
  ] as const)(
    "pauses when a maintainer changes %s beyond its generated pin (%#)",
    async (path, text, reason) => {
      const { fixture, first } = await Fixture.withInitialPull();
      const human = fixture.commit(
        first.plan.branch,
        { [path]: text },
        "fix: human edit",
      );
      const result = await fixture.run();
      expect(result.action).toBe("held");
      expect(result.reason).toContain(reason);
      expect(fixture.head(first.plan.branch)).toBe(human);
      expect(fixture.github.writes).toEqual([]);
    },
  );

  test("protects manually edited notes if the saved ownership state is deleted", async () => {
    const { fixture, first } = await Fixture.withInitialPull();
    fixture.commit(
      first.plan.branch,
      {
        [notesPath]: "Manually entered migration",
        ".github/release-pr-state.json": null,
      },
      "docs: edit notes",
    );
    await expect(fixture.run()).rejects.toThrow("no note ownership state");
    expect(fixture.github.writes).toEqual([]);
  });

  test("only resumes after a retargeted, then closed proposal is reopened on main", async () => {
    const { fixture, first, pull } = await Fixture.withInitialPull();
    fixture.merge("fix: later fix");
    pull.base.ref = "maintenance";
    for (const state of ["open", "closed"]) {
      pull.state = state;
      const held = await fixture.run();
      expect(held.action).toBe("held");
      expect(held.reason).toContain(state === "open" ? "retargeted" : "closed");
      expect(fixture.github.writes).toEqual([]);
    }
    pull.base.ref = "main";
    pull.state = "open";
    expect(await fixture.run()).toMatchObject({
      action: "updated",
      pull: first.pull,
    });
  });

  test("pauses recovery when the orphan branch gains a PR targeting another base", async () => {
    const fixture = new Fixture();
    fixture.merge("feat: initial feature");
    fixture.github.after.set("POST git/refs", () => {
      throw new Error("lost response");
    });
    await expect(fixture.run()).rejects.toThrow("lost response");
    const branch = "release/next-0.1.23";
    const previousHead = fixture.head(branch)!;
    fixture.merge("fix: later fix");
    fixture.github.after.set("POST git/commits", () => {
      const pull = fixture.github.addPull(
        branch,
        "release: review the existing proposal",
        previousHead,
      );
      pull.base.ref = "maintenance";
    });
    const held = await fixture.run();
    expect(held.action).toBe("held");
    expect(held.reason).toContain("retargeted");
    expect(fixture.head(branch)).toBe(previousHead);
    expect(
      fixture.github.pulls.filter((candidate) => candidate.head.ref === branch),
    ).toHaveLength(1);
  });

  test("does not advance a proposal closed during preparation", async () => {
    const { fixture, first, pull } = await Fixture.withInitialPull();
    fixture.merge("fix: later fix");
    fixture.github.after.set("POST git/commits", () => {
      pull.state = "closed";
    });
    const held = await fixture.run();
    expect(held.action).toBe("held");
    expect(fixture.head(first.plan.branch)).toBe(first.headSha!);
  });

  const manualTitle = "release: prepare a manual release";
  test.each([
    ["new", "before planning", "chore(release): 0.1.24"],
    ["new", "before planning", "release: prepare a release"],
    ["new", "POST git/commits", manualTitle],
    ["new", "POST git/refs", manualTitle],
    ["existing", "POST git/commits", manualTitle],
  ] as const)(
    "pauses a competing release (%s proposal, %s, %s)",
    async (proposal, boundary, title) => {
      const initial =
        proposal === "existing" ? await Fixture.withInitialPull() : undefined;
      const fixture = initial?.fixture ?? new Fixture();
      const main = fixture.merge(
        initial ? "fix: later fix" : "feat: initial feature",
      );
      const { github } = fixture;
      let writes = 0;
      let number: number | undefined;
      const open = () => {
        writes = github.writes.length;
        number = github.addPull("manual-release", title, main).number;
      };
      if (boundary === "before planning") open();
      else github.after.set(boundary, open);

      const held = await fixture.run();
      expect(held.action).toBe("held");
      expect(held.reason).toContain("Another release PR");
      expect(held.reason).toContain(`#${number}`);
      expect(github.open).toHaveLength(initial ? 2 : 1);
      expect(github.writes).toHaveLength(writes);
      expect(fixture.head("release/next-0.1.23")).toBe(
        boundary === "POST git/refs"
          ? held.headSha!
          : (initial?.first.headSha ?? null),
      );
    },
  );
});
