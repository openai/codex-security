import { expect, mock, test } from "bun:test";
import {
  publishPatchReview,
  resolvePatchReviewPublisher,
} from "../src/patch-publication.js";

const request = {
  branch: "patch/example",
  commit: "a".repeat(40),
  title: "Fix a synthetic issue",
  body: "Verified with a synthetic regression test.",
};

test("recovers a closed GitLab merge request in the selected project after a lost create response", async () => {
  const project = "https://forge.example.test/team/subgroup/project.git";
  const url = "https://reviews.example.test/review/42";
  const failure = new Error("Connection closed after creation");
  const pushBranch = mock(async (_branch: string) => {});
  let closedRequest = "[]";
  const create = mock(async () => {
    expect(pushBranch).toHaveBeenCalledWith(request.branch);
    closedRequest = JSON.stringify([
      { state: "opened", source_project_id: null, target_project_id: 1 },
      {
        state: "closed",
        web_url: url,
        sha: request.commit,
        source_project_id: 1,
        target_project_id: 1,
      },
    ]);
    throw failure;
  });
  const publisher = resolvePatchReviewPublisher(
    project,
    { GITLAB_HOST: "forge.example.test" },
    async (command, args) => {
      expect(command).toBe("glab");
      expect(args[args.indexOf("--repo") + 1]).toBe(project);
      expect(args[args.indexOf("--source-branch") + 1]).toBe(request.branch);
      if (args[1] === "list") {
        expect(args[args.indexOf("--output") + 1]).toBe("json");
        expect(args).toContain("--all");
        return closedRequest;
      }
      expect(args.slice(0, 2)).toEqual(["mr", "create"]);
      expect(args).toContain("--draft");
      expect(args).toContain("--yes");
      expect(args[args.indexOf("--head") + 1]).toBe(project);
      expect(args[args.indexOf("--title") + 1]).toBe(request.title);
      expect(args[args.indexOf("--description") + 1]).toContain(request.body);
      return create();
    },
  );
  const options = { ...request, publisher, pushBranch };
  await expect(publishPatchReview(options)).rejects.toBe(failure);
  expect(await publishPatchReview(options)).toBe(url);
  expect(pushBranch).toHaveBeenCalledTimes(1);
  expect(create).toHaveBeenCalledTimes(1);
});

test.each([
  ["github", ""],
  ["gitlab", " \t\r\n"],
] as const)(
  "stops before pushing or creating when %s returns blank lookup output",
  async (provider, output) => {
    const origin = `https://${provider}.com/example/project`;
    const run = mock(async () => output);
    const publisher = resolvePatchReviewPublisher(origin, {}, run, origin);
    const pushBranch = mock(async () => {});
    await expect(
      publishPatchReview({ ...request, publisher, pushBranch }),
    ).rejects.toThrow("Review lookup returned no output");
    expect(pushBranch).not.toHaveBeenCalled();
    expect(run).toHaveBeenCalledTimes(1);
  },
);

test.each(["github", "gitlab"])(
  "a full %s page can prove a match but cannot rule out an open review",
  async (provider) => {
    const github = provider === "github";
    const origin = `https://${provider}.com/example/project`;
    const url = "https://reviews.example.test/review/1";
    const review = (commit: string, open: boolean) =>
      github
        ? {
            isCrossRepository: false,
            headRefOid: commit,
            url,
            state: open ? "OPEN" : "CLOSED",
          }
        : {
            source_project_id: 1,
            target_project_id: 1,
            sha: commit,
            web_url: url,
            state: open ? "opened" : "closed",
          };
    const rows = Array.from({ length: 100 }, () => review("previous", false));
    rows.push(review("different", true));
    const publisher = resolvePatchReviewPublisher(
      origin,
      {},
      async (_, args) => {
        expect(args[1]).toBe("list");
        const index = args.indexOf(github ? "--limit" : "--per-page");
        const limit = index < 0 ? 30 : Number(args[index + 1]);
        return JSON.stringify(rows.slice(0, limit));
      },
      origin,
    );
    const pushBranch = mock(async () => {});
    const options = { ...request, publisher, pushBranch };
    await expect(publishPatchReview(options)).rejects.toThrow("page limit");
    rows[99] = review(request.commit, false);
    expect(await publishPatchReview(options)).toBe(url);
    expect(pushBranch).not.toHaveBeenCalled();
  },
);

test("stops before pushing or creating when lookup fails", async () => {
  const failure = new Error("Service unavailable");
  const pushBranch = mock(async () => {});
  const createDraft = mock(async () => "");
  const publisher = {
    label: "Review",
    findExisting: async () => {
      throw failure;
    },
    createDraft,
  };
  await expect(
    publishPatchReview({ ...request, publisher, pushBranch }),
  ).rejects.toBe(failure);
  expect(pushBranch).not.toHaveBeenCalled();
  expect(createDraft).not.toHaveBeenCalled();
});

test.each([
  [
    "https://gitlab.com/group/project.git",
    "https://gitlab.com/group/project.git",
    {},
  ],
  [
    "https://user%40example:synthetic%2Fvalue@forge.example.test:8443/group/subgroup/project.git",
    "https://forge.example.test:8443/group/subgroup/project.git",
    { GITLAB_HOST: "forge.example.test" },
  ],
  [
    "ssh://git@gitlab.com/group/project.git",
    "ssh://git@gitlab.com/group/project.git",
    {},
  ],
  [
    "reviewer@gitlab.com:group/project.git",
    "ssh://reviewer@gitlab.com/group/project.git",
    {},
  ],
  [
    "[2001:db8::1]:group/subgroup/project.git",
    "ssh://[2001:db8::1]/group/subgroup/project.git",
    { GL_HOST: "[2001:db8::1]" },
  ],
  [
    "ssh://git@[2001:db8::1]:2222/group/project.git",
    "ssh://git@[2001:db8::1]:2222/group/project.git",
    { GITLAB_URI: "https://[2001:db8::1]" },
  ],
] as const)(
  "routes GitLab remote %s without changing the review project",
  async (origin, expectedProject, environment) => {
    const calls: { executable: string; args: readonly string[] }[] = [];
    const publisher = resolvePatchReviewPublisher(
      origin,
      environment,
      async (executable, args) => {
        calls.push({ executable, args });
        return args[1] === "list" ? "[]" : "";
      },
    );
    await publisher.findExisting(request.branch, request.commit);
    await publisher.createDraft(request);
    expect(calls.map(({ args }) => args.slice(0, 2))).toEqual([
      ["mr", "list"],
      ["mr", "create"],
    ]);
    for (const { executable, args } of calls) {
      expect(executable).toBe("glab");
      expect(args[args.indexOf("--repo") + 1]).toBe(expectedProject);
    }
    const create = calls[1]!.args;
    expect(create[create.indexOf("--head") + 1]).toBe(expectedProject);
  },
);

test.each([
  "ssh://other.test%2Fx@forge.example.test/team/project.git",
  "ssh://other.test%2Fx@gitlab.com/team/project.git",
  "ssh://%5Bother.test%5D@forge.example.test/team/project.git",
  "ssh://[other.test]@forge.example.test/team/project.git",
  "[other.test]@forge.example.test:team/project.git",
  "git+ssh://other.test%2fx@forge.example.test/team/project.git",
  "ssh+git://git@forge.example.test%2Fother/team/project.git",
  "https://forge.example.test\\@other.test/../team/project.git",
  "https://user@other.test@forge.example.test/team/project.git",
  "https://user%00name@forge.example.test/team/project.git",
  "https://user%0Aname@gitlab.com/team/project.git",
  "ssh://git@forge.example.test/previous/../team/project.git",
  "https://forge.example.test/previous/%2e%2e/team/project.git",
  "git@gitlab.com:group/repo.git?other",
  "git@gitlab.com:group/repo.git#other",
  "git@gitlab.com:group%2fsubgroup/project.git",
  "git@gitlab.com:group/../team/project.git",
  "file://gitlab.com/group/project.git",
  "https://forge.example.test/team/..git",
  "git@forge.example.test:team/...git",
])(
  "rejects an ambiguous push URL before selecting a publisher (%s)",
  (remote) => {
    const run = mock(async () => "");
    expect(() =>
      resolvePatchReviewPublisher(
        remote,
        { GH_REPO: "forge.example.test/team/project" },
        run,
        "https://forge.example.test/team/project.git",
      ),
    ).toThrow("unambiguous repository URL");
    expect(run).not.toHaveBeenCalled();
  },
);

test.each([
  "ssh://other.test%2Fx@forge.example.test/upstream/project.git",
  "ssh://%5Bother.test%5D@forge.example.test/upstream/project.git",
  "[other.test]@forge.example.test:upstream/project.git",
])(
  "rejects an ambiguous fetch URL used to authorize publication (%s)",
  (fetchRemote) => {
    const run = mock(async () => "");
    for (const environment of [
      {},
      { GH_REPO: "forge.example.test/upstream/project" },
    ])
      expect(() =>
        resolvePatchReviewPublisher(
          "git@forge.example.test:team/project.git",
          environment,
          run,
          fetchRemote,
        ),
      ).toThrow("unambiguous repository URL");
    expect(run).not.toHaveBeenCalled();
  },
);

test.each([
  undefined,
  "https://elsewhere.example.test/other/project.git",
  "https://forge.example.test:8443/other/project.git",
])(
  "rejects a conflicting GH_REPO before review lookup (fetch %s)",
  (fetchRemote) => {
    const run = mock(async () => "");
    expect(() =>
      resolvePatchReviewPublisher(
        "git@forge.example.test:team/project.git",
        { GH_REPO: "other/project" },
        run,
        fetchRemote,
      ),
    ).toThrow("GH_REPO");
    expect(run).not.toHaveBeenCalled();
  },
);

test.each([
  ["ssh://git@[2001:db8::1]:2222/team/project.git", "[2001:db8::1]", {}],
  ["[2001:db8::1]:team/project.git", "[2001:db8::1]", {}],
  [
    "https://user%40example:synthetic%2Fvalue@forge.example.test/team/project.git",
    "forge.example.test",
    {},
  ],
  [
    "https://forge.example.test:8443/team/project.git",
    "forge.example.test:8443",
    {},
  ],
  [
    "ssh://git@forge.example.test:2222/team/project.git",
    "forge.example.test",
    {},
  ],
  [
    "ssh://git@ssh.github.com:443/team/project.git",
    "github.com",
    { GH_ENTERPRISE_TOKEN: "synthetic" },
  ],
  [
    "ssh://git@ssh.github.com/team/project.git",
    "github.com",
    { GH_HOST: "github.com" },
  ],
  [
    "git@ssh.github.com:team/project.git",
    "github.com",
    { GH_HOST: "github.com" },
  ],
  [
    "git@ssh.github.com:team/project.git",
    "github.com",
    { GH_HOST: "ssh.github.com", GH_REPO: "ssh.github.com/team/project" },
  ],
  [
    "https://forge.example.test:443/team/project.git",
    "forge.example.test",
    { GH_HOST: "FORGE.example.test:443", GH_ENTERPRISE_TOKEN: "synthetic" },
  ],
  [
    "https://forge.example.test/team/project.git",
    "forge.example.test",
    {
      GH_REPO: "FORGE.example.test:443/team/project",
      GH_ENTERPRISE_TOKEN: "synthetic",
    },
  ],
  [
    "https://tenant.ghe.com/team/project.git",
    "tenant.ghe.com",
    { GH_TOKEN: "synthetic-cloud", GH_ENTERPRISE_TOKEN: "synthetic-server" },
  ],
  ["ssh://git@gitlab.example.test/team/project.git", "gitlab.example.test", {}],
  [
    "ssh://git@gitlab.example.test/team/project.git",
    "gitlab.example.test",
    { GITLAB_HOST: "other.example.test" },
  ],
] as const)(
  "routes gh lookup and creation for %s to %s with %j",
  async (origin, host, environment) => {
    const url = "https://forge.example.test/team/project/pull/42";
    const calls: Array<readonly string[]> = [];
    const publisher = resolvePatchReviewPublisher(
      origin,
      environment,
      async (command, args) => {
        expect(command).toBe("gh");
        calls.push(args);
        return args[1] === "create" ? url : "[]";
      },
      origin,
    );
    expect(
      await publishPatchReview({
        ...request,
        publisher,
        pushBranch: async () => {},
      }),
    ).toBe(url);
    expect(calls.map((args) => args.slice(0, 2))).toEqual([
      ["pr", "list"],
      ["pr", "create"],
    ]);
    for (const args of calls)
      expect(args[args.indexOf("--repo") + 1]).toBe(`${host}/team/project`);
    const create = calls[1]!;
    expect(create[create.indexOf("--body") + 1]).toBe(request.body);
  },
);

test.each([
  ["github", "CLOSED", false],
  ["github", "OPEN", true],
  ["gitlab", "closed", false],
  ["gitlab", "opened", true],
] as const)(
  "does not reuse a %s %s review of another commit or a fork",
  async (provider, state, open) => {
    const pushBranch = mock(async (_branch: string) => {});
    const url = "https://forge.example.test/new-review";
    const origin = `https://${provider}.com/example/project`;
    const publisher = resolvePatchReviewPublisher(
      origin,
      {},
      async (_command, args) => {
        if (args[1] === "create") return url;
        if (provider === "github")
          expect(args[args.indexOf("--json") + 1]!.split(",")).toContain(
            "state",
          );
        return JSON.stringify(
          provider === "github"
            ? [
                {
                  url: "stale",
                  state,
                  headRefOid: "b".repeat(40),
                  isCrossRepository: false,
                },
                {
                  url: "fork",
                  state: "OPEN",
                  headRefOid: request.commit,
                  isCrossRepository: true,
                },
              ]
            : [
                {
                  web_url: "stale",
                  state,
                  sha: "b".repeat(40),
                  source_project_id: 1,
                  target_project_id: 1,
                },
                {
                  web_url: "fork",
                  state: "opened",
                  sha: request.commit,
                  source_project_id: 2,
                  target_project_id: 1,
                },
              ],
        );
      },
      origin,
    );
    const publication = publishPatchReview({
      ...request,
      publisher,
      pushBranch,
    });
    if (open) {
      await expect(publication).rejects.toThrow("different commit");
      expect(pushBranch).not.toHaveBeenCalled();
    } else {
      expect(await publication).toBe(url);
      expect(pushBranch).toHaveBeenCalledWith(request.branch);
    }
  },
);

test.each([
  ["github", { state: "OPEN", headRefOid: "b".repeat(40) }],
  ["github", { state: "OPEN", isCrossRepository: "false" }],
  ["github", { isCrossRepository: false, headRefOid: "b".repeat(40) }],
  [
    "github",
    {
      state: "OPEN",
      isCrossRepository: false,
      headRefOid: request.commit,
      url: "",
    },
  ],
  ["github", null],
  ["fork", { state: "OPEN", headRepository: { name: "project" } }],
  [
    "gitlab",
    { state: "opened", source_project_id: "42", target_project_id: 42 },
  ],
  [
    "gitlab",
    {
      state: "opened",
      source_project_id: "42",
      target_project_id: "42",
      sha: request.commit,
      web_url: "wrong",
    },
  ],
] as const)(
  "stops before pushing or creating when %s returns inconclusive review metadata %j",
  async (provider, review) => {
    const host = provider === "gitlab" ? "gitlab.com" : "github.com";
    const pushBranch = mock(async () => {});
    const run = mock(async () => JSON.stringify([review]));
    const publisher = resolvePatchReviewPublisher(
      `https://${host}/example/project`,
      provider === "fork" ? { GH_REPO: "upstream/project" } : {},
      run,
      `https://${host}/upstream/project`,
    );
    await expect(
      publishPatchReview({ ...request, publisher, pushBranch }),
    ).rejects.toThrow("Incomplete review metadata");
    expect(pushBranch).not.toHaveBeenCalled();
    expect(run).toHaveBeenCalledTimes(1);
  },
);

test.each([
  "team/project",
  "forge.example.test:8443/team/project",
  "upstream/project",
  "forge.example.test:8443/upstream/project",
])("GH_REPO=%s cannot override the API port in GH_HOST", (GH_REPO) => {
  expect(() =>
    resolvePatchReviewPublisher(
      "https://forge.example.test:8443/team/project.git",
      { GH_HOST: "forge.example.test", GH_REPO },
      async () => "",
      "https://forge.example.test:8443/upstream/project.git",
    ),
  ).toThrow("GH_HOST");
});

test.each([
  { GH_ENTERPRISE_TOKEN: "synthetic" },
  { GITHUB_ENTERPRISE_TOKEN: "synthetic", GH_REPO: "upstream/project" },
])("requires an explicit Enterprise API host with %j", (environment) => {
  expect(() =>
    resolvePatchReviewPublisher(
      "git@forge.example.test:team/project.git",
      environment,
      async () => "",
      "https://forge.example.test/upstream/project.git",
    ),
  ).toThrow("leave GH_REPO unchanged");
});

test.each([
  { GH_HOST: "ssh.github.com" },
  { GH_REPO: "ssh.github.com/team/project" },
])("rejects an SSH alias override when origin does not use it (%j)", (env) => {
  const origin = "https://github.com/team/project.git";
  expect(() =>
    resolvePatchReviewPublisher(origin, env, async () => "", origin),
  ).toThrow();
});

test("rejects an API host that gh would rewrite", () => {
  expect(() =>
    resolvePatchReviewPublisher(
      "https://www.forge.example.test/team/project.git",
      {
        GH_HOST: "www.forge.example.test:443",
        GH_ENTERPRISE_TOKEN: "synthetic",
      },
      async () => "",
      "https://mirror.example.test/team/project.git",
    ),
  ).toThrow("www.");
});

test.each([":443", "forge.example.test:8443:443"])(
  "rejects malformed GH_HOST=%s",
  (GH_HOST) => {
    const origin = "https://forge.example.test:8443/team/project.git";
    expect(() =>
      resolvePatchReviewPublisher(origin, { GH_HOST }, async () => "", origin),
    ).toThrow("GH_HOST");
  },
);

test.each([
  { GH_HOST: "FORGE.example.test:8443" },
  { GH_REPO: "forge.example.test:8443/team/project" },
])(
  "allows an explicitly selected Enterprise host with %j",
  async (environment) => {
    const calls: string[] = [];
    const publisher = resolvePatchReviewPublisher(
      "https://forge.example.test:8443/team/project.git",
      { ...environment, GH_ENTERPRISE_TOKEN: "synthetic" },
      async (_command, args) => {
        calls.push(args[args.indexOf("--repo") + 1]!);
        return args[1] === "list" ? "[]" : "";
      },
      "git@mirror.example.test:team/project.git",
    );
    await publisher.findExisting(request.branch, request.commit);
    await publisher.createDraft(request);
    expect(calls).toEqual([
      "forge.example.test:8443/team/project",
      "forge.example.test:8443/team/project",
    ]);
  },
);

test("publishes a fork to the selected upstream and recovers only its own review", async () => {
  const calls: Array<readonly string[]> = [];
  const url = "https://example.test/upstream/project/pull/1";
  let created = false;
  const publisher = resolvePatchReviewPublisher(
    "git@example.test:contributor/project.git",
    {
      GH_REPO: "example.test/upstream/project",
      GITHUB_ENTERPRISE_TOKEN: "synthetic",
    },
    async (_, args) => {
      calls.push(args);
      if (args[1] === "create") {
        created = true;
        expect(args[args.indexOf("--head") + 1]).toBe(
          "contributor:" + request.branch,
        );
        return url;
      }
      const review = {
        headRefOid: request.commit,
        headRepository: { name: "project" },
        headRepositoryOwner: { login: "contributor" },
        url,
        state: "OPEN",
      };
      return JSON.stringify([
        { state: "CLOSED", headRepository: null, headRepositoryOwner: null },
        { ...review, url: "wrong", headRepositoryOwner: { login: "someone" } },
        ...(created ? [review] : []),
      ]);
    },
    "https://example.test/upstream/project.git",
  );
  const pushBranch = mock(async () => {});
  for (let i = 0; i < 2; i++) {
    expect(
      await publishPatchReview({ ...request, publisher, pushBranch }),
    ).toBe(url);
  }
  expect(pushBranch).toHaveBeenCalledTimes(1);
  for (const args of calls)
    expect(args[args.indexOf("--repo") + 1]).toBe(
      "example.test/upstream/project",
    );
});
