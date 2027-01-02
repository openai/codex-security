import { createPublicationFixture } from "./support/publication-fixture.js";
import { expect, spyOn, test } from "bun:test";
import {
  chmod,
  copyFile,
  link,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { prepareSonarImport } from "../src/sonar-import.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import {
  prepareNormalizedLocalImport,
  selectLocalExternalFindings,
} from "../src/external-findings-local.js";
import {
  normalizeSonarFindings,
  parseSonarCapture,
} from "../src/sonar-findings.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { sonarCapture } from "./support/sonar-import-fixtures.js";

const repositoryUrl = "https://github.com/example/project";

type Overrides = Partial<Parameters<typeof prepareSonarImport>[0]>;
type Dependencies = Parameters<typeof prepareSonarImport>[1];
const confirmed = { dryRun: false, yes: true };
const unreviewed = "has not been reviewed for this checkout";
const changedCapture = "saved Sonar capture has changed";

async function fixture(repositoryName = "checkout") {
  const f = await localFindingsFixture({
    remote: repositoryUrl,
    repositoryName,
  });
  const capture = join(f.repository, "report.json");
  const report = sonarCapture(repositoryUrl);
  const environment = { ...f.environment, CODEX_HOME: join(f.root, "codex") };
  const prepare = (options: Overrides = {}, deps: Dependencies = {}) =>
    prepareSonarImport(
      {
        cwd: f.repository,
        capture,
        to: "local",
        issueKeys: [],
        dryRun: true,
        yes: false,
        ...options,
      },
      { environment, ...deps },
    );
  const confirm = (
    capture: string,
    options: Overrides = {},
    deps: Dependencies = {},
  ) => prepare({ ...confirmed, capture, ...options }, deps);
  try {
    await writeFile(capture, JSON.stringify(report));
    return { ...f, report, capture, environment, prepare, confirm };
  } catch (error) {
    await f.dispose();
    throw error;
  }
}

async function directoryAlias(root: string, capture: string) {
  const alias = join(root, "alias");
  await symlink(dirname(capture), alias, "junction");
  return join(alias, basename(capture));
}

test("a saved preview retains its original bytes and rejects tampering through either selected name", async () => {
  await using f = await fixture();
  const { info } = await f.prepare();
  f.report.pages[0]!.issues[0]!.message = "Changed evidence";
  await writeFile(f.capture, JSON.stringify(f.report));
  const replay = await f.prepare({ capture: info.capture });
  expect(replay.local.findings[0]!.evidence.description).toBe(
    "Reviewed evidence",
  );
  const changed = await f.prepare();
  expect(changed.info.capture).not.toBe(info.capture);
  const alias = await directoryAlias(f.root, info.capture);
  await copyFile(f.capture, info.capture);
  await expect(f.prepare({ capture: alias })).rejects.toThrow(changedCapture);
  if (process.platform !== "win32") {
    const outsideAlias = join(f.root, "latest.json");
    await symlink(info.capture, outsideAlias);
    await expect(f.prepare({ capture: outsideAlias })).rejects.toThrow(
      changedCapture,
    );
    await rm(info.capture);
    await symlink(changed.info.capture, info.capture);
    await expect(f.confirm(info.capture)).rejects.toThrow(changedCapture);
  }
});

test.skipIf(process.platform !== "linux")(
  "an open capture survives unlinking its maximum-length name and its last hard link",
  async () => {
    await using f = await fixture();
    const longest = join(f.root, "x".repeat(255));
    await link(f.capture, longest);
    await using file = await open(longest, "r");
    await rm(longest);
    // The kernel appends " (deleted)", making stat on the displayed name fail with ENAMETOOLONG.
    const issueId = async () => {
      const preview = await f.prepare({ capture: "/proc/self/fd/" + file.fd });
      return preview.local.findings[0]?.source_finding_id;
    };
    expect(await issueId()).toBe("issue-1");
    await rm(f.capture);
    expect((await file.stat()).nlink).toBe(0);
    expect(await issueId()).toBe("issue-1");
  },
);

test.skipIf(process.platform !== "linux")(
  "a literal deleted suffix and an unlinked reviewed file can have the same displayed name",
  async () => {
    await using f = await fixture();
    const { info } = await f.prepare();
    f.report.pages[0]!.issues[0]!.message = "Updated evidence";
    const bytes = JSON.stringify(f.report);
    const literal = info.capture + " (deleted)";
    await writeFile(literal, bytes);
    const updated = await f.prepare({ capture: literal });
    expect(updated.local.findings[0]!.evidence.description).toBe(
      "Updated evidence",
    );
    await writeFile(info.capture, bytes);
    const hardlink = join(f.root, "hardlink");
    await link(info.capture, hardlink);
    await using file = await open(info.capture, "r");
    await rm(info.capture);
    const read = () => f.prepare({ capture: "/proc/self/fd/" + file.fd });
    await expect(read()).rejects.toThrow(changedCapture);
    await rm(hardlink);
    await expect(read()).rejects.toThrow(changedCapture);
  },
);

test.skipIf(process.platform !== "linux")(
  "keeps opened Sonar bytes during replacement and checks the file identity without procfs",
  async () => {
    await using f = await fixture();
    const files = await import("node:fs/promises");
    const original = files.readlink;
    const replace = async () => {
      await rename(f.capture, f.capture + ".original");
      await writeFile(f.capture, JSON.stringify(f.report));
    };
    let change: (() => Promise<void>) | undefined = replace;
    let denied = false;
    using _lookup = spyOn(files, "readlink").mockImplementation((async (
      ...args: Parameters<typeof original>
    ) => {
      const name = await original(...args);
      if (String(args[0]).startsWith("/proc/self/fd/") && name === f.capture) {
        const action = change;
        change = undefined;
        await action?.();
        if (denied)
          throw Object.assign(new Error("procfs access denied"), {
            code: "EACCES",
          });
      }
      return name;
    }) as typeof original);
    f.report.pages[0]!.issues[0]!.message = "Replacement";
    const description = async () =>
      (await f.prepare()).local.findings[0]!.evidence.description;
    expect(await description()).toBe("Reviewed evidence");
    denied = true;
    expect(await description()).toBe("Replacement");
    change = replace;
    await expect(f.prepare()).rejects.toThrow("changed while being opened");
    change = () => rm(f.capture);
    await expect(f.prepare()).rejects.toThrow(
      "Could not verify the unlinked Sonar capture",
    );
  },
);

test("portable inputs support interactive review and confirmation in the reviewed checkout and state directory", async () => {
  await using f = await fixture();
  await using second = await fixture();
  await expect(f.confirm("report.json")).rejects.toThrow(unreviewed);
  const { info } = await f.prepare({ capture: "report.json", dryRun: false });
  const alias = await directoryAlias(f.root, info.capture);
  expect((await f.confirm(alias)).info.capture).toBe(info.capture);
  const moved = { cwd: second.repository };
  await expect(f.confirm(alias, moved)).rejects.toThrow(unreviewed);
  await expect(
    f.confirm(info.capture, {}, { environment: second.environment }),
  ).rejects.toThrow(unreviewed);
  const preview = await f.prepare({ ...moved, capture: alias });
  expect(preview.info.capture).not.toBe(info.capture);
  const ready = await f.confirm(preview.info.capture, moved);
  expect((await ready.import()).local.counts.created).toBe(1);
});

test("a Sonar approval for absent evidence does not transfer to a replaced checkout", async () => {
  await using f = await fixture();
  await using second = await fixture();
  const { capture } = (await f.prepare()).info;
  const mapped = await f.prepare({ sourceRepositoryUrl: repositoryUrl });
  const git = join(f.repository, ".git");
  await rename(git, join(f.root, "original-git"));
  await rename(join(second.repository, ".git"), git);
  for (const preview of [capture, mapped.info.capture])
    await expect(f.confirm(preview)).rejects.toThrow(unreviewed);
  const fresh = await f.prepare({ capture });
  const ready = await f.confirm(fresh.info.capture);
  expect((await ready.import()).local.counts.created).toBe(1);
});

test("live selection passes the expected source to the collector and saves only complete evidence", async () => {
  await using f = await fixture();
  const live = {
    capture: undefined,
    project: f.report.project,
    pullRequest: "42",
    issueKeys: ["issue-1"],
    sourceRepositoryUrl: repositoryUrl,
  };
  const stop = new Error("Conflicting Sonar binding");
  let request;
  await expect(
    f.prepare(live, {
      collect: async (input) => {
        request = input;
        throw stop;
      },
    }),
  ).rejects.toBe(stop);
  expect(request).toMatchObject({
    cwd: f.repository,
    project: "example_project",
    pullRequest: "42",
    issueKeys: ["issue-1"],
    sourceRepositoryUrl: repositoryUrl,
  });
  await expect(stat(f.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
  const { info } = await f.prepare(
    { capture: undefined, sourceRepositoryUrl: repositoryUrl },
    { collect: async () => parseSonarCapture(f.report) },
  );
  expect(await readdir(dirname(info.capture))).toEqual([
    basename(info.capture),
  ]);
  await expect(
    f.prepare({ capture: info.capture, pullRequest: "42" }),
  ).rejects.toThrow("saved capture already identifies");
});

const cloudFixture = createPublicationFixture();
const cloudReview = "--to cloud --dry-run";

test("a competing Cloud submission invalidates review but still saves the selected local finding", async () => {
  await using f = await fixture();
  const cloud = await cloudFixture(f.report);
  const prepare = (options: Overrides = {}) =>
    f.prepare(
      { to: "cloud", ...options },
      {
        ...cloud.deps,
        environment: {
          ...cloud.deps.environment,
          CODEX_SECURITY_STATE_DIR: f.stateDirectory,
        },
      },
    );
  const preview = await prepare();
  expect(preview.cloudError).toBeUndefined();
  const confirm = () =>
    prepare({ capture: preview.info.capture, ...confirmed });
  const ready = await confirm();
  expect(ready.cloud).toBeDefined();
  const competing = await cloud.prepareNormalized(
    normalizeSonarFindings(f.report, repositoryUrl),
    {
      provider: "sonar",
      repository: repositoryUrl,
      sourceKey: preview.info.sourceKey,
    },
  );
  expect((await competing.publish()).counts.created).toBe(1);
  const result = await ready.import();
  expect(result.local.counts.created).toBe(1);
  expect(result.cloud).toBeUndefined();
  expect(result.cloudError).toContain("Preview the Sonar capture again");
  const saved = await selectLocalExternalFindings(
    { repository: f.repository, importId: result.local.importId! },
    { environment: f.environment },
  );
  expect(saved.findings.map((row) => row.sourceFindingId)).toEqual(["issue-1"]);
  expect((await confirm()).cloudError).toContain(cloudReview);
  expect(cloud.posts).toHaveLength(1);
});

test("Cloud confirmation binds the selected filename to the checkout, account and destination", async () => {
  await using f = await fixture();
  const cloud = await cloudFixture(f.report);
  const { accountId, environmentId, marker } = cloud.state;
  const prepare = (options: Overrides = {}) =>
    f.prepare(
      { to: "cloud", ...options },
      {
        fetch: cloud.deps.fetch,
        credentials: async () => ({
          account_id: cloud.state.accountId,
          access_token: "synthetic-token",
        }),
      },
    );
  const preview = await prepare();
  const reviewed = preview.info.capture;
  const alias = await directoryAlias(f.root, reviewed);
  const confirm = (capture = alias, cwd = f.repository) =>
    prepare({ capture, cwd, ...confirmed });
  expect((await confirm()).cloud?.accountId).toBe(accountId);
  const copy = join(f.repository, basename(reviewed));
  await copyFile(reviewed, copy);
  await expect(confirm(copy)).rejects.toThrow(cloudReview);
  await using second = await fixture();
  await expect(confirm(alias, second.repository)).rejects.toThrow(cloudReview);
  cloud.state.accountId = "other-account";
  expect((await confirm()).cloudError).toContain(cloudReview);
  const alternate = (await prepare()).info.capture;
  expect(alternate).not.toBe(reviewed);
  expect(await readFile(reviewed, "utf8")).toBe(
    await readFile(alternate, "utf8"),
  );
  if (process.platform !== "win32") {
    await rm(copy);
    await symlink(alternate, copy);
    await expect(confirm(copy)).rejects.toThrow(cloudReview);
    await rm(reviewed);
    await symlink(alternate, reviewed);
    expect((await confirm()).cloudError).toContain(cloudReview);
  }
  cloud.state.accountId = accountId;
  cloud.state.environmentId = "other-env";
  expect((await confirm()).cloudError).toContain(cloudReview);
  cloud.state.environmentId = environmentId;
  cloud.state.marker = "new-generation";
  expect((await confirm()).cloudError).toContain(cloudReview);
  cloud.state.marker = marker;
  expect((await confirm()).cloud?.accountId).toBe(accountId);
  expect(cloud.posts).toBeEmpty();
});

test("an explicit source binds an SSH alias through local and Cloud review until the remote changes", async () => {
  await using f = await fixture();
  const host = "git.example.invalid";
  f.git("remote", "set-url", "origin", `https://${host}/example/project.git`);
  f.git("remote", "add", "upstream", `git@${host}:example/project.git`);
  const source = {
    repository: f.repository,
    provider: "sonar",
    sourceKey: "example",
  } as const;
  const deps = { environment: f.environment };
  const mismatch = "does not match a configured remote";
  const mapped = { sourceRepositoryUrl: repositoryUrl };
  await expect(
    prepareNormalizedLocalImport(
      normalizeSonarFindings(f.report, "", "local"),
      source,
      deps,
    ),
  ).rejects.toThrow(mismatch);
  await expect(
    prepareLocalExternalImport(f.capture, source, deps),
  ).rejects.toThrow(mismatch);
  const file = await prepareLocalExternalImport(
    f.capture,
    { ...source, ...mapped },
    deps,
  );
  expect(file.matchesRepositoryRemote).toBe(false);
  const paths: string[] = [];
  await expect(
    f.prepare({}, { onCapture: (path) => paths.push(path) }),
  ).rejects.toThrow(mismatch);
  expect(paths).toHaveLength(1);
  const preview = await f.prepare({ capture: paths[0], ...mapped });
  const capture = preview.info.capture;
  expect(capture).not.toBe(paths[0]);
  const ready = await f.confirm(capture);
  expect(ready.info.capture).toBe(capture);
  expect(ready.local.read).toBe(1);
  const cloud = await cloudFixture(f.report);
  const publish = {
    ...cloud.deps,
    environment: {
      ...cloud.deps.environment,
      CODEX_SECURITY_STATE_DIR: f.stateDirectory,
    },
  };
  const manual = await f.prepare({ to: "cloud", capture }, publish);
  const confirmedCloud = await f.confirm(
    manual.info.capture,
    { to: "cloud" },
    publish,
  );
  expect(confirmedCloud.cloud?.destination.url).toBe(repositoryUrl);
  f.git(
    "remote",
    "set-url",
    "upstream",
    "git@another-host:example/project.git",
  );
  await expect(f.confirm(capture)).rejects.toThrow(unreviewed);
});

test("a manually mapped capture retains its native branch and stable source key across replay", async () => {
  await using f = await fixture();
  const { branch, repositoryUrl: sourceRepositoryUrl, ...report } = f.report;
  const issue = report.pages[0]!.issues[0]!;
  const inferred = {
    ...report,
    pages: [{ ...report.pages[0]!, issues: [{ ...issue, branch }] }],
  };
  await writeFile(f.capture, JSON.stringify(inferred));
  await expect(f.prepare()).rejects.toThrow(
    "did not supply a repository binding",
  );
  const mapped = await f.prepare({ sourceRepositoryUrl });
  const { info } = await f.confirm(mapped.info.capture);
  // Keys emitted by the branch and PR captures in the original importer (#2162).
  expect(info).toMatchObject({
    capture: mapped.info.capture,
    branch: "main",
    sourceKey:
      "sonar:52e67e846763826e537ebc8b27bbda382d159aac58f14c113fc6d589388ac8ba",
  });
  await writeFile(f.capture, JSON.stringify(f.report));
  expect((await f.prepare()).info.sourceKey).toBe(info.sourceKey);
  await writeFile(
    f.capture,
    JSON.stringify({
      ...report,
      repositoryUrl: sourceRepositoryUrl,
      pullRequest: "14",
    }),
  );
  expect((await f.prepare()).info.sourceKey).toBe(
    "sonar:07a1ffd033217e043434033cf76dd9ad07458499a80d0f4f6dc84e488c7809e5",
  );
});

test("a reviewed mapping follows each remote's primary fetch URL", async () => {
  await using f = await fixture();
  f.git("config", "--global", "url.git@work:example/.insteadOf", "work:");
  const project = "work:project.git";
  const fork = "git@other:example/fork.git";
  const set = (first: string, second: string) => {
    f.git("config", "--replace-all", "remote.origin.url", first);
    f.git("config", "--add", "remote.origin.url", second);
  };
  set(project, fork);
  const prepare = () => f.prepare({ sourceRepositoryUrl: repositoryUrl });
  const { info } = await prepare();
  expect((await f.confirm(info.capture)).info.capture).toBe(info.capture);
  set(fork, project);
  await expect(f.confirm(info.capture)).rejects.toThrow(unreviewed);
  await expect(prepare()).rejects.toThrow("does not match a configured remote");
});

test("keeps captures outside the checkout, state symlinks and linked Git metadata", async () => {
  await using f = await fixture("imports");
  f.environment.CODEX_SECURITY_STATE_DIR = f.root;
  await expect(f.prepare()).rejects.toThrow(f.repository);
  await expect(stat(join(f.repository, "sonar"))).rejects.toMatchObject({
    code: "ENOENT",
  });
  const outside = join(f.root, "private");
  await mkdir(outside, { mode: 0o700 });
  const alias = join(f.repository, "state");
  await symlink(outside, alias, "junction");
  f.environment.CODEX_SECURITY_STATE_DIR = alias;
  await expect(f.prepare()).rejects.toThrow(f.repository);
  await expect(stat(join(outside, "imports"))).rejects.toMatchObject({
    code: "ENOENT",
  });

  const linked = join(f.root, "linked");
  f.git(
    "-c",
    "user.name=Example",
    "-c",
    "user.email=example@example.com",
    "commit",
    "--quiet",
    "--allow-empty",
    "-m",
    "initial",
  );
  f.git("worktree", "add", "--quiet", "--detach", linked);
  const state = join(f.repository, ".git", "state");
  f.environment.CODEX_SECURITY_STATE_DIR = state;
  await expect(f.prepare({ cwd: linked })).rejects.toThrow(f.repository);
  await expect(stat(state)).rejects.toMatchObject({ code: "ENOENT" });
});

test("rejects a Cloud checkpoint directory inside the checkout before contacting Cloud", async () => {
  await using f = await fixture("external-finding-publications");
  f.environment.CODEX_SECURITY_STATE_DIR = f.root;
  const result = await f.prepare(
    { to: "cloud" },
    {
      credentials: async () => {
        throw new Error("Unexpected Cloud call");
      },
    },
  );
  expect(result.cloudError).toContain(f.repository);
  expect(result.cloud).toBeUndefined();
});

test("mapping and capture write failures preserve the collected bytes for a fresh review", async () => {
  await using f = await fixture();
  const config = join(f.repository, ".git", "config");
  const original = await readFile(config);
  await writeFile(config, "[invalid\n");
  const paths: string[] = [];
  const mapped = { sourceRepositoryUrl: repositoryUrl };
  const collect = () =>
    f.prepare(
      { capture: undefined, project: f.report.project, ...mapped },
      {
        collect: async () => parseSonarCapture(f.report),
        onCapture: (path) => paths.push(path),
      },
    );
  await expect(collect()).rejects.toThrow("config");
  expect(paths).toHaveLength(1);
  const capture = paths[0]!;
  expect(JSON.parse(await readFile(capture, "utf8"))).toEqual(f.report);
  await writeFile(config, original);
  await expect(f.confirm(capture, mapped)).rejects.toThrow(unreviewed);
  const { info } = await f.prepare({ capture, ...mapped });
  expect(info.capture).not.toBe(capture);
  await rm(capture);
  await rm(info.capture);
  await mkdir(info.capture);
  await expect(collect()).rejects.toThrow();
  expect(paths).toEqual([capture, capture]);
  expect(JSON.parse(await readFile(capture, "utf8"))).toEqual(f.report);
  await rm(info.capture, { recursive: true });
  const recovered = await f.prepare({ capture, ...mapped });
  const ready = await f.confirm(recovered.info.capture);
  expect((await ready.import()).local.counts.created).toBe(1);
});

test("rejects a non-finite native JSON number before snapshotting a capture", async () => {
  await using f = await fixture();
  await writeFile(
    f.capture,
    JSON.stringify(f.report).replace(
      '"Reviewed evidence"',
      '"Reviewed evidence","value":1e400',
    ),
  );
  await expect(f.prepare()).rejects.toThrow("finite JSON numbers");
  await expect(stat(f.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
});

test.skipIf(process.platform === "win32")(
  "rejects a pre-existing shared capture directory",
  async () => {
    await using f = await fixture();
    const root = join(f.stateDirectory, "imports", "sonar");
    await mkdir(root, { recursive: true, mode: 0o700 });
    await chmod(root, 0o777);
    await expect(f.prepare()).rejects.toThrow(root);
    expect(await readdir(root)).toEqual([]);
  },
);

test("a clean Sonar project needs no Cloud credentials or upload", async () => {
  await using f = await fixture();
  f.report.pages[0]!.issues = [];
  f.report.pages[0]!.paging.total = 0;
  await writeFile(f.capture, JSON.stringify(f.report));
  const unexpected = async (): Promise<never> => {
    throw new Error("Unexpected Cloud call");
  };
  const prepared = await f.confirm(
    f.capture,
    { to: "cloud" },
    { credentials: unexpected, fetch: unexpected },
  );
  const result = await prepared.import();
  expect(result.cloudError).toBeUndefined();
  expect(result.cloud).toBeUndefined();
  expect(result.local.ready).toBe(0);
});

test("saved Sonar confirmation cannot replace a later local edit or submit it to Cloud", async () => {
  await using f = await fixture();
  const cloud = await cloudFixture(f.report);
  const deps = {
    ...cloud.deps,
    environment: {
      ...cloud.deps.environment,
      CODEX_SECURITY_STATE_DIR: f.stateDirectory,
    },
  };
  const original = await f.prepare({ to: "cloud" }, deps);
  expect(original.cloud).toBeDefined();
  f.report.pages[0]!.issues[0]!.message = "Newer local evidence";
  await writeFile(f.capture, JSON.stringify(f.report));
  const competing = await f.prepare();
  const saved = await (await f.confirm(competing.info.capture)).import();
  const selected = {
    repository: f.repository,
    importId: saved.local.importId!,
  };
  const read = () =>
    selectLocalExternalFindings(selected, { environment: f.environment });
  const prior = await read();
  const reopened = await f.confirm(
    original.info.capture,
    { to: "cloud" },
    deps,
  );
  expect(reopened.cloud).toBeDefined();
  await expect(reopened.import()).rejects.toThrow("changed since preview");
  expect(cloud.posts).toBeEmpty();
  expect(await read()).toEqual(prior);

  // An interactive local preview deliberately observes current versions again.
  const fresh = await f.prepare({
    capture: original.info.capture,
    dryRun: false,
  });
  expect(fresh.info.capture).not.toBe(original.info.capture);
  expect((await fresh.import()).local.counts.updated).toBe(1);
  const repeat = await f.confirm(fresh.info.capture);
  expect((await repeat.import()).local.counts.unchanged).toBe(1);
});

test.each(process.platform === "win32" ? ["link"] : ["link", "mode"])(
  "an unsafe approvals directory preserves an unapproved live capture (%s)",
  async (kind) => {
    await using f = await fixture();
    const approvals = join(f.stateDirectory, "imports", "sonar-approvals");
    const linked = kind === "link";
    if (linked) {
      await mkdir(dirname(approvals), { recursive: true });
      const target = join(f.root, "other approvals");
      await mkdir(target);
      await symlink(target, approvals, "junction");
    } else {
      await mkdir(approvals, { recursive: true, mode: 0o700 });
      await chmod(approvals, 0o755);
    }
    const paths: string[] = [];
    await expect(
      f.prepare(
        { capture: undefined },
        {
          collect: async () => parseSonarCapture(f.report),
          onCapture: (path) => paths.push(path),
        },
      ),
    ).rejects.toThrow(approvals);
    expect(paths).toHaveLength(1);
    const capture = paths[0]!;
    expect(JSON.parse(await readFile(capture, "utf8"))).toEqual(f.report);
    expect(await readdir(approvals)).toEqual([]);
    if (linked) await rm(approvals);
    else await chmod(approvals, 0o700);
    await expect(f.confirm(capture)).rejects.toThrow(unreviewed);
    const preview = await f.prepare({ capture });
    expect((await f.confirm(preview.info.capture)).local.read).toBe(1);
  },
);

test("only a fresh preview can restore a missing Sonar approval", async () => {
  await using f = await fixture();
  const { capture } = (await f.prepare()).info;
  const approvals = join(f.stateDirectory, "imports", "sonar-approvals");
  const [approval] = await readdir(approvals);
  await rm(join(approvals, approval!));
  await expect(f.confirm(capture)).rejects.toThrow("Review this capture again");
  expect((await f.prepare({ capture })).info.capture).toBe(capture);
  expect((await f.confirm(capture)).local.read).toBe(1);
});

test("identical previews reuse a capture and replay a lost Cloud response after a local update", async () => {
  await using f = await fixture();
  await (await f.prepare()).import();
  f.report.pages[0]!.issues[0]!.message = "Updated evidence";
  await writeFile(f.capture, JSON.stringify(f.report));
  const cloud = await cloudFixture(f.report);
  const deps = {
    ...cloud.deps,
    environment: {
      ...cloud.deps.environment,
      CODEX_SECURITY_STATE_DIR: f.stateDirectory,
    },
  };
  const preview = () => f.prepare({ to: "cloud" }, deps);
  const { capture } = (await preview()).info;
  expect((await preview()).info.capture).toBe(capture);
  const confirm = () => f.confirm(capture, { to: "cloud" }, deps);
  cloud.state.loseResponse = true;
  const interrupted = await (await confirm()).import();
  expect(interrupted.local.counts.updated).toBe(1);
  expect(interrupted.cloudError).toBeDefined();
  expect(cloud.posts).toHaveLength(1);
  const replay = await confirm();
  expect(replay.cloud?.resumed).toBe(true);
  const result = await replay.import();
  expect(result.local.counts.unchanged).toBe(1);
  expect(result.cloud?.verified).toBe(1);
  expect(cloud.posts).toEqual([cloud.posts[0]!, cloud.posts[0]!]);
});
