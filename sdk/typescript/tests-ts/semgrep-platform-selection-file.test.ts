import { expect, mock, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import {
  link,
  mkdir,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import type { ExternalSourceRepository } from "../src/external-findings.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { prepareNormalizedExternalPublication } from "../src/external-findings-publish.js";
import { normalizeSemgrepFindings } from "../src/semgrep-findings.js";
import {
  normalizeSemgrepPlatformFindings,
  selectSemgrepPlatformFindings,
  storedSemgrepCloudEvidence,
} from "../src/semgrep-platform-findings.js";
import { projectedSemgrepSarif } from "./support/semgrep-import-fixtures.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { hostedRepositoryMatches } from "../src/hosted-git-repository.js";

function selectionFixture(remote?: string) {
  return localReportFixture("selected.json", platformSource, { remote });
}

const url = "https://github.com/example/project";
const ref = "refs/heads/release";
const rawFindingKey = "semgrepPlatformFindingJson";
const project = { id: 77, name: "example/project", url };
const platformSource = {
  provider: "semgrep" as const,
  sourceKey: "example/project/release/platform",
};
function selectRow(
  fields: Record<string, unknown>,
  projectUrl = url,
  sources: readonly ExternalSourceRepository[] = [],
) {
  return selectSemgrepPlatformFindings({
    deployment: "example",
    ref,
    findingIds: ["8"],
    sourceRepositories: sources,
    projectResponse: JSON.stringify({
      project: { ...project, url: projectUrl },
    }),
    findingsResponses: JSON.stringify({
      findings: [
        {
          id: 8,
          ref,
          repository: project,
          rule: { name: "example.rule" },
          ...fields,
        },
      ],
    }),
  });
}
function selectedRepository(
  projectUrl: string,
  findingUrl: string,
  sources: readonly ExternalSourceRepository[] = [],
  name = project.name,
) {
  return selectRow(
    { repository: { name, url: findingUrl } },
    projectUrl,
    sources,
  );
}

async function selectedFixture(remote?: string, report = selectRow({})) {
  const fixture = await selectionFixture(remote);
  await fixture.writeJson(report);
  return fixture;
}

function normalizedProject(url: string, id?: string) {
  const selection = selectedRepository(url, url);
  if (id) selection.project.id = id;
  return normalizeSemgrepFindings(
    selection,
    { sourceRepositoryUrl: url },
    "local",
  );
}

test("Semgrep message titles stay intact by default and fall back above 512 Cloud bytes", () => {
  const exact = "é".repeat(256);
  const message = exact + "!";
  expect(
    normalizeSemgrepPlatformFindings(
      selectRow({ rule: { message: exact } }),
      {},
      "cloud",
    ).findings[0]?.evidence.title,
  ).toBe(exact);
  const report = selectRow({ rule: { message } });
  const stored = normalizeSemgrepPlatformFindings(report).findings[0]!;
  const cloud = normalizeSemgrepPlatformFindings(report, {}, "cloud")
    .findings[0]!.evidence;
  expect(stored.evidence.title).toBe(message);
  expect(cloud).toMatchObject({
    title: "Semgrep finding 8",
    description: message,
  });
  expect(storedSemgrepCloudEvidence(stored)).toEqual(cloud);
  const amended = {
    ...stored.evidence,
    title: message + "!",
    description: message + "!",
  };
  expect(
    storedSemgrepCloudEvidence({ ...stored, evidence: amended }),
  ).toBeUndefined();
});

test("an archived display name does not bind a URL-less row to a different checkout", () => {
  const archived = selectRow({
    repository: { id: project.id, name: project.name },
  });
  const other = "https://github.com/another/project";
  const changed = { ...archived, project: { ...archived.project, url: other } };
  expect(() =>
    normalizeSemgrepFindings(changed, { sourceRepositoryUrl: other }, "local"),
  ).toThrow("project and ref");
});

test("contradictory private SCM mappings fail regardless of their order", () => {
  const web = "https://scm.example.test/team/project";
  const refs: ExternalSourceRepository[] = [
    { url: web, platform: "gitlab" },
    { url: web, platform: "github" },
  ];
  for (const alias of [web, web.replace("/team/project", "/Team/Project")]) {
    refs[0] = { url: alias, platform: "gitlab" };
    for (const sources of [refs, [...refs].reverse()])
      expect(() => selectedRepository(web, web, sources)).toThrow(
        "Conflicting SCM",
      );
  }
});

test("an empty saved selection reports the missing native findings", () => {
  const empty = { ...selectedRepository(url, url), findings: [] };
  expect(() =>
    normalizeSemgrepFindings(empty, { sourceRepositoryUrl: url }, "local"),
  ).toThrow("at least one");
});

test("replaying a saved selection requires the original string project ID", async () => {
  const report = selectedRepository(url, url);
  await using fixture = await selectionFixture(url);
  await writeFile(
    fixture.file,
    JSON.stringify(report).replace('"id":"77"', '"id":77.00000000000000000001'),
  );
  await expect(fixture.prepare()).rejects.toThrow("selected project ID");
});

test.each(["release", "refs/heads/topic~1"])(
  "an archived selection replays its literal ref %s",
  async (branch) => {
    const selected = selectRow({});
    const finding = { ...JSON.parse(selected.findings[0]!), ref: branch };
    const prior = {
      ...selected,
      ref: branch,
      findings: [JSON.stringify(finding)],
    };
    await using fixture = await selectionFixture(url);
    await fixture.writeJson(prior);
    const first = await fixture.prepare();
    expect(first.preview.findings[0]?.evidence.branch).toBe(branch);
    expect((await first.import()).counts.created).toBe(1);
  },
);

test("a private GitHub selection keeps its independently declared alias through file and SDK imports", async () => {
  const native = "https://git.example.test:443/Example/Project";
  const declared = "https://git.example.test/example/project.git";
  const refs = [
    {
      url: "git@git.example.test:example/project.git",
      platform: "github" as const,
    },
  ];
  const report = selectedRepository(
    native,
    "https://git.example.test/example/PROJECT",
    refs,
    "EXAMPLE/Project",
  );
  await using fixture = await selectedFixture(
    "https://git.example.test/example/%70roject.git",
    report,
  );
  const sources = { sourceRepositoryUrl: declared, sourceRepositories: refs };
  const file = await fixture.prepare(sources);
  const batch = normalizeSemgrepFindings(report, sources, "local");
  const direct = await fixture.prepareNormalized(batch, sources);
  expect(file.preview.findings[0]?.evidence.details?.repository?.url).toBe(
    native,
  );
  expect(direct.preview.findings).toEqual(file.preview.findings);
});

test.each([
  ["github.com.", "https://github.com.:443/Example/Project", true],
  ["github.com", "https://a@b@github.com/example/project", false],
  ["github.com", "https://a%40b@github.com/example/project", true],
  ["github.com", "https://reader%0A@github.com/example/project", false],
  ["github.com", "https://a:b%0a@github.com/example/project", false],
  ["github.com", "https://a%00b@github.com/example/project", false],
  ["github.com", "https://a:b%00c@github.com/example/project", true],
  ["git.example.test", "https://git.example.test/example/project.git", false],
  ["git.example.test", "ssh://git@git.example.test/example/project", false],
  ["git.example.test", "ssh://git@git.example.test:443/example/project", false],
  ["git.example.test", "deploy@git.example.test:example/project", false],
  ["github.com", "ssh://deploy@ssh.github.com:443/example/project.git", false],
  ["github.com", "ssh://git@ssh.github.com:443/example/project.git", true],
  ["gitlab.com", "ssh://git@altssh.gitlab.com:443/example/project.git", true],
  [
    "bitbucket.org",
    "ssh://git@altssh.bitbucket.org:443/example/project.git",
    true,
  ],
] as const)(
  "matching the Git transport for %s with %s yields %p",
  (host, remote, matches) => {
    expect(
      hostedRepositoryMatches(
        { url: `https://${host}/example/project` },
        remote,
      ),
    ).toBe(matches);
  },
);

test.each([
  "HTTPS://github.com/example/project",
  "HTTPS::https://github.com/example/project",
  url,
])(
  "mixed-case Git helper identity for %s follows the checkout's actual executable lookup",
  async (remote) => {
    await using fixture = await selectedFixture(remote);
    if (remote === url)
      Object.assign(fixture.environment, {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "remote.origin.vcs",
        GIT_CONFIG_VALUE_0: "HTTPS",
      });
    const gitCore = join(fixture.root, "git-core");
    await mkdir(gitCore);
    Object.assign(fixture.environment, {
      [process.platform === "win32" ? "Git_Exec_Path" : "GIT_EXEC_PATH"]:
        gitCore,
    });
    const suffix = process.platform === "win32" ? ".exe" : "";
    const lower = join(gitCore, "git-remote-https" + suffix);
    const upper = join(gitCore, "git-remote-HTTPS" + suffix);
    await writeFile(lower, "#!/bin/sh\nexit 1\n", { mode: 0o700 });
    if (!(await stat(upper).catch(() => undefined))) {
      await writeFile(upper, "#!/bin/sh\nexit 1\n", { mode: 0o700 });
      await expect(fixture.prepare()).rejects.toThrow("configured remote");
      await unlink(upper);
      await link(lower, upper);
    }
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  },
);

test.skipIf(process.platform === "win32")(
  "mixed-case Git helper lookup follows POSIX symlinks and exec-path entries",
  async () => {
    await using fixture = await selectedFixture(
      "HTTPS://github.com/example/project",
    );
    const core = join(fixture.root, "git-core");
    await mkdir(core);
    await writeFile(join(core, "git-remote-https"), "#!/bin/sh\nexit 1\n", {
      mode: 0o700,
    });
    if (!(await stat(join(core, "git-remote-HTTPS")).catch(() => undefined)))
      await link(
        join(core, "git-remote-https"),
        join(core, "git-remote-HTTPS"),
      );
    Object.assign(fixture.environment, {
      GIT_EXEC_PATH: join(fixture.root, "missing") + ":" + core,
    });
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
    const deep = join(fixture.root, "actual", "deep");
    await mkdir(deep, { recursive: true });
    const alias = join(fixture.root, "lexical");
    await symlink(deep, alias);
    Object.assign(fixture.environment, {
      GIT_EXEC_PATH: alias + "/../git-core",
    });
    // The helpers under the lexically shortened path are not on this Git search path.
    const bin = join(fixture.root, "bin");
    await mkdir(bin);
    const git = execFileSync("sh", ["-c", "command -v git"], {
      env: fixture.environment,
      encoding: "utf8",
    }).trim();
    await symlink(git, join(bin, "git"));
    Object.assign(fixture.environment, { PATH: bin });
    await expect(fixture.prepare()).rejects.toThrow("configured remote");
    const subdir = join(fixture.repository, "nested");
    await mkdir(subdir);
    Object.assign(fixture.environment, { GIT_EXEC_PATH: "../git-core" });
    const prepareNested = () =>
      prepareLocalExternalImport(
        fixture.file,
        { ...platformSource, repository: subdir },
        { environment: fixture.environment },
      );
    expect((await prepareNested()).preview.findings).toHaveLength(1);
    // If the root-relative location is missing, Git still searches the exec path inherited from -C.
    await symlink(core, join(subdir, "relative-helpers"));
    Object.assign(fixture.environment, { GIT_EXEC_PATH: "relative-helpers" });
    expect((await prepareNested()).preview.findings).toHaveLength(1);
  },
);

test("a literal branch default and a named backup have independent transports", async () => {
  await using fixture = await selectedFixture(url + "-backup");
  fixture.git("symbolic-ref", "HEAD", "refs/heads/active");
  fixture.git("config", "branch.inactive.remote", url);
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  fixture.git("config", "branch.active.remote", url);
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  fixture.git("config", "remote.origin.vcs", "custom");
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  fixture.git("config", "branch.active.remote", "origin");
  fixture.git("remote", "set-url", "origin", url);
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
});

test("Git resolves an effective named fetch URL after an empty config value", async () => {
  await using fixture = await selectedFixture();
  fixture.git("config", "--add", "remote.origin.url", "");
  fixture.git("config", "--add", "remote.origin.url", url);
  const effective = fixture
    .git("ls-remote", "--get-url", "--", "origin")
    .toString()
    .trim();
  const dir = join(fixture.repository, ".git", "remotes");
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "origin"), "URL: " + url + "-legacy\n");
  if (effective === url)
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  else
    await expect(fixture.prepare()).rejects.toThrow(
      "Configure a named Git fetch URL",
    );
});

test.each(["remotes", "branches"])(
  "legacy .git/%s entries require a named fetch URL",
  async (kind) => {
    await using fixture = await selectedFixture();
    const dir = join(fixture.repository, ".git", kind);
    await mkdir(dir, { recursive: true });
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
    await writeFile(
      join(dir, "origin"),
      kind === "remotes" ? `URL: ${url}\n` : url,
    );
    await expect(fixture.prepare()).rejects.toThrow(
      "Configure a named Git fetch URL",
    );
    fixture.git("remote", "add", "scanner-origin", url);
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
    fixture.git("remote", "set-url", "scanner-origin", url + "-other");
    await expect(fixture.prepare()).rejects.toThrow(
      "does not match a configured remote",
    );
  },
);

test.skipIf(process.platform === "win32")(
  "legacy remote links and FIFOs require a named fetch URL",
  async () => {
    await using fixture = await selectedFixture();
    const dir = join(fixture.repository, ".git", "remotes");
    const empty = join(fixture.root, "empty");
    const fifo = join(fixture.root, "fifo");
    const origin = join(dir, "origin");
    const expectNamedUrl = () =>
      expect(fixture.prepare()).rejects.toThrow(
        "Configure a named Git fetch URL",
      );
    await mkdir(empty);
    await symlink(empty, dir);
    await expectNamedUrl();
    await unlink(dir);
    await mkdir(dir);
    execFileSync("mkfifo", [fifo, origin]);
    await expectNamedUrl();
    fixture.git("config", "--add", "remote.origin.url", url);
    fixture.git("config", "--add", "remote.origin.url", "");
    await expectNamedUrl();
    for (const target of [fixture.file, fifo]) {
      await unlink(origin);
      await symlink(target, origin);
      await expectNamedUrl();
    }
    fixture.git("remote", "add", "scanner-origin", url);
    expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  },
);

test.each([
  ["127.0.0.1", "127.0.0.1", true],
  ["127.0.0.1", "0177.1.", false],
  ["127.0.0.1", "127%2e1", false],
  ["[::1]", "[::1]", true],
  ["[::ffff:7f00:1]", "[::ffff:127.0.0.1]", false],
] as const)(
  "compares Git request authority %s with %s",
  (host, fetchHost, matches) => {
    expect(
      hostedRepositoryMatches(
        { url: `https://${host}/org/project` },
        `https://${fetchHost}/org/project`,
      ),
    ).toBe(matches);
  },
);

test("a helper-only remote cannot prove a source or override a named fetch URL", async () => {
  await using fixture = await selectedFixture();
  Object.assign(fixture.environment, {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "remote.backup.vcs",
    GIT_CONFIG_VALUE_0: "example",
    GIT_TRACE: "1",
    GIT_TRACE_PERFORMANCE: "1",
  });
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  fixture.git("remote", "add", "origin", url);
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
});

test("a selection checks every caller-supplied source before saving API findings", () => {
  const foreign = { url: "https://github.com/example/other" };
  const refs = [{ url }, foreign];
  expect(() => selectedRepository(url, url, refs)).toThrow(
    "reader's source repository",
  );
  expect(() =>
    normalizeSemgrepFindings(
      selectedRepository(url, url),
      { sourceRepositoryUrl: url, sourceRepositories: refs },
      "local",
    ),
  ).toThrow("reader's source repository");
});

test("a valid reader hint cannot hide a URL object with the same JSON spelling", async () => {
  await using fixture = await selectedFixture(url);
  await expect(
    fixture.prepare({
      sourceRepositories: [
        { url },
        // @ts-expect-error JavaScript callers can supply a URL instead of its string.
        { url: new URL(url) },
      ],
    }),
  ).rejects.toThrow();
});

test("each named Git remote contributes only its active fetch URL", async () => {
  await using fixture = await selectedFixture(
    "https://github.com/example/other",
  );
  fixture.git(
    "config",
    "--file",
    join(fixture.repository, ".git", "config"),
    "--add",
    "remote.origin.url",
    url,
  );
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  fixture.git("remote", "add", "second", url);
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
});

test("push-only backups use the effective fetch rewrite, never the push URL", async () => {
  await using fixture = await selectedFixture("./mirror");
  fixture.git("config", "remote.backup.pushurl", url + "-push");
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
  fixture.git("config", `url.${url}-other.insteadOf`, "backup");
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  fixture.git("config", "--unset", `url.${url}-other.insteadOf`);
  fixture.git("config", `url.${url}.insteadOf`, "backup");
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
});

test("a serialized Platform URL keeps its spelling while Git fetch uses literal path bytes", async () => {
  const raw = "https://git.example.test/org/repo{one}";
  const encoded = "https://git.example.test/org/repo%7Bone%7D";
  await using fixture = await selectionFixture(raw);
  await fixture.writeJson(selectedRepository(raw, encoded, [{ url: raw }]));
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  fixture.git("remote", "set-url", "origin", encoded);
  const prepared = await fixture.prepare();
  expect(prepared.preview.findings[0]?.evidence.details?.repository?.url).toBe(
    raw,
  );
  expect(
    (await fixture.prepareNormalized(prepared.preview)).preview.findings,
  ).toHaveLength(1);
});

test("private GitLab SSH uses the DNS host literally passed to OpenSSH", () => {
  const hint = {
    url: "https://xn--bcher-kva.example/group/project",
    platform: "gitlab",
  };
  expect(
    hostedRepositoryMatches(
      hint,
      "git@xn--bcher-kva.example:group/project.git",
    ),
  ).toBe(true);
  expect(
    hostedRepositoryMatches(hint, "git@bücher.example:group/project.git"),
  ).toBe(false);
});

test("an explicit Git helper uses the checkout's literal request path", () => {
  const web = "https://git.example.test/group/repo%7Bone%7D";
  const typed = (path: string) => [
    {
      url: "https::https://git.example.test/group/" + path,
      platform: "gitlab" as const,
    },
  ];
  expect(
    selectedRepository(web, web, typed("repo%7Bone%7D.git")).findings,
  ).toHaveLength(1);
  expect(() => selectedRepository(web, web, typed("repo{one}.git"))).toThrow(
    "source repository",
  );
});

test("the GitLab clone suffix requires a trusted reader, including explicit Git helpers", async () => {
  const checkout = "http::HTTPS://git.example.test/group/project.git";
  const web = "https://git.example.test/group/project";
  const clone = web + ".git";
  const source = { url: checkout, platform: "gitlab" as const };
  const sources = { sourceRepositories: [source] };
  await using fixture = await selectedFixture(
    checkout,
    selectedRepository(web, clone, [source]),
  );
  const file = await fixture.prepare(sources);
  const direct = await fixture.prepareNormalized(file.preview, sources);
  expect(direct.preview.findings).toHaveLength(1);
  for (const sourceRepositories of [[], [{ ...source, url: web + "-other" }]]) {
    await expect(fixture.prepare({ sourceRepositories })).rejects.toThrow(
      /repository|project/,
    );
  }
});

test("raw UTF-8 and percent-encoded HTTP paths identify the same project", () => {
  const report = selectedRepository(
    "https://git.example.test/example/café",
    "https://git.example.test/example/caf%c3%a9",
  );
  expect(report.findings).toHaveLength(1);
});

test("SAST selection, saved files and retained evidence reject other Semgrep products", async () => {
  await using fixture = await selectionFixture(url);
  const valid = selectRow({});
  const report = normalizeSemgrepFindings(
    valid,
    { sourceRepositoryUrl: url },
    "local",
  );
  for (const fields of [
    { ai_impact: "Synthetic impact" },
    { epss_score: { score: 0 } },
    { fix_recommendations: [] },
    { found_dependency: {} },
    { is_malicious: false },
    { reachability: "reachable" },
    { reachable_condition: "imported" },
    { usage: {} },
    { vulnerability_identifier: "CVE-2099-0001" },
    { issue_type: "ai_sast" },
    { product: "sca" },
  ]) {
    expect(() => selectRow(fields)).toThrow("SAST");
  }
  const row = JSON.stringify({
    ...JSON.parse(valid.findings[0]!),
    is_malicious: false,
  });
  await fixture.writeJson({ ...valid, findings: [row] });
  await expect(fixture.prepare()).rejects.toThrow("SAST");
  report.findings[0]!.evidence.source_data![rawFindingKey] = row;
  await expect(fixture.prepareNormalized(report)).rejects.toThrow("SAST");
});

test("publication rejects a caller-edited title beyond the byte limit", async () => {
  const oversized = normalizedProject(url);
  const options = { ...platformSource, repository: project.name };
  const fetch = mock(async () => {
    throw new Error("Unexpected Cloud request");
  });
  oversized.findings[0]!.evidence.title = "é".repeat(256) + "!";
  await expect(
    prepareNormalizedExternalPublication(oversized, options, { fetch }),
  ).rejects.toThrow(/title.*512/);
  expect(fetch).not.toHaveBeenCalled();
});

test("an SDK caller can choose an opaque ID but must retain a valid native occurrence and scope", async () => {
  await using fixture = await selectionFixture(url);
  const batch = normalizedProject(url);
  const row = batch.findings[0]!;
  const data = row.evidence.source_data!;
  const id = row.source_finding_id;
  const prepare = () => fixture.prepareNormalized(batch);
  row.source_finding_id = "semgrep-platform:" + "0".repeat(64);
  await expect(prepare()).rejects.toThrow(
    "does not match its native occurrence",
  );
  row.source_finding_id = "chosen-id";
  expect((await prepare()).preview.findings[0]!.source_finding_id).toBe(
    "chosen-id",
  );
  row.evidence.details!.repository!.url = url + "-fork";
  await expect(prepare()).rejects.toThrow(
    "original Semgrep repository and ref",
  );
  row.evidence.details!.repository!.url = url;
  const original = data[rawFindingKey] as string;
  const raw = JSON.parse(original);
  data[rawFindingKey] = JSON.stringify({ ...raw, id: "invalid" });
  await expect(prepare()).rejects.toThrow("Semgrep Platform ID");
  data[rawFindingKey] = original;
  data["finding"] = { ...raw, ref: "refs/heads/other" };
  await expect(prepare()).rejects.toThrow("representations disagree");
  delete data["finding"];
  delete data["deployment"];
  await expect(prepare()).rejects.toThrow("Semgrep deployment");
  row.source_finding_id = id;
  row.evidence.source_data = raw;
  await expect(prepare()).rejects.toThrow(/Unsupported Semgrep finding format/);
  delete row.evidence.source_data;
  await expect(prepare()).rejects.toThrow(
    /Missing the original Semgrep finding evidence/,
  );
});

test("a retagged native row in an unmarked batch still requires the Semgrep provider", async () => {
  await using fixture = await localReportFixture(
    "input.json",
    { ...platformSource, provider: "wiz" },
    { remote: url },
  );
  const row = normalizedProject(url).findings[0]!;
  row.source_finding_id = "ticket-1";
  const input = { read: 1, findings: [row], excluded: [] };
  const data = row.evidence.source_data!;
  await expect(fixture.prepareNormalized(input)).rejects.toThrow(
    "semgrep provider",
  );
  data["format"] = "ticketing/v1";
  await expect(fixture.prepareNormalized(input)).rejects.toThrow(
    "Unsupported Semgrep finding format",
  );
  delete data[rawFindingKey];
  expect((await fixture.prepareNormalized(input)).preview.findings).toEqual([
    row,
  ]);
});

test("every selected native project must have an independent reference when supplied", async () => {
  const secondUrl = "https://github.com/example/other";
  const rows = [
    ...normalizedProject(url).findings,
    ...normalizedProject(secondUrl, "78").findings,
  ];
  await using fixture = await selectionFixture();
  await expect(mixedPreview(fixture, rows, url)).rejects.toThrow(
    "reader's source repository",
  );
  expect(await mixedPreview(fixture, rows, url, secondUrl)).toHaveLength(2);
});

const rowWithRepository = (id: string, url: string) => ({
  source_finding_id: id,
  evidence: {
    title: "Projected finding",
    severity: "low" as const,
    details: { kind: "sast" as const, repository: { url } },
  },
});

test("ordinary and Platform findings retain a shared GitHub Enterprise reader hint", async () => {
  const native = "https://git.example.test/Example/Project";
  const other = rowWithRepository("ordinary", native.toLowerCase());
  const rows = [other, ...normalizedProject(native).findings];
  const source = { url: native, platform: "github" as const };
  await using fixture = await selectionFixture(native);
  expect(await mixedPreview(fixture, rows, source)).toHaveLength(2);
  other.evidence.details.repository.url += "-other";
  await expect(mixedPreview(fixture, rows, source)).rejects.toThrow(
    "configured remote",
  );
});

test("ordinary rows require their own checkout match even with a shared Platform URL", async () => {
  const web = "https://gitlab.com/example/project";
  const native = web + ".git";
  await using fixture = await selectionFixture(
    "ssh://git@altssh.gitlab.com:443/example/project.git",
  );
  const hosted = normalizedProject(native).findings[0]!;
  hosted.evidence.details!.repository!.url = web;
  const ordinary = structuredClone(hosted);
  ordinary.source_finding_id = "ordinary";
  delete ordinary.evidence.source_data;
  const rows = [hosted, ordinary];
  expect(await mixedPreview(fixture, [hosted])).toHaveLength(1);
  await expect(mixedPreview(fixture, rows)).rejects.toThrow(
    "configured remote",
  );
  delete ordinary.evidence.details!.repository;
  await expect(mixedPreview(fixture, rows, web)).rejects.toThrow(
    "configured remote",
  );
  fixture.git("remote", "add", "web", web);
  expect(await mixedPreview(fixture, rows, web)).toHaveLength(2);
});

async function mixedPreview(
  fixture: Awaited<ReturnType<typeof selectionFixture>>,
  findings: ReturnType<typeof normalizedProject>["findings"],
  ...sources: (string | ExternalSourceRepository)[]
) {
  const sourceRepositories = sources.map((source) =>
    typeof source === "string" ? { url: source } : source,
  );
  const result = await fixture.prepareNormalized(
    { read: findings.length, findings, excluded: [] },
    { sourceRepositories },
  );
  return result.preview.findings;
}

const blackDuckId = "blackduck-bom:" + "a".repeat(64);
const projectedBlackDuck = (url: string) => ({
  source_finding_id: blackDuckId,
  evidence: {
    title: "Projected finding",
    severity: "low" as const,
    source_data: { sourceRepositoryUrl: url },
  },
});

test("a projected Black Duck row and a hosted Platform row validate their own reader references", async () => {
  const native = "https://gitlab.com/example/project";
  const ssh = "ssh://git@altssh.gitlab.com:443/example/project.git";
  const projected = "https://git.example.test/example/analysis";
  const { findings } = normalizedProject(native);
  findings.push(projectedBlackDuck(projected));
  await using fixture = await selectionFixture(ssh);
  const prepare = (reference: string) =>
    mixedPreview(fixture, findings, ssh, reference);
  await expect(prepare(projected)).rejects.toThrow("configured remote");
  fixture.git("remote", "add", "projected", projected);
  expect(await prepare(projected)).toHaveLength(2);
  for (const wrong of [
    projected + "-other",
    "deploy@gitlab.com:example/project.git",
  ])
    await expect(prepare(wrong)).rejects.toThrow("Reader repository");
  fixture.git("remote", "remove", "origin");
  await expect(prepare(projected)).rejects.toThrow("configured remote");
});

test("a selected project preserves an ordinary row's shared SARIF provenance", async () => {
  const native = "https://git.example.test/team/Project";
  const projected = native.toLowerCase();
  const hosted = normalizedProject(native).findings;
  const ordinary = projectedSemgrepSarif(native, projected);
  await using fixture = await selectionFixture(projected);
  fixture.git("remote", "add", "platform", "https::" + native);
  const prepare = (findings: typeof hosted, url: string) =>
    mixedPreview(fixture, findings, url);
  const reference = native.replace("git.example.test", "GIT.EXAMPLE.TEST");
  expect(await prepare(hosted, reference)).toHaveLength(1);
  await expect(prepare([...hosted, ordinary], reference)).rejects.toThrow(
    "configured remote",
  );
  fixture.git("remote", "set-url", "platform", native);
  expect(await prepare([...hosted, ordinary], native)).toHaveLength(2);
});

test("mixed Semgrep imports preserve each reader's SSH alias semantics", async () => {
  const { findings } = normalizedProject(url);
  const ordinary = projectedSemgrepSarif(url);
  const alias = "ssh://git@github.com/ex%61mple/project";
  await using fixture = await selectionFixture(url);
  const combined = [...findings, ordinary];
  expect(await mixedPreview(fixture, combined, url)).toHaveLength(2);
  expect(await mixedPreview(fixture, combined, url, alias)).toHaveLength(2);
  await expect(mixedPreview(fixture, [ordinary], url, alias)).rejects.toThrow(
    "configured remote",
  );
  delete ordinary.evidence.details!.repository;
  await expect(mixedPreview(fixture, combined, alias)).rejects.toThrow(
    "configured remote",
  );
  expect(await mixedPreview(fixture, combined, url, alias)).toHaveLength(2);
  fixture.git("remote", "add", "encoded", alias);
  expect(await mixedPreview(fixture, combined, alias)).toHaveLength(2);
});

test("projected SARIF provenance keeps literal SSH fetch paths", async () => {
  const source = "https://git.example.test/team/repo";
  const other = "ssh://git@git.example.test/team/repo?other";
  const ordinary = projectedSemgrepSarif(source);
  delete ordinary.evidence.details!.repository;
  await using fixture = await selectionFixture(url);
  fixture.git("remote", "add", "other", other);
  const rows = [...normalizedProject(url).findings, ordinary];
  await expect(mixedPreview(fixture, rows, url, other)).rejects.toThrow(
    "supply the projected Semgrep SARIF repository",
  );
});

test("a hosted alias stays separate from a different SARIF fetch path in a mixed projection", async () => {
  const encoded = "https://github.com/ex%61mple/project";
  const ssh = "ssh://git@github.com/ex%61mple/project";
  const projected = "https://git.example.test/team/other";
  await using fixture = await selectionFixture(ssh);
  fixture.git("remote", "add", "projected", projected);
  const rows = [
    ...normalizedProject(url).findings,
    projectedSemgrepSarif(encoded),
    projectedBlackDuck(projected),
  ];
  expect(
    await mixedPreview(fixture, rows, ssh, encoded, projected),
  ).toHaveLength(3);
});

test("a shared reader reference still checks the projected SSH account", async () => {
  const rows = [
    ...normalizedProject(url).findings,
    projectedSemgrepSarif(url),
    rowWithRepository(blackDuckId, "deploy@github.com:example/project"),
    {
      source_finding_id: "ordinary",
      evidence: { title: "Example", severity: "low" as const },
    },
  ];
  await using fixture = await selectionFixture();
  await expect(
    mixedPreview(fixture, rows, "ssh://git@github.com/ex%61mple/project"),
  ).rejects.toThrow("Reader repository");
});

test("a redundant Platform alias retains a projected row's checkout account", async () => {
  const git = "ssh://git@github.com/example/project";
  const deploy = "deploy@github.com:example/project";
  const rows = [
    ...normalizedProject(url).findings,
    rowWithRepository("ordinary", url),
    rowWithRepository("ssh", git),
    rowWithRepository(blackDuckId, deploy),
  ];
  await using fixture = await selectionFixture(deploy);
  fixture.git(
    "remote",
    "add",
    "encoded",
    "https://github.com/ex%61mple/project",
  );
  await expect(
    mixedPreview(fixture, rows, url, "ssh://git@github.com/ex%61mple/project"),
  ).rejects.toThrow("configured remote");
});

test("shared Platform aliases preserve the ordinary Black Duck SSH account check", async () => {
  const native = "https://github.com/example/project";
  const { findings } = normalizedProject(native);
  const projected = projectedBlackDuck(native);
  await using fixture = await selectionFixture(native);
  const git = "git@github.com:example/project.git";
  const deploy = "deploy@github.com:example/project.git";
  const prepare = (rows: typeof findings, urls: string[]) =>
    mixedPreview(fixture, rows, ...urls);
  await expect(prepare([projected], [git, deploy])).rejects.toThrow(
    "Reader repository",
  );
  expect(await prepare([...findings, projected], [git])).toHaveLength(2);
  await expect(
    prepare([...findings, projected], [git, deploy]),
  ).rejects.toThrow("Reader repository");
  Object.assign(projected.evidence.source_data, {
    runContext: {
      versionControlProvenance: [git, deploy].map((repositoryUri) => ({
        repositoryUri,
      })),
    },
  });
  await expect(
    prepare([...findings, projected], [git, deploy]),
  ).rejects.toThrow("Reader repository");
});

test("only the hosted reader needs to recognize GitLab's alternate SSH address", async () => {
  const web = "https://gitlab.com/example/project";
  const ssh = "ssh://git@altssh.gitlab.com:443/example/project.git";
  const hosted = normalizedProject(web).findings;
  await using fixture = await selectionFixture(web);
  for (const row of [projectedBlackDuck(web), projectedSemgrepSarif(web)]) {
    expect(
      await mixedPreview(fixture, [...hosted, row], ssh, web),
    ).toHaveLength(2);
  }
});

test("a projected SARIF repository cannot be replaced by another row's matching HTTPS reference", async () => {
  const a = "https://git.example.test/team/a";
  const b = "https://git.example.test/team/b";
  const ordinary = projectedSemgrepSarif(b);
  delete ordinary.evidence.details!.repository;
  const rows = [...normalizedProject(a).findings, ordinary];
  await using fixture = await selectionFixture(a);
  await expect(mixedPreview(fixture, rows, a)).rejects.toThrow(
    /repository|remote/i,
  );
  await expect(mixedPreview(fixture, rows, a, b)).rejects.toThrow(
    /repository|remote/i,
  );
  await expect(mixedPreview(fixture, rows)).rejects.toThrow(
    "configured remote",
  );
  fixture.git("remote", "add", "sarif", b);
  expect(await mixedPreview(fixture, rows)).toHaveLength(2);
  await expect(mixedPreview(fixture, rows, a)).rejects.toThrow(
    /repository|remote/i,
  );
  expect(await mixedPreview(fixture, rows, a, b)).toHaveLength(2);
});
