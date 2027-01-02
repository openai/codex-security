import { expect, spyOn, test } from "bun:test";
import {
  affectedByFrozenVersion,
  affectedByOsvEntry,
  groupOsvAliases,
  sinkCatalogSchema,
  frozenDependencyAdvisorySchema,
  lookupDependencyAdvisory,
  lookupPackageAdvisories,
  versionInRange,
} from "../src/validation/advisory.js";
import { issueScopes } from "../src/validation/analyzers/repository/scopes.js";
import {
  affectedSinkVersion,
  effectiveSinks,
  resolveSink,
} from "../src/validation/analyzers/stacks/sinks.js";
import {
  matchesPackage,
  packageKey,
  parseDependencyPackage,
} from "../src/validation/package.js";
import { versionTools } from "../src/validation/version-tools.js";

const cve = "CVE-2099-0001";
const id = "SAMPLE-1";
const record = {
  id,
  aliases: [cve],
  summary: "Sample advisory",
  modified: "2020-03-12T00:00:00Z",
  details:
    "First case.\n\nA separate condition must also hold.\n\nAffected functions: `Codec.decode`.",
  affected: [
    {
      package: { ecosystem: "npm", name: "sample-codec" },
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "0" }, { fixed: "1.2.0" }],
        },
        {
          type: "SEMVER",
          events: [{ introduced: "2.0.0" }, { last_affected: "2.0.1" }],
        },
      ],
    },
  ],
};

test("late OSV bridges preserve group order and the latest record per ID", () => {
  const first = { id: "Z", aliases: ["Y"] };
  const other = { id: "M" };
  const second = { id: "A", aliases: ["B"] };
  const bridge = { id: "C", aliases: ["B", "Y", "B"] };
  const revised = { id: "Z", summary: "Revision" };
  expect(groupOsvAliases([first, other, second, bridge, revised])).toEqual([
    { ids: ["A", "B", "C", "Y", "Z"], advisories: [second, bridge, revised] },
    { ids: ["M"], advisories: [other] },
  ]);
});

test("CVE aliases freeze the original advisory text and disjoint version events", async () => {
  const fetcher = async (url: string) =>
    url.endsWith(cve)
      ? Response.json(
          {
            code: 5,
            message: `Vulnerability not found, but the following aliases were: ${id} unrelated`,
          },
          { status: 404 },
        )
      : Response.json(
          url.endsWith(id)
            ? record
            : { ...record, id: "unrelated", aliases: [] },
        );
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    fetcher,
  );
  expect(advisories).toHaveLength(1);
  expect(advisories[0]).toMatchObject({
    id,
    body: record.details,
    modified: record.modified,
    affected: record.affected,
  });
  expect(advisories[0]).not.toHaveProperty("vulnerableFunctions");
  const catalog = (detail: unknown) =>
    sinkCatalogSchema.parse({
      format: "codex-security.sinks/v2",
      cve,
      advisoryDetails: [detail],
    });
  expect(effectiveSinks(catalog(advisories[0]))).toEqual([]);

  // Frozen v2 digests from freezeAdvisory at 702ec834, before #2927.
  const { details: body, ...metadata } = record;
  const detail = {
    ...metadata,
    body,
    url: "https://osv.dev/vulnerability/SAMPLE-1",
  };
  const legacy = { ...detail, vulnerableFunctions: ["decode"] };
  const plainHash =
    "95785dc65e1b529f215fe84aa5cfe13f74fdf25376693c7161214e450d19c760";
  const hintHash =
    "3f2d2a820cbe3d61a8deacae2e90a7c8439b7d7c68fb984ab3e5ec933e0e30db";
  expect(catalog({ ...detail, sha256: plainHash }).advisoryDetails).toEqual([
    detail,
  ]);
  expect(catalog({ ...legacy, sha256: hintHash }).advisoryDetails).toEqual([
    detail,
  ]);
  expect(() => catalog(legacy)).toThrow();
  expect(() => catalog({ ...legacy, sha256: plainHash })).toThrow(
    /SHA-256 mismatch/,
  );
});

test("blocked OSV falls back to published GitHub records for this CVE and keeps their ranges", async () => {
  const ghsa = "GHSA-aaaa-bbbb-cccc";
  const pip = (name: string, range: string) => ({
    package: { ecosystem: "pip", name },
    vulnerable_version_range: range,
  });
  const github = {
    ghsa_id: ghsa,
    cve_id: cve,
    identifiers: [
      { type: "GHSA", value: ghsa },
      { type: "CVE", value: cve },
    ],
    html_url: `https://github.com/advisories/${ghsa}`,
    summary: record.summary,
    description: record.details,
    withdrawn_at: null,
    vulnerabilities: [
      {
        ...pip("Sample_Codec", "= 1.2.0"),
        first_patched_version: "1.3.0",
        vulnerable_functions: [],
      },
      pip("build", ">= 1.0, = 1.2.0+cpu"),
      pip("other", "before the patch"),
      pip("app", "< 4.1.3.post1"),
    ],
  };
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async (url, init) => {
      if (url === `https://api.osv.dev/v1/vulns/${cve}`)
        return new Response(null, { status: 403 });
      const endpoint = new URL(url);
      expect(endpoint.origin + endpoint.pathname).toBe(
        "https://api.github.com/advisories",
      );
      expect(endpoint.searchParams.get("cve_id")).toBe(cve);
      expect(init).toMatchObject({ redirect: "error", credentials: "omit" });
      return Response.json([
        { ...github, cve_id: "CVE-2099-0002", identifiers: [] },
        { ...github, withdrawn_at: "2099-05-01T00:00:00Z" },
        github,
      ]);
    },
  );
  expect(advisories).toHaveLength(1);
  const frozen = frozenDependencyAdvisorySchema.parse(advisories[0]);
  expect(frozen).toMatchObject({
    id: ghsa,
    body: github.description,
    source: { type: "github_global_advisory" },
    lookupErrors: [{ message: expect.stringContaining("403") }],
  });
  const tool = versionTools.find((t) => t.name === "is-version-affected")!;
  const check = (version: string, pkg = "PyPI:sample-codec") =>
    tool.run({ package: pkg, version }, [frozen]);
  expect(check("1.2.0")).toMatchObject({
    affected: true,
    advisories: [{ id: ghsa, vulnerableVersionRange: "= 1.2.0" }],
  });
  expect(check("1.3.0")).toMatchObject({ affected: false });
  expect(check("1.2.0", "PyPI:other")).toMatchObject({ affected: null });
  expect(check("1.2")).toMatchObject({ affected: true });
  expect(check("1.2+local")).toMatchObject({ affected: true });
  expect(check("1.2.1")).toMatchObject({ affected: false });
  expect(check("1.2+CPU", "PyPI:build")).toMatchObject({ affected: true });
  expect(check("1.2", "PyPI:build")).toMatchObject({ affected: false });
  expect(check("4.1.3rc1", "PyPI:app")).toMatchObject({ affected: true });
  expect(check("4.1.3.post1", "PyPI:app")).toMatchObject({ affected: false });
});

test.each(["not found", "unreachable"])(
  "tries GitHub when the OSV record is %s",
  async (failure) => {
    const attempts: string[] = [];
    await expect(
      lookupDependencyAdvisory(cve, undefined, async (url) => {
        attempts.push(new URL(url).hostname);
        if (failure === "unreachable") throw new Error("connection refused");
        return url.endsWith("/" + cve)
          ? Response.json({ code: 5, message: "Not found" }, { status: 404 })
          : Response.json([]);
      }),
    ).rejects.toThrow(
      failure === "unreachable"
        ? "connection refused"
        : "No active public advisory",
    );
    expect(attempts).toEqual(["api.osv.dev", "api.github.com"]);
  },
);

test("cancellation stops lookup before fallback", async () => {
  const controller = new AbortController();
  const attempts: string[] = [];
  await expect(
    lookupDependencyAdvisory(cve, controller.signal, async (url) => {
      attempts.push(new URL(url).hostname);
      controller.abort(new Error("cancel lookup"));
      throw controller.signal.reason;
    }),
  ).rejects.toThrow("cancel lookup");
  expect(attempts).toEqual(["api.osv.dev"]);
});

test("an advisory binds each affected operation and version range to its own package", async () => {
  const entry = (name: string, version: string) => ({
    package: { ecosystem: "crates.io", name },
    versions: [version],
    ecosystem_specific: { affects: { functions: ["decode"] } },
  });
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async () =>
      Response.json({
        id: cve,
        details: "Vulnerable function: `other`",
        affected: [entry("one", "1.0.0"), entry("two", "2.0.0")],
      }),
  );
  const catalog = {
    format: "codex-security.sinks/v2" as const,
    cve,
    advisoryDetails: advisories,
  };
  const sinks = effectiveSinks(catalog);
  expect(
    sinks.map((s) => [
      s.definition.package,
      s.definition.function,
      affectedSinkVersion(s, "1.0.0", catalog),
    ]),
  ).toEqual([
    ["one", "decode", true],
    ["two", "decode", false],
  ]);
  expect(new Set(sinks.map((s) => s.definition.id)).size).toBe(2);
});

test("package matching uses a known ecosystem from either side and preserves unqualified spelling", () => {
  const python = { name: "Sample.._Codec", ecosystem: "PyPI" };
  const bare = { name: "sample-codec" };
  expect(matchesPackage(python, bare)).toBe(true);
  expect(matchesPackage(bare, python)).toBe(true);
  expect(matchesPackage({ ...bare, ecosystem: "npm" }, python)).toBe(false);
  expect(matchesPackage({ ...python, ecosystem: "npm" }, bare)).toBe(false);
  expect(matchesPackage({ name: python.name }, bare)).toBe(false);
  expect(matchesPackage(bare, { ...bare, ecosystem: "npm" })).toBe(true);
  expect(matchesPackage(python, { ...python, ecosystem: "npm" })).toBe(false);
});

test("crates.io packages match across case, hyphens and underscores", () => {
  const crate = { name: "Sample_codec", ecosystem: "crates.io" };
  const alias = { ...crate, name: "sample-codec" };
  expect(matchesPackage(crate, alias)).toBe(true);
  expect(matchesPackage(alias, crate)).toBe(true);
  expect(matchesPackage(crate, { ...crate, name: "samplecodec" })).toBe(false);
  expect(matchesPackage(crate, { ...crate, name: "sample.codec" })).toBe(false);
  expect(matchesPackage(crate, { ...crate, name: "sample__codec" })).toBe(
    false,
  );
  // Other registries can publish both spellings as different packages.
  for (const ecosystem of ["npm", "Go"])
    expect(
      matchesPackage({ ...crate, ecosystem }, { ...alias, ecosystem }),
    ).toBe(false);
  expect(matchesPackage(crate, { name: alias.name })).toBe(true);

  const events = [{ introduced: "0" }, { fixed: "0.12.1" }];
  const advisories = [crate, alias].map((pkg, i) => ({
    id: "SAMPLE-" + i,
    url: "https://example.invalid/advisory",
    affected: [{ package: pkg, ranges: [{ type: "SEMVER", events }] }],
  }));
  for (const advisory of advisories) {
    expect(affectedByFrozenVersion(alias, "0.12.0", [advisory])).toBe(true);
    expect(affectedByFrozenVersion(alias, "0.12.1", [advisory])).toBe(false);
  }
  expect(issueScopes(advisories, "a".repeat(40))).toHaveLength(1);
});

const caseAliases = [
  ["NuGet", "Sample.Codec.OpenSSL", "sample.codec.openssl"],
  ["Packagist", "Sample/Codec", "sample/codec"],
] as const;

test.each(caseAliases)(
  "%s names ignore case but preserve punctuation",
  (ecosystem, name, alias) => {
    const pkg = { ecosystem, name },
      alternate = { ecosystem, name: alias };
    // Inventory and alert grouping must agree with advisory lookup.
    expect(packageKey(pkg)).toBe(packageKey(alternate));
    expect(matchesPackage(pkg, alternate)).toBe(true);
    expect(matchesPackage(alternate, pkg)).toBe(true);
    expect(matchesPackage(pkg, { name: alias })).toBe(true);
    expect(matchesPackage(pkg, { name: alias.replace(/[./]/u, "-") })).toBe(
      false,
    );
    for (const other of ["npm", "Go", "Maven"])
      expect(matchesPackage({ ecosystem: other, name }, { name: alias })).toBe(
        false,
      );
    const events = [{ introduced: "0" }, { fixed: "2.5.14" }];
    const advisories = [pkg, alternate].map((entry, i) => ({
      id: "SAMPLE-" + i,
      url: "https://example.invalid/advisory",
      affected: [{ package: entry, ranges: [{ type: "ECOSYSTEM", events }] }],
    }));
    expect(issueScopes(advisories, "a".repeat(40))).toHaveLength(1);
    const tool = versionTools.find((t) => t.name === "is-version-affected")!;
    for (const query of [name, alias])
      for (const records of [advisories, ...advisories.map((item) => [item])])
        for (const version of ["2.5.13", "2.5.14"])
          expect(
            tool.run({ package: `${ecosystem}:${query}`, version }, records),
          ).toMatchObject({
            affected: version === "2.5.13",
            advisories: records.map(({ id }) => ({ id })),
          });
  },
);

const registry = "Packagist:https://repo.example/Store";

test("Packagist folds package names only within the same repository", () => {
  const pkg = { ecosystem: registry, name: "Sample/Codec" };
  const alias = { ...pkg, name: "sample/codec" };
  const other = { ...alias, ecosystem: "Packagist:https://repo.example/store" };
  const advisories = [pkg, alias, other].map((entry, i) => ({
    id: "SAMPLE-" + i,
    url: "https://example.invalid/advisory",
    affected: [{ package: entry, versions: [i === 0 ? "1.0" : "2.0"] }],
  }));
  expect(issueScopes(advisories, "a".repeat(40))).toHaveLength(2);
  expect(packageKey(pkg)).toBe(packageKey(alias));
  expect(packageKey(pkg)).not.toBe(packageKey(other));
  expect(affectedByFrozenVersion(alias, "1.0", advisories)).toBe(true);
  expect(affectedByFrozenVersion(other, "1.0", advisories)).toBe(false);
  expect(matchesPackage(pkg, { ...alias, ecosystem: "Packagist" })).toBe(false);
});

test.each([
  ["PyPI", "sample-codec", "Sample_Codec"],
  ["crates.io", "sample-codec", "Sample_Codec"],
  ...caseAliases,
  [registry, "Sample/Codec", "sample/codec"],
] as const)(
  "inferred %s sinks cannot attribute shared aliases",
  (ecosystem, name, alias) => {
    const sinks = (other: string) =>
      effectiveSinks({
        format: "codex-security.sinks/v2",
        cve,
        advisoryDetails: [
          {
            id,
            url: "https://example.invalid/advisory",
            affected: [{ package: { ecosystem: other, name: alias } }],
            vulnerabilities: [
              {
                package: { ecosystem, name },
                vulnerable_functions: ["decode"],
              },
            ],
          },
        ],
      });
    expect(sinks("npm")).toEqual([]);
    expect(sinks(ecosystem)).toMatchObject([
      { definition: { package: alias, function: "decode" } },
    ]);
  },
);

test("package lookup keeps distinct advisories and unifies aliases across pages", async () => {
  const pkg = parseDependencyPackage("npm:sample-codec");
  const query = { package: { ecosystem: "npm", name: "sample-codec" } };
  const pages = [
    {
      vulns: [
        { id: "SAMPLE-3", aliases: ["CVE-2099-0002"] },
        { id: "SAMPLE-2", aliases: ["unpublished"] },
        record,
        { id: cve, aliases: [id] },
        { id: "SAMPLE-4", aliases: ["A-private"] },
      ],
      next_page_token: "more",
    },
    {
      vulns: [
        { id: "bridge", aliases: ["unpublished", cve] },
        { id, summary: "Revised" },
        {
          id: "withdrawn",
          aliases: ["SAMPLE-2", "SAMPLE-3"],
          withdrawn: record.modified,
        },
      ],
    },
  ];
  const requests: unknown[] = [];
  const result = await lookupPackageAdvisories(
    pkg,
    undefined,
    async (url, init) => {
      expect(url).toBe("https://api.osv.dev/v1/query");
      expect(init.method).toBe("POST");
      expect(new Headers(init.headers).get("content-type")).toBe(
        "application/json",
      );
      requests.push(JSON.parse(String(init.body)));
      return Response.json(pages.shift());
    },
  );
  expect(requests).toEqual([query, { ...query, page_token: "more" }]);
  expect(
    result.map(({ id, advisories }) => [id, advisories.map((a) => a.id)]),
  ).toEqual([
    [cve, [cve, id, "SAMPLE-2", "bridge"]],
    ["CVE-2099-0002", ["SAMPLE-3"]],
    ["SAMPLE-4", ["SAMPLE-4"]],
  ]);
  expect(result[0]!.advisories.find((a) => a.id === id)?.summary).toBe(
    "Revised",
  );
  expect(() => parseDependencyPackage("npm:sample-codec@1.0.0")).toThrow(
    "unversioned",
  );
});

test("package lookup rejects a token cycle before issuing the same query twice", async () => {
  const tokens = ["a", "b", "a"];
  const queries: (string | undefined)[] = [];
  await expect(
    lookupPackageAdvisories(
      parseDependencyPackage("Maven:tools:codec"),
      undefined,
      async (_url, init) => {
        queries.push(JSON.parse(String(init.body)).page_token);
        return Response.json({ next_page_token: tokens.shift() });
      },
    ),
  ).rejects.toThrow("OSV repeated a page token for Maven:tools:codec");
  expect(queries).toEqual([undefined, "a", "b"]);
});

test("frozen advisories match Python distribution aliases only in their ecosystem", () => {
  const pkg = { ecosystem: "PyPI", name: "sample-codec" };
  const advisories = [
    {
      id,
      url: "https://example.invalid/advisory",
      affected: [
        {
          package: { ecosystem: "PyPI", name: "Sample.._Codec" },
          versions: ["1.0"],
        },
        { package: pkg, versions: ["1.1"] },
        { package: { ecosystem: "npm", name: "sample.codec" } },
        {
          package: { ecosystem: "npm", name: "sample-codec" },
          versions: ["2.0"],
        },
      ],
    },
  ];
  expect(issueScopes(advisories, "a".repeat(40))).toMatchObject([
    { id: "1.1", ecosystem: "PyPI", component: "Sample.._Codec" },
    { id: "2.1", ecosystem: "npm", component: "sample.codec" },
    { id: "3.1", ecosystem: "npm", component: "sample-codec" },
  ]);
  expect(affectedByFrozenVersion(pkg, "1.0+cpu", advisories)).toBe(true);
  expect(affectedByFrozenVersion(pkg, "1.1", advisories)).toBe(true);
  expect(affectedByFrozenVersion(pkg, "2.0", advisories)).toBe(false);
  expect(
    affectedByFrozenVersion(
      { ecosystem: "npm", name: "sample_codec" },
      "2.0",
      advisories,
    ),
  ).toBeUndefined();
});

test("npm version lists and ranges agree with or without a leading v", () => {
  const range = {
    type: "SEMVER",
    events: [{ introduced: "1.2.3" }, { last_affected: "1.2.3" }],
  };
  for (const version of ["1.2.3", "v1.2.3", "1.2.4"]) {
    const match = version !== "1.2.4";
    expect(affectedByOsvEntry("npm", version, { ranges: [range] })).toBe(match);
    for (const listed of ["1.2.3", "v1.2.3"])
      expect(affectedByOsvEntry("npm", version, { versions: [listed] })).toBe(
        match,
      );
  }
});

function ecosystemRange<T>(events: T[]) {
  return { ranges: [{ type: "ECOSYSTEM", events }] };
}

test("Hex and Swift ranges follow SemVer order", () => {
  const hex = ecosystemRange([{ introduced: "1.0.14" }, { fixed: "1.0.34" }]);
  for (const version of ["1.0.14", "1.0.33", "1.0.34-rc.1"])
    expect(affectedByOsvEntry("Hex", version, hex)).toBe(true);
  for (const version of ["1.0.9", "1.0.34", "1.1.0"])
    expect(affectedByOsvEntry("Hex", version, hex)).toBe(false);
  const swift = ecosystemRange([{ introduced: "1.0.0" }, { fixed: "1.1.1" }]);
  for (const tag of ["1.1.0", "v1.1.0"])
    expect(affectedByOsvEntry("SwiftURL", tag, swift)).toBe(true);
  expect(affectedByOsvEntry("SwiftURL", "1.1.1", swift)).toBe(false);
  expect(affectedByOsvEntry("SwiftURL", "main", swift)).toBeUndefined();
});

test("Swift version lists accept a leading v only on numbered tags", () => {
  const listed = { versions: ["2.0.0-alpha.1"] };
  expect(affectedByOsvEntry("SwiftURL", "v2.0.0-alpha.1", listed)).toBe(true);
  expect(affectedByOsvEntry("SwiftURL", "v2.0.0-alpha.2", listed)).toBe(false);
  expect(affectedByOsvEntry("SwiftURL", "vmain", { versions: ["main"] })).toBe(
    false,
  );
  // An explicit match is decisive even when the Git range is inconclusive.
  expect(
    affectedByOsvEntry("SwiftURL", "1.1.0", {
      ranges: [{ type: "GIT", events: [{ introduced: "0" }] }],
      versions: ["v1.1.0"],
    }),
  ).toBe(true);
});

test("Pub ranges follow pub_semver order", () => {
  // GHSA-vm9r-h74p-hg97 is fixed by a build suffix, which SemVer ignores.
  const jose = ecosystemRange([{ introduced: "0" }, { fixed: "0.3.5+1" }]);
  for (const version of ["0.3.4+9", "0.3.5-dev.1+2", "0.3.5", "0.3.5+0"])
    expect(affectedByOsvEntry("Pub", version, jose)).toBe(true);
  for (const version of ["0.3.5+1", "0.3.5+1.1", "0.3.5+10", "0.3.5+hotfix"])
    expect(affectedByOsvEntry("Pub", version, jose)).toBe(false);
  const agent = ecosystemRange([
    { introduced: "0" },
    { fixed: "1.0.0-dev.29" },
  ]);
  for (const version of ["0.1.24", "1.0.0-dev.3", "1.0.0-dev.28+5"])
    expect(affectedByOsvEntry("Pub", version, agent)).toBe(true);
  for (const version of ["1.0.0-dev.29", "1.0.0-dev.x", "1.0.0"])
    expect(affectedByOsvEntry("Pub", version, agent)).toBe(false);
  for (const version of ["v0.3.5", "0.3", "0.3.5+", "main"])
    expect(affectedByOsvEntry("Pub", version, jose)).toBeUndefined();
  // Listed releases with different build suffixes are different releases.
  const listed = { versions: ["0.3.5"] };
  expect(affectedByOsvEntry("Pub", "0.3.5", listed)).toBe(true);
  expect(affectedByOsvEntry("Pub", "0.3.5+1", listed)).toBe(false);
});

test("Pub bounds integer conversion without losing padding on text labels", () => {
  const padding = "0".repeat(1000);
  const overflow = "9".repeat(1000);
  const listed = (version: string, other: string) =>
    affectedByOsvEntry("Pub", version, { versions: [other] });
  using integers = spyOn(globalThis, "BigInt");
  expect(listed(`${padding}1.0.0+${padding}`, "1.0.0+0")).toBe(true);
  expect(listed(`${overflow}.0.0`, "1.0.0")).toBeUndefined();
  for (const sep of ["-", "+"]) {
    expect(listed(`1.0.0${sep}0${overflow}`, `1.0.0${sep}${overflow}`)).toBe(
      false,
    );
  }
  // Signed 64-bit integers have at most 19 decimal digits.
  expect(integers.mock.calls.every(([n]) => String(n).length <= 19)).toBe(true);
});

const action = { ecosystem: "GitHub Actions", name: "example" };

async function lookupAction(...entries: object[]) {
  const affected = entries.map((entry) => ({ package: action, ...entry }));
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async () => Response.json({ id: cve, affected }),
  );
  const frozen = frozenDependencyAdvisorySchema.array().parse(advisories);
  return (tag: string) => affectedByFrozenVersion(action, tag, frozen);
}

test("GitHub Actions keeps a fix separate from an older affected major", async () => {
  // GHSA-vqf5-2xx6-9wfm records the upper bound for 2.x only in metadata.
  const check = await lookupAction(
    {
      ...ecosystemRange([{ introduced: "3.26.11" }, { fixed: "3.28.3" }]),
      database_specific: { last_known_affected_version_range: "<= 3.28.2" },
    },
    {
      ...ecosystemRange([{ introduced: "2.26.11" }]),
      database_specific: { last_known_affected_version_range: "< 3.0.0" },
    },
  );
  for (const tag of ["2.26.11", "v3.28.2"]) expect(check(tag)).toBe(true);
  for (const tag of ["v2.26.10", "v3.0.0", "v3.28.3", "4.0.0"])
    expect(check(tag)).toBe(false);
  for (const ref of ["v3.28.3-rc.1", "v3", "main", "a".repeat(40)])
    expect(check(ref)).toBeUndefined();
});

test("Actions leaves the gap before a fix inconclusive", () => {
  const old = ecosystemRange([{ fixed: "46.0.1" }, { introduced: "0" }]);
  expect(affectedByOsvEntry("GitHub Actions", "v46.0.0", old)).toBeUndefined();
  const entry = {
    ...old,
    last_known_affected_version_range: "<= 45.0.7",
  };
  const check = (tag: string) =>
    affectedByOsvEntry("GitHub Actions", tag, entry);
  expect(check("45.0.7")).toBe(true);
  expect(check("v46.0.0")).toBeUndefined();
  expect(check("v46.0.1")).toBe(false);
});

test("Actions matches a moving tag only when explicitly named", async () => {
  // GHSA-qmg3-hpqr-gqvc names the moving tag v1 as 1.
  const listed = await lookupAction({ versions: ["1"] });
  const github = (tag: string, range = "= 1") =>
    affectedByFrozenVersion(action, tag, [githubRange("actions", range)]);
  for (const check of [listed, github]) {
    for (const tag of ["1", "v1"]) expect(check(tag)).toBe(true);
    for (const tag of ["v1.0.0", "v1.0.1"]) expect(check(tag)).toBe(false);
    for (const ref of ["v2", "main", "a".repeat(40)])
      expect(check(ref)).toBeUndefined();
  }
  expect(github("v1", "< 2")).toBeUndefined();
});

test("Actions checks full releases against a range alongside enumerated Git tags", () => {
  const git = {
    type: "GIT",
    events: [{ introduced: "0" }, { fixed: "a".repeat(40) }],
  };
  const events = [{ introduced: "0.32.0" }, { fixed: "0.33.0" }];
  const entry = {
    last_known_affected_version_range: null,
    versions: ["v0.32.0"],
    ranges: [{ type: "ECOSYSTEM", events }, git],
  };
  const check = (tag: string, data = entry) =>
    affectedByOsvEntry("GitHub Actions", tag, data);
  expect(check("0.32.0")).toBe(true);
  // GHSA-rm8w-w798-g545 names only 0.32.0 despite the later fix.
  expect(check("v0.32.1")).toBeUndefined();
  // An explicit SemVer interval is authoritative even alongside Git tags.
  const semver = { type: "SEMVER", events };
  expect(check("v0.32.1", { ...entry, ranges: [git, semver] })).toBe(true);
  expect(check("v0.31.0")).toBe(false);
  expect(check("v0.33.0")).toBe(false);
  expect(check("a".repeat(40))).toBeUndefined();
  expect(check("v0.33.0", { ...entry, ranges: [git] })).toBeUndefined();
  expect(check("v0.33.0", { ...entry, versions: [] })).toBeUndefined();
});

test("Actions can use the fix alone when lookup found no separate bound", async () => {
  const check = await lookupAction(
    ecosystemRange([{ introduced: "0" }, { fixed: "41" }]),
  );
  expect(check("v40.2.3")).toBe(true);
  expect(check("v41.0.0")).toBe(false);
});

test("an older Actions record without its upper bound still identifies listed versions", () => {
  const entry = {
    ...ecosystemRange([{ introduced: "2.26.11" }]),
    versions: ["2.27.0"],
  };
  expect(affectedByOsvEntry("GitHub Actions", "2.27.0", entry)).toBe(true);
  expect(affectedByOsvEntry("GitHub Actions", "3.28.3", entry)).toBeUndefined();
});

test("evaluates disjoint OSV intervals in release order", () => {
  const entry = ecosystemRange([
    { fixed: "4.10" },
    { introduced: "4.9" },
    { introduced: "0" },
    { fixed: "3.0" },
  ]);
  const affected = (version: string) =>
    affectedByOsvEntry("PyPI", version, entry);
  expect(affected("0.dev1")).toBe(true);
  expect(affected("3")).toBe(false);
  expect(affected("4.9")).toBe(true);
  expect(affected("4.10")).toBe(false);
});

test.each([
  ["crates.io", "SEMVER", "0", "0.62", "0.61.9", "0.62.0"],
  ["crates.io", "SEMVER", "0.16", "0.19.0", "0.16.0", "0.15.9"],
  ["Go", "SEMVER", "0", "19.03.9", "v19.3.8+incompatible", "v25.0.14"],
  ["Go", "SEMVER", "19.03.0", "v23.0.15", "v23.0.14", "v19.2.1"],
  ["Go", "ECOSYSTEM", "4.0", "136", "v135.9.9", "v3.9.9"],
  ["Go", "ECOSYSTEM", "0", "17.06.0-ce", "v17.5.0", "v28.5.2+incompatible"],
  ["Go", "ECOSYSTEM", "2.10.0-rc1", "2.10-rc2", "v2.10.0-rc1", "v2.10.0-rc2"],
  ["Go", "SEMVER", "0", "1.02-rc.10", "v1.2.0-rc.9", "v1.2.0-rc.10"],
  ["Go", "ECOSYSTEM", "3.0-beta1", "7.5.15", "v3.0.0-beta1", "v2.9.0"],
  ["npm", "SEMVER", "0", "1.10", "1.10.0-rc.1", "1.10.0"],
  ["npm", "SEMVER", "00", "v001.002.003", "0.0.0", "0.0.0-rc.1"],
  ["Hex", "ECOSYSTEM", "1.2", "1.3", "1.3.0-rc.1", "1.3.0"],
  ["SwiftURL", "ECOSYSTEM", "v1", "1.02", "v1.1.0", "v1.2.0"],
] as const)(
  "%s %s range from %s to %s includes %s but not %s",
  (ecosystem, type, introduced, fixed, inside, outside) => {
    const entry = { ranges: [{ type, events: [{ introduced }, { fixed }] }] };
    expect(affectedByOsvEntry(ecosystem, inside, entry)).toBe(true);
    expect(affectedByOsvEntry(ecosystem, outside, entry)).toBe(false);
  },
);

test("last_affected includes the padded release but only valid queries are compared", () => {
  const events = [{ introduced: "0" }, { last_affected: "0.4" }];
  const entry = { ranges: [{ type: "SEMVER", events }] };
  expect(affectedByOsvEntry("crates.io", "0.4.0", entry)).toBe(true);
  expect(affectedByOsvEntry("crates.io", "0.4.1", entry)).toBe(false);
  expect(affectedByOsvEntry("crates.io", "0.4", entry)).toBeUndefined();
});

test("shortened boundaries also order repeated intervals and limits", () => {
  const range = {
    type: "SEMVER",
    events: [
      { introduced: "1.10" },
      { fixed: "1.9.0" },
      { introduced: "0" },
      { limit: "2" },
    ],
  };
  const affected = (version: string) =>
    affectedByOsvEntry("npm", version, { ranges: [range] });
  expect(affected("1.9.8")).toBe(false);
  expect(affected("1.10.0")).toBe(true);
  expect(affected("2.0.0")).toBe(false);
});

test("a malformed SemVer boundary stays undecided", () => {
  for (const fixed of [
    "1.0.25.1",
    "2018-05-19",
    "1.02-rc.01",
    "9.6.0b1",
    "1.x",
    "1.",
  ]) {
    const range = { type: "SEMVER", events: [{ introduced: "0" }, { fixed }] };
    const affected = affectedByOsvEntry("Go", "v1.0.0", { ranges: [range] });
    expect(affected).toBeUndefined();
  }
});

test("OSV limits apply across the whole timeline", () => {
  const affected = (version: string, limit: string) => {
    const entry = ecosystemRange([
      { introduced: "0" },
      { limit: "2" },
      { limit },
      { fixed: "4" },
      { introduced: "6" },
    ]);
    return affectedByOsvEntry("PyPI", version, entry);
  };
  expect(affected("2", "3")).toBe(true);
  expect(affected("6", "6")).toBe(false);
  expect(affected("6", "*")).toBe(true);
  expect(affected("6", "unknown")).toBeUndefined();
});

test("incompatible OSV transitions cannot exclude a release", () => {
  for (const conflict of [{ fixed: "1.0" }, { last_affected: "3" }]) {
    const entry = ecosystemRange([
      { introduced: "1" },
      conflict,
      { fixed: "4" },
    ]);
    expect(affectedByOsvEntry("PyPI", "2.5", entry)).toBeUndefined();
  }
});

test("uses Maven's qualifier order to decide which releases include a fix", () => {
  const affected = (version: string, fixed: string) => {
    const entry = ecosystemRange([{ introduced: "1.0-beta2" }, { fixed }]);
    return affectedByOsvEntry("Maven", version, entry);
  };
  expect(affected("1.0-alpha3", "1.1.0")).toBe(false);
  expect(affected("1.0M2", "1.0-M10")).toBe(true);
  expect(affected("1.0-rc1", "1")).toBe(true);
  expect(affected("1.10.0", "1.9.3")).toBe(false);
  expect(affected("1.1", "1.1.0")).toBe(false);
  expect(affected("1.2.4", "1.2.3.jre8")).toBe(false);
  expect(affected("1.2.jre8", "1.2-JRE11")).toBe(true);
  expect(affected("1.2.CR1", "1.2-rc1")).toBe(false);
  expect(affected("1.2-sp2", "1.2.vendor1")).toBe(true);
  expect(affected("1.2.Final", "1.2")).toBe(false);
  expect(affected("1.2", "1.2.RELEASE")).toBe(false);
  expect(affected("1.2-jre1", "1.2-final1")).toBe(true);
  expect(affected("1.2.vendor", "1.2")).toBe(false);
  expect(affected("1.2-a", "1.2-beta")).toBe(false);
  expect(affected("1.0000000000.1", "1.1.1")).toBeUndefined();
  expect(affected("14.10.20", "15.0-rc-1")).toBe(true);
  expect(affected("15.0", "15.0-rc-1")).toBe(false);
  expect(affected("15.0-rc1", "15.0-RC-1")).toBe(false);
  expect(affected("15.0-rc-2", "15.0-rc-10")).toBe(true);
  expect(affected("1.0-alpha-3", "1.1")).toBe(false);
  expect(affected("1.0-beta-2", "1.1")).toBe(true);
  expect(affected("1.0-milestone-2", "1.0-M10")).toBe(true);
  expect(affected("1.2-CR-1", "1.2-rc1")).toBe(false);
  expect(affected("1.2", "1.2-sp-1")).toBe(true);
  expect(affected("1.0-beta.2", "1.0-beta.10")).toBe(true);
  expect(affected("1.0-rc.9007199254740992", "1.0-rc.9007199254740993")).toBe(
    true,
  );
  expect(affected("1.0.Q3.9007199254740992", "1.Q3.9007199254740993")).toBe(
    true,
  );
  expect(affected("1.0-RC.2", "1.0-rc.2")).toBe(false);
  expect(affected("1.0-rc.1", "1.0")).toBe(true);
  expect(affected("1.0", "1.0-rc.1")).toBe(false);
  expect(affected("1.0-alpha.3", "1.1")).toBe(false);
  expect(affected("1.0-rc9", "1.0-rc.1")).toBe(true);
  expect(affected("1.0-rc.1", "1.0-rc-9")).toBe(false);
  expect(affected("1.0-rc.0", "1.0-rc")).toBe(false);
  expect(affected("1.0-rc", "1.0-rc.0")).toBe(false);
  expect(affected("1.0-cr.2", "1.0-rc.3")).toBe(true);
  expect(affected("1.0", "1.0-sp.1")).toBe(true);
  expect(affected("1.0.rc.1", "1.1")).toBeUndefined();
  expect(affected("1.0.1-vendor-2", "1.2")).toBe(true);
});

test("Maven orders the dotted numbers that follow a qualifier", () => {
  // Liferay DXP quarterly releases, with the range from GHSA-xq4r-4xfh-vch8.
  const entry = ecosystemRange([
    { introduced: "2023.Q3" },
    { fixed: "2023.Q3.5" },
  ]);
  const affected = (version: string) =>
    affectedByOsvEntry("Maven", version, entry);
  for (const version of ["2023.Q3", "2023.Q3.0", "2023.q3.4", "2023.Q3.4.9"])
    expect(affected(version)).toBe(true);
  for (const version of ["2023.Q2.9", "2023.Q3.5", "2023.Q3.10", "2023.Q4.0"])
    expect(affected(version)).toBe(false);
  for (const suffix of [".Final3.1", ".Q-3.1", ".Q.3.1", "-rc-3.1", "-rc.3.1"])
    expect(affected("2023" + suffix)).toBeUndefined();
});

test("Maven's leading numbers order releases with unsupported qualifiers", () => {
  type Event = { introduced: string } | { fixed: string };
  function affected(version: string, ...events: Event[]) {
    const entry = ecosystemRange<Event>([{ introduced: "0" }, ...events]);
    return affectedByOsvEntry("Maven", version, entry);
  }
  const jenkins = { fixed: "1184.v85d16b_d851b_3" };
  expect(affected("1183.v774b_0b_0a_a_451", jenkins)).toBe(true);
  expect(affected("1184.v85d16b_d851b_3", jenkins)).toBe(false);
  expect(affected("1184.v0a_1b_2c", jenkins)).toBeUndefined();
  expect(affected("1184", jenkins)).toBeUndefined();
  expect(affected("1184.1", jenkins)).toBe(false);
  expect(affected("1190.vd43c65dec013", jenkins)).toBe(false);
  expect(affected("2.4-m-2", { fixed: "2.4.1" })).toBe(true);
  expect(affected("2.4.1", { fixed: "2.4-m-2" })).toBe(false);
  // Maven reads 1..9 as 1.0.9. Truncating it to 1 would hide an affected release.
  expect(affected("1.0.1", { fixed: "1..9" })).toBeUndefined();
  expect(affected("1..9", { fixed: "1.0.1" })).toBeUndefined();
  expect(affected("1.1", { fixed: "1.\u0663" })).toBeUndefined();
  expect(affected("1.2_3", { fixed: "2" })).toBeUndefined();
  expect(affected("${revision}", { fixed: "2" })).toBeUndefined();
  const reopened = [{ fixed: "1184.v1a" }, { introduced: "1184.v2b" }];
  expect(affected("1183", ...reopened)).toBe(true);
  expect(affected("1185", ...reopened)).toBeUndefined();
  expect(affected("1190", ...reopened, { fixed: "1186.v3c" })).toBe(false);
});

test("Maven ranges order only the latest reached group of releases", () => {
  type Event =
    { introduced: string } | { fixed: string } | { last_affected: string };
  const timeline: Event[] = [
    { introduced: "0" },
    { fixed: "1184.v1a" },
    { introduced: "1184.v1b" },
    { fixed: "1184.v2a" },
    { introduced: "1185" },
    { fixed: "1186.v3c" },
  ];
  for (const events of [timeline, timeline.toReversed()]) {
    const entry = ecosystemRange(events);
    expect(affectedByOsvEntry("Maven", "1183", entry)).toBe(true);
    expect(affectedByOsvEntry("Maven", "1184.1", entry)).toBeUndefined();
    expect(affectedByOsvEntry("Maven", "1185", entry)).toBe(true);
    expect(affectedByOsvEntry("Maven", "1190", entry)).toBe(false);
  }
  const cases: [Event[], boolean | undefined][] = [
    [
      [
        { introduced: "1184-rc1-hash" },
        { fixed: "1184-rc2" },
        { introduced: "1184-sp" },
      ],
      true,
    ],
    [
      [
        { introduced: "1184-alpha" },
        { fixed: "1184-beta1-hash" },
        { introduced: "1184-rc1" },
        { fixed: "1184-sp" },
      ],
      false,
    ],
    [
      [
        { introduced: "1184.v1a" },
        { last_affected: "1184.v1a" },
        { introduced: "1184.v2b" },
        { last_affected: "1184.v2b" },
      ],
      false,
    ],
    [[{ introduced: "1184.v1a" }, { fixed: "1184.v1a" }], undefined],
  ];
  for (const [events, expected] of cases)
    for (const order of [events, events.toReversed()])
      expect(affectedByOsvEntry("Maven", "1190", ecosystemRange(order))).toBe(
        expected,
      );
});

test.each([
  ["NuGet", "12.0.3", "13.0.1", true],
  ["NuGet", "13.0.3", "13.0.1", false],
  ["NuGet", "4.7.0.0", "4.7", false],
  ["NuGet", "6.0.0-Preview.2", "6.0.0-preview.10", true],
  ["NuGet", "6.0.0-rc.1", "6.0.0", true],
  ["NuGet", "1.2.3-rc.9007199254740992", "1.2.3-rc.9007199254740993", true],
  ["NuGet", "1.2.3-rc.10000000000", "1.2.3-rc.9999999999", true],
  ["NuGet", "1.2.3-rc.2147483647", "1.2.3-rc.10000000000", true],
  ["NuGet", "1.2.3-rc.2147483648", "1.2.3-rc.10000000000", false],
  ["NuGet", "1.2.3-RC", "1.2.3-rc.1", true],
  ["NuGet", "1.2.3-rc.-0", "1.2.3-rc.0", false],
  ["NuGet", "6.0.0+build.5", "6.0.0", false],
  ["NuGet", "1.2.3.2147483647", "1.2.4", true],
  ["NuGet", "1.2.3.2147483648", "1.2.4", undefined],
  ["NuGet", "1.2.3-rc." + "9".repeat(256), "1.2.3", true],
  ["NuGet", "1.2.3-rc.01", "1.2.4", undefined],
  ["NuGet", "1.2.3+build..5", "1.2.4", undefined],
  ["NuGet", "1.0.0.0.1", "2.0", undefined],
  ["NuGet", "1.0-\u212a", "2.0", undefined],
  ["Pub", "0.3.5+1", " 0.3.5+1", undefined],
  // Dart rejects overflow in the core but treats overflowing labels as text.
  ["Pub", "9223372036854775808.0.0", "1.0.0", undefined],
  ["Pub", "1.0.0+9223372036854775807", "1.0.0+10000000000000000000", true],
  ["Pub", "1.0.0+9223372036854775808", "1.0.0+10000000000000000000", false],
  ["RubyGems", "2.2.6.1", "2.2.6.2", true],
  ["RubyGems", "2.2.6.4", "2.2.6.2", false],
  ["RubyGems", "3.0.0.rc1", "3.0", true],
  ["RubyGems", "3.0.0.beta10", "3.0.beta2", false],
  ["RubyGems", "1.16.2-x86_64-linux", "1.16.2", false],
  ["RubyGems", "1.16.1-java", "1.16.2", true],
  ["RubyGems", "1.16.2-rc1-java", "1.16.2", true],
  ["RubyGems", "0.23.0-SNAPSHOT-java", "0.23.0", true],
  ["RubyGems", "1.16.2-javascript", "1.16.2", true],
  ["RubyGems", "1.16.2-arm64-javascript", "1.16.2", true],
  ["RubyGems", "1.16.2-arm64", "1.16.2", true],
  ["RubyGems", "1.16.2-arm64-java-1..8", "1.16.2", undefined],
  ["RubyGems", "1.16.2-universal-java-1.8", "1.16.2", false],
  ["RubyGems", "1.0_1", "2.0", undefined],
  ["RubyGems", "1.0" + "-java".repeat(1000) + "!", "1.0", undefined],
  ["Packagist", "v7.4.4", "7.4.5", true],
  ["Packagist", "7.4.5", "v7.4.5.0", false],
  ["Packagist", "1.0.0-beta2", "1.0-BETA10", true],
  ["Packagist", "1.0.0-RC1", "1.0.0-beta3", false],
  ["Packagist", "2.4.6", "2.4.6-p1", true],
  ["Packagist", "2.4.6-p2", "2.4.6-p1", false],
  ["Packagist", "dev-main", "1.0", undefined],
  ["Packagist", "1.0", "1.0-beta" + "1".repeat(26) + "x", undefined],
  ["Packagist", "1.0-beta12.3", "1.0-beta12.10", true],
  ["Packagist", "1.0-beta", "1.0-beta0", true],
  ["Packagist", "1.9007199254740992", "1.9007199254740993", true],
] as const)(
  "%s release %s with a fix in %s: affected is %p",
  (ecosystem, version, fixed, affected) => {
    const entry = ecosystemRange([{ introduced: "0" }, { fixed }]);
    expect(affectedByOsvEntry(ecosystem, version, entry)).toBe(affected);
  },
);

test.each([
  ["NuGet", "4.7.0.0", "4.7"],
  ["NuGet", "1.0002147483647", "1.2147483647"],
  ["RubyGems", "1.16.2-x86_64-linux", "1.16.2"],
  ["RubyGems", "1.2.4-m68k-linux-gnu", "1.2.4"],
  ["RubyGems", "1.2.4-mipsisa32r6el-linux-gnu", "1.2.4"],
  ["RubyGems", "1.2.4-sh4-linux-gnu", "1.2.4"],
  ["RubyGems", "1.16.2-rc1-wasm32-wasi", "1.16.2-rc1"],
  ["RubyGems", "1.16.2-rc1-linux", "1.16.2.pre.rc1"],
  ["RubyGems", "1.16.2-Beta2-darwin", "1.16.2.pre.Beta2"],
  ["RubyGems", "1.16.2-alpha1-linux", "1.16.2.pre.alpha1"],
  ["RubyGems", "1.16.2-preview7-linux", "1.16.2.pre.preview7"],
  ["RubyGems", "0.23.0-SNAPSHOT-java", "0.23.0.pre.SNAPSHOT"],
  ["RubyGems", "1.2.4-nightly-openbsd", "1.2.4.pre.nightly"],
  ["RubyGems", "1.16.2.pre.rc1-loongarch64-linux-gnu", "1.16.2-rc1"],
  // Bundler lockfile entries for libv8, sys-proctable and aws_assume_role.
  ["RubyGems", "3.16.14.15-universal.x86_64-darwin-15", "3.16.14.15"],
  ["RubyGems", "1.1.5-universal-solaris", "1.1.5"],
  ["RubyGems", "1.1.5-universal-aix-5", "1.1.5"],
  ["RubyGems", "1.2.3-universal-openbsd", "1.2.3"],
  ["Packagist", "v7.4.4", "7.4.4"],
  ["Maven", "1.2", "1.2.Final"],
  ["Maven", "1.2-rc.0", "1.2-rc"],
  ["Maven", "1.2-CR1", "1.2-rc1"],
  ["Maven", "1.2.0", "1.2"],
] as const)(
  "%s recognizes equivalent listed releases",
  (ecosystem, v, alias) => {
    const check = (...versions: string[]) =>
      affectedByOsvEntry(ecosystem, v, { versions });
    expect(check(alias)).toBe(true);
    expect(check("unknown", alias)).toBe(true);
    expect(check("0.1")).toBe(false);
    expect(check("unknown")).toBeUndefined();
  },
);

test("named Maven releases do not obscure a fix in an OSV range", () => {
  const fixed = "32.0.0-android";
  const range = ecosystemRange([{ introduced: "0" }, { fixed }]);
  const affected = (version: string, ...versions: string[]) =>
    affectedByOsvEntry("Maven", version, { ...range, versions });
  expect(affected(fixed, "r09")).toBe(false);
  expect(affected("33.4.0-jre", "r03", "r09", "31.1-jre")).toBe(false);
  expect(affected("33.4.0-jre", "r09", "33.4-jre")).toBe(true);
  expect(affected("r09", "r09")).toBe(true);
  expect(affected("30.0-jre", "r09")).toBe(true);
  expect(affected("33.4.0-jre", "r09", "33.4.0_1")).toBeUndefined();

  // Maven normalizes both ga and 0.0 to the empty version.
  const ga = { ...ecosystemRange([{ introduced: "1" }]), versions: ["ga"] };
  expect(affectedByOsvEntry("Maven", "0.0", ga)).toBeUndefined();
  expect(affectedByOsvEntry("Maven", "0.1", ga)).toBe(false);
});

test("NuGet release lists distinguish adjacent oversized prerelease labels", () => {
  const entry = { versions: ["1.2.3-rc.9007199254740993"] };
  expect(affectedByOsvEntry("NuGet", "1.2.3-RC.9007199254740992", entry)).toBe(
    false,
  );
  expect(affectedByOsvEntry("NuGet", "1.2.3-RC.9007199254740993", entry)).toBe(
    true,
  );
});

test("NuGet release lists require the same spelling even when labels sort equally", () => {
  const entry = { versions: ["1.2.3-rc.-0"] };
  expect(affectedByOsvEntry("NuGet", "1.2.3-rc.0", entry)).toBe(false);
  expect(affectedByOsvEntry("NuGet", "1.2.3.0-RC.-0+build", entry)).toBe(true);
});

test.each([
  "wasi",
  "wasm32-wasi",
  "wasm64-wasi",
  "sparc-solaris-2.8",
  "amd64-openbsd-7.6",
  "powerpc-aix-7",
  "x86_64-cygwin",
  "i386-netbsdelf",
  "solaris2.8",
  "openbsd7.6",
  "aix",
  "cygwin",
  "netbsdelf",
  "linux",
  "linux-musl",
  "darwin",
  "darwin-21",
  "freebsd",
  "mingw32",
  "mswin32",
  "mswin64-100",
  "x64-mingw-ucrt",
  "universal-darwin",
  "universal.x86_64-darwin-15",
  "x86_64h-darwin",
  "powerpc64le-linux",
  "ppc64le-linux",
  "s390x-linux-gnu",
  "alpha-linux-gnu",
  "hppa-linux-gnu",
  "loongarch64-linux-gnu",
  "m68k-linux-gnu",
  "mipsel-linux-gnu",
  "sh4-linux",
  "armhf-linux",
  "armel-linux",
  "armv7hl-linux",
  "aarch64_be-linux",
  "arm64_32-darwin",
  "arm64-java",
  "x86-java1.6",
  "x86_64-java-1.8",
])(
  "GitHub and OSV agree on RubyGems %s releases and prereleases at both range boundaries",
  (platform) => {
    const pkg = { ecosystem: "RubyGems", name: "example" };
    const osv = ecosystemRange([{ introduced: "1.2.3" }, { fixed: "1.2.4" }]);
    const github = githubRange("rubygems", ">= 1.2.3, < 1.2.4");
    for (const [release, affected] of [
      ["1.2.3-rc1", false],
      ["1.2.3", true],
      ["1.2.4-rc1", true],
      ["1.2.4", false],
    ] as const) {
      const gem = `${release}-${platform}`;
      expect(affectedByOsvEntry(pkg.ecosystem, gem, osv), gem).toBe(affected);
      expect(affectedByFrozenVersion(pkg, gem, [github]), gem).toBe(affected);
    }
  },
);

test("a frozen PyPI version list only excludes releases it can compare", () => {
  const pkg = { ecosystem: "PyPI", name: "example" };
  function affected(version: string, versions: string[]) {
    return affectedByFrozenVersion(pkg, version, [
      {
        id: "test-advisory",
        url: "https://example.invalid/advisory",
        affected: [{ package: pkg, versions }],
      },
    ]);
  }
  expect(affected("1.0.0", ["1.0"])).toBe(true);
  expect(affected("1.0.1", ["1.0"])).toBe(false);
  expect(affected("1.0a1", ["1.0-alpha1"])).toBe(true);
  const builds = ["2.1.0+cpu", "2.1.0+cu121"];
  expect(affected("2.1.0+other", builds)).toBe(false);
  expect(affected("2.1.0+other", [...builds, "2.1.0"])).toBe(true);
  expect(affected("2.1.0", builds)).toBe(false);
  expect(affected("2.1+cu121", builds)).toBe(true);
  const partiallyComparable = ["2.1.0+", ...builds];
  expect(affected("2.1.0", partiallyComparable)).toBeUndefined();
  expect(affected("2.1+cu121", partiallyComparable)).toBe(true);
  expect(affected("2.1.0+CUDA_012", ["2.1.0+cuda.12"])).toBe(true);
  const names = ["0.7.4", "0.7.1.fix1", "py3-0.8.0", "trunk", "2.0.1rc2-git"];
  expect(affected("9.8.0", names)).toBeUndefined();
  const ranges = [
    { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "0.6" }] },
  ];
  const ranged = (version: string, versions = names) =>
    affectedByOsvEntry("PyPI", version, { ranges, versions });
  expect(ranged("9.8.0")).toBe(false);
  expect(ranged("0.7.4")).toBe(true);
  expect(ranged("0.7.1")).toBeUndefined();
  expect(ranged("0.8")).toBeUndefined();
  expect(ranged("9.8+local")).toBeUndefined();
  const svn = ["1", "2.0.svn.r42", "nightly-binary"];
  expect(ranged("2.0", svn)).toBeUndefined();
  expect(ranged("3.0", svn)).toBe(false);
  expect(ranged("2.0", [...svn, "2.0.0"])).toBe(true);
  for (const tag of ["py3_0_8_0", "0-8-0", "==0.8.*"])
    expect(ranged("0.8.0", ["1", tag])).toBeUndefined();
  expect(affected("1.0+", ["1.0"])).toBeUndefined();
  expect(affected("1.0+k", ["1.0+K"])).toBeUndefined();
});

test("a GitHub PyPI range and its OSV events agree on prereleases of the patched version", () => {
  const pkg = { ecosystem: "PyPI", name: "example" };
  const url = "https://example.invalid/advisory";
  const osv = {
    id: "test-osv",
    url,
    affected: [
      {
        package: pkg,
        ...ecosystemRange([{ introduced: "1.0" }, { fixed: "2.0.0" }]),
      },
    ],
  };
  const github = (range: string, patched?: string) =>
    githubRange("pip", range, patched);
  const before = github(">= 1.0, < 2.0.0", "2.0.0");
  for (const [version, affected] of [
    ["1.0rc1", false],
    ["1.0", true],
    ["1.9.0", true],
    ["2.0.0.dev1", true],
    ["2.0.0a1", true],
    ["2.0.0rc1", true],
    ["2.0.0", false],
    ["2.0.0.post1", false],
  ] as const)
    for (const advisory of [osv, before])
      expect(affectedByFrozenVersion(pkg, version, [advisory])).toBe(affected);
  const later = github("> 1.0");
  expect(affectedByFrozenVersion(pkg, "1.0.post1", [later])).toBe(true);
  expect(affectedByFrozenVersion(pkg, "1.0+cpu", [later])).toBe(false);
  expect(affectedByFrozenVersion(pkg, "1.0+cpu", [github("= 1.0")])).toBe(true);
});

function githubRange(ecosystem: string, range: string, fix?: string) {
  return {
    id: "test-github",
    url: "https://example.invalid/advisory",
    affected: [],
    vulnerabilities: [
      {
        package: { ecosystem, name: "example" },
        vulnerable_version_range: range,
        first_patched_version: fix,
      },
    ],
  };
}

test.each([
  ["maven", "Maven", ">= 2.13.0, < 2.15.0", "2.14.1", "2.15.0"],
  ["maven", "Maven", ">= 2.0-beta9, < 2.3.1", "2.0-rc1", "2.0-beta8"],
  ["maven", "Maven", "= 2023.Q3.5", "2023.Q3.5.0", "2023.Q3.4"],
  ["nuget", "NuGet", "< 13.0.1", "12.0.3", "13.0.1"],
  ["nuget", "NuGet", "> 2.0, <= 3.0", "3.0", "2.0"],
  ["rubygems", "RubyGems", ">= 7.0.0.0, <= 7.0.2.1", "7.0.2.1", "7.0.2.2"],
  ["rubygems", "RubyGems", "< 1.2.4", "1.2.4-rc1-linux", "1.2.4-arm64-java"],
  ["rubygems", "RubyGems", "< 1.2.4", "1.2.4-dev-java", "1.2.4-java"],
  ["composer", "Packagist", "< 1.9.1", "1.9.1-RC1", "v1.9.1"],
  ["go", "Go", "< 0.17.0", "v0.16.0", "v0.17.0"],
  ["go", "Go", "< 17.06.0-ce", "v17.5.0", "v28.5.2+incompatible"],
  ["rust", "crates.io", "= 0.62", "0.62.0", "0.62.1"],
  ["erlang", "Hex", ">= 1.2.0", "1.2.0", "1.2.0-rc.1"],
  ["swift", "SwiftURL", "<= 1.4", "1.4.0", "1.4.1"],
  ["actions", "GitHub Actions", "= 1.0.0", "v1.0.0", "v1.0.1"],
  ["actions", "GitHub Actions", "<= 45.0.7", "v45.0.7", "v46.0.1"],
  ["pub", "Pub", "<= 0.3.5", "0.3.5", "0.3.5+1"],
  // `= 0` names one release. `>= 0` also covers Go releases below v0.0.0.
  ["maven", "Maven", "= 0", "0", "0-rc1"],
  ["nuget", "NuGet", "= 0", "0.0.0", "0.0.0-rc.1"],
  ["rubygems", "RubyGems", "= 0", "0", "0.0.0.rc1"],
  ["composer", "Packagist", "= 0", "0.0.0", "0.0.0-RC1"],
  ["rust", "crates.io", "= 0", "0.0.0", "0.0.0-rc.1"],
  ["go", "Go", ">= 0, < 0.1.0", "v0.0.0-20190101000000-abcdefabcdef", "v0.1.0"],
])(
  "reads the GitHub %s range %s %s",
  (githubName, ecosystem, range, vulnerable, safe) => {
    const affected = (version: string, range: string) =>
      affectedByFrozenVersion({ ecosystem, name: "example" }, version, [
        githubRange(githubName, range),
      ]);
    expect(affected(vulnerable, range)).toBe(true);
    expect(affected(safe, range)).toBe(false);
    expect(affected("unknown", range)).toBeUndefined();
    expect(affected(vulnerable, "< unknown")).toBeUndefined();
  },
);

test.each([
  // GitHub uses `> 0` in malware advisories. It includes 0.x releases.
  ["> 0", "0.0.1", "0.0.0"],
  ["> 0, <= 5.10.9", "0.9.0", "5.10.10"],
  ["= 12.0", "12.0.0", "12.0.1"],
  ["<= 1.1", "1.1.0", "1.1.1"],
  ["< 0.70", "0.70.0-rc.1", "0.70.0"],
  [">= 6.0, < 7", "6.0.0", "7.0.0"],
  [">= 0, < 1.2", "0.0.0-canary.1", "1.2.0"],
  ["= 1.x || >= 3.0", "1.5.0", "2.0.0"],
])("fills in shortened GitHub npm bounds in %s", (range, vulnerable, safe) => {
  const affected = (version: string) =>
    affectedByFrozenVersion({ ecosystem: "npm", name: "example" }, version, [
      githubRange("npm", range),
    ]);
  expect(affected(vulnerable)).toBe(true);
  expect(affected(safe)).toBe(false);
});

test("ordinary npm constraints keep their partial-version semantics", () => {
  expect(versionInRange("semver", "12.0.1", "= 12.0")).toBe(true);
  expect(versionInRange("semver", "0.9.0", "> 0")).toBe(false);
});

test("a GitHub Pub range leaves the gap before the first patched build inconclusive", () => {
  const pkg = { ecosystem: "Pub", name: "example" };
  const advisory = githubRange("pub", "<= 0.3.5", "0.3.5+1");
  const check = (version: string) =>
    affectedByFrozenVersion(pkg, version, [advisory]);
  expect(check("0.3.5")).toBe(true);
  expect(check("0.3.5+0")).toBeUndefined();
  expect(check("0.3.5+1")).toBe(false);
});

test("GitHub bounds must describe one nonempty interval in either order", () => {
  const matches = (range: string) =>
    affectedByFrozenVersion({ ecosystem: "Maven", name: "example" }, "4", [
      githubRange("maven", range),
    ]);
  const malformed = ["< 99,", "< 99 || > 100", ">= 0, >= 1"];
  const conflicting = ["> 0, >= 1", "< 99, <= 99", "= 1, < 99"];
  const empty = [">= 3, < 2", "<= 2, >= 3", ">= 4, < 4", "> 4, <= 4"];
  for (const range of [...malformed, ...conflicting, ...empty])
    expect(matches(range)).toBeUndefined();
  expect(matches("<= 4, >= 4")).toBe(true);
});

test("conflicting affected and patched versions cannot clear a release", () => {
  const pkg = { ecosystem: "crates.io", name: "example" };
  const before = githubRange("rust", "< 3.3.2", "3.3.3");
  const check = (version: string, ...more: ReturnType<typeof githubRange>[]) =>
    affectedByFrozenVersion(pkg, version, [before, ...more]);
  expect(check("3.3.1")).toBe(true);
  expect(check("3.3.2")).toBeUndefined();
  expect(check("3.3.2", githubRange("rust", "= 3.3.2"))).toBe(true);
  expect(check("3.3.3")).toBe(false);
  const exact = githubRange("rust", "= 3.3.1", "3.3.3");
  expect(
    ["3.3.0", "3.3.1", "3.3.2", "3.3.3"].map((version) =>
      affectedByFrozenVersion(pkg, version, [exact]),
    ),
  ).toEqual([false, true, undefined, false]);
  expect(
    check("4.0.0", githubRange("rust", "<= 4.0.1", "4.0.0")),
  ).toBeUndefined();
  const repository = (patched_versions: string) => ({
    ...before,
    vulnerabilities: [
      {
        ...before.vulnerabilities[0]!,
        first_patched_version: null,
        patched_versions,
      },
    ],
  });
  expect(
    affectedByFrozenVersion(pkg, "3.3.2", [repository(">= 3.3.3")]),
  ).toBeUndefined();
  expect(affectedByFrozenVersion(pkg, "3.3.3", [repository("3.3.3")])).toBe(
    false,
  );
  expect(
    affectedByFrozenVersion(pkg, "4.0.0", [repository("3.3.3, 4.0.1")]),
  ).toBeUndefined();
});

test("Python sink ranges respect release boundaries and local build labels", () => {
  function affected(version: string, range: string) {
    const sink = {
      id: "decode",
      function: "decode",
      package: "sample-codec",
      versionScheme: "pep440",
      affectedVersions: [range],
      preconditions: [],
    };
    return affectedSinkVersion(resolveSink(sink), version, {
      format: "codex-security.sinks/v2",
      cve,
      sinks: [sink],
    });
  }
  expect(affected("2.1+cpu", "==2.1")).toBe(true);
  expect(affected("2.1+cpu", ">=2.1+cpu")).toBeUndefined();
  expect(affected("1.0rc2", ">1.0rc1,<1.1")).toBe(true);
  for (const suffix of ["+cpu", ".post1"]) {
    expect(affected("1.0rc1" + suffix, ">1.0rc1")).toBe(false);
    expect(affected("1.0" + suffix, ">1.0rc1")).toBe(true);
  }
  expect(affected("1.0rc2", "<1.0")).toBe(false);
  expect(affected("1.0.post1", ">1.0")).toBe(false);
  expect(affected("1.0.poſt1", ">1.0")).toBeUndefined();
  expect(affected("1.0+K", "==1.0+k")).toBeUndefined();
  expect(affected("1.0.post1.dev1", "<1.0.post1")).toBe(false);
  expect(affected("1.0.dev1", ">=1.0.dev0,<=1.0")).toBe(true);
  expect(affected("01!1.post0.dev02", ">=1!1.post.dev,<=1!1.post0.dev10")).toBe(
    true,
  );
  expect(affected("1.5", ">=1.0, <2, ")).toBe(true);
  expect(affected("2.0", ">=1.0, <2,")).toBe(false);
  for (const invalid of [",", ",>=1", ">=1,,", ">=1, ,<2,"])
    expect(affected("1.5", invalid)).toBeUndefined();
});

test("a local build of the last affected PyPI release is still affected", () => {
  const closed = ecosystemRange([
    { introduced: "0" },
    { last_affected: "2.1.0" },
  ]);
  const affected = (version: string) =>
    affectedByOsvEntry("PyPI", version, closed);
  expect(affected("2.1.0")).toBe(true);
  expect(affected("2.1.0+cpu")).toBe(true);
  expect(affected("2.1+cu121")).toBe(true);
  expect(affected("2.1.0.post1")).toBe(false);
  expect(affected("2.1.1+cpu")).toBe(false);
  // The same build already matches a listed release.
  const listed = { versions: ["2.1.0"] };
  expect(affectedByOsvEntry("PyPI", "2.1.0+cpu", listed)).toBe(true);
  expect(affected("2.1.0+")).toBeUndefined();
  const localStart = ecosystemRange([
    { introduced: "2.1+cpu" },
    { last_affected: "2.1" },
  ]);
  expect(affectedByOsvEntry("PyPI", "2.1+abc", localStart)).toBe(false);
  expect(affectedByOsvEntry("PyPI", "2.1+cpu", localStart)).toBe(true);
  expect(affectedByOsvEntry("PyPI", "2.2", localStart)).toBe(false);
  const events = [
    { introduced: "0" },
    { last_affected: "2.1+abc" },
    { introduced: "2.1+cpu" },
    { last_affected: "2.1" },
  ];
  for (const order of [events, events.toReversed()])
    expect(affectedByOsvEntry("PyPI", "2.2", ecosystemRange(order))).toBe(
      false,
    );
  // An explicitly labeled endpoint still orders local builds.
  const build = ecosystemRange([
    { introduced: "0" },
    { last_affected: "2.1.0+cpu" },
  ]);
  expect(affectedByOsvEntry("PyPI", "2.1.0+abc", build)).toBe(true);
  expect(affectedByOsvEntry("PyPI", "2.1.0+cpu", build)).toBe(true);
  expect(affectedByOsvEntry("PyPI", "2.1.0+cu121", build)).toBe(false);
  const fixed = ecosystemRange([{ introduced: "0" }, { fixed: "2.1.0" }]);
  expect(affectedByOsvEntry("PyPI", "2.1.0+cpu", fixed)).toBe(false);
});
