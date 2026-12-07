import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { workflow } from "./support/workflow.js";
import {
  checkCooldown,
  cooldownDays,
  configuredFeatureChanges,
  featuresToCheck,
  publicationTime,
} from "../scripts/check-devcontainer-cooldown.mts";

const digest = `sha256:${"a".repeat(64)}`;
const oldDigest = `sha256:${"b".repeat(64)}`;
const name = "ghcr.io/example/features/node:2";
const feature = {
  version: "2.1.1",
  resolved: `ghcr.io/example/features/node@${digest}`,
  integrity: digest,
};
const previous = {
  features: {
    [name]: {
      version: "2.1.0",
      resolved: `ghcr.io/example/features/node@${oldDigest}`,
      integrity: oldDigest,
    },
  },
};
const current = { features: { [name]: feature } };
const published = new Date("2026-01-01T12:00:00.000Z");
test("identifies malformed feature declarations before checking registry pins", async () => {
  await using root = await scopedTemporaryDirectory("cooldown-");
  await mkdir(join(root.path, ".devcontainer"));
  const path = ".devcontainer/devcontainer.json";
  const lock = ".devcontainer/devcontainer-lock.json";
  await writeFile(join(root.path, lock), "{");
  for (const [file, source, diagnostic] of [
    [path, '{"features": { "feature": {}": {} }}', "JSON5:"],
    [path, "[]", "expected a configuration object"],
    [path, '{"features": []}', "features must be an object"],
    [path, '{"features": null}', "features must be an object"],
    [lock, "{", ""],
    [lock, "null", "expected a configuration object"],
    [lock, '{"features": []}', "features must be an object"],
  ] as const) {
    if (file === lock) await writeFile(join(root.path, path), "{}");
    await writeFile(join(root.path, file), source);
    await expect(
      configuredFeatureChanges(root.path, 7, () => previous, [file]),
    ).rejects.toThrow(`${file}: ${diagnostic}`);
  }
});

test("selects a changed Ona pin against its own previous lock and enforces the cooldown boundary", async () => {
  await using root = await scopedTemporaryDirectory("cooldown-");
  for (const dir of [".devcontainer", ".ona"]) {
    const directory = join(root.path, dir);
    await mkdir(directory);
    await writeFile(
      join(directory, "devcontainer.json"),
      `{
      // Only registry dependencies have publication times.
      "features": { "${name}": {}, "./local-feature": {}, },
    }`,
    );
    await writeFile(
      join(directory, "devcontainer-lock.json"),
      JSON.stringify(current),
    );
  }
  const changes = await configuredFeatureChanges(
    root.path,
    7,
    (path) => (path === ".ona/devcontainer-lock.json" ? previous : current),
    [".ona/devcontainer-lock.json"],
  );
  const pins: [string, typeof feature][] = [[name, feature]];
  expect(changes).toEqual([
    { manifestPath: ".ona/devcontainer.json", features: pins },
  ]);
  // A repaired lock has no reliable previous digests. Verify every configured pin.
  const repaired = await configuredFeatureChanges(
    root.path,
    7,
    (path) => JSON.parse(path.startsWith(".ona/") ? "{" : "null"),
    [],
  );
  expect(repaired.map((entry) => entry.features)).toEqual([pins, pins]);
  const check = (now: Date) =>
    checkCooldown(changes[0]!.features, 7, async () => published, now);
  const eligible = new Date("2026-01-08T12:00:00.000Z");
  await expect(check(eligible)).resolves.toHaveLength(1);
  await expect(check(new Date(eligible.getTime() - 1))).rejects.toThrow(
    "2026-01-08T12:00:00.000Z",
  );

  expect(
    await configuredFeatureChanges(root.path, 7, () => current, [
      ".github/dependabot.yml",
    ]),
  ).toEqual([
    { manifestPath: ".devcontainer/devcontainer.json", features: pins },
    { manifestPath: ".ona/devcontainer.json", features: pins },
  ]);
  await rm(join(root.path, ".ona/devcontainer-lock.json"));
  await expect(
    configuredFeatureChanges(root.path, 7, () => current, []),
  ).rejects.toThrow("matching lockfile entry");
});

test("disabling the cooldown bypasses both lock and registry lookups", async () => {
  await using root = await scopedTemporaryDirectory("cooldown-");
  const lookup = () => {
    throw new Error("Unexpected lookup");
  };
  expect(await configuredFeatureChanges(root.path, 0, lookup, [])).toEqual([]);
  expect(await checkCooldown([[name, feature]], 0, lookup)).toEqual([]);
});

test("requires lockfile coverage of the configured tag, resource and immutable digest", () => {
  expect(() =>
    featuresToCheck(previous, current, ["ghcr.io/example/features/node:3"], []),
  ).toThrow("matching lockfile entry");
  const pinned = `ghcr.io/example/features/node@${oldDigest}`;
  for (const [key, lock] of [
    [name, { ...feature, integrity: oldDigest }],
    [name, { ...feature, resolved: `ghcr.io/other/unrelated@${digest}` }],
    [pinned, feature],
  ] as const) {
    expect(() =>
      featuresToCheck(current, { features: { [key]: lock } }, [key], []),
    ).toThrow("same immutable digest");
  }
});

test("uses the configured devcontainer cooldown rather than another ecosystem or a hardcoded value", () => {
  expect(
    cooldownDays(`updates:
  - package-ecosystem: npm
    cooldown:
      default-days: 10
  - package-ecosystem: devcontainers
    cooldown:
      default-days: 3
`),
  ).toBe(3);
  expect(() => cooldownDays("updates: []")).toThrow("cooldown.default-days");
});

test("checks new and changed digests, including rollback pins, and skips unchanged or deleted entries", () => {
  expect(featuresToCheck({ features: {} }, current, [name], [])).toEqual([
    [name, feature],
  ]);
  expect(featuresToCheck(current, previous, [name], [])).toEqual([
    [name, previous.features[name]],
  ]);
  expect(featuresToCheck(previous, current, [], [])).toEqual([]);
  const mismatched = {
    features: { [name]: { ...feature, resolved: "other" } },
  };
  expect(featuresToCheck(mismatched, current, [name], [])).toEqual([
    [name, feature],
  ]);
});

test.each([
  ".devcontainer/devcontainer.json",
  ".ona/devcontainer.json",
  ".github/workflows/node-ci.yml",
  "sdk/typescript/scripts/check-devcontainer-cooldown.mts",
])("validates existing pins when %s changes", (path) => {
  expect(featuresToCheck(current, current, [name], [path])).toEqual([
    [name, feature],
  ]);
});

test("finds the exact immutable digest across GitHub Packages pages", async () => {
  const requests: string[] = [];
  const result = await publicationTime(
    name,
    feature,
    "synthetic-package-token",
    async (url, init) => {
      requests.push(url);
      expect(new Headers(init.headers).get("Authorization")).toBe(
        "Bearer synthetic-package-token",
      );
      if (requests.length === 1) {
        return Response.json(
          [
            {
              name: oldDigest,
              created_at: "2020-01-01T00:00:00Z",
              metadata: { container: { tags: [feature.version] } },
            },
          ],
          {
            headers: {
              link: '<https://api.github.com/packages?page=2>; rel="next"',
            },
          },
        );
      }
      return Response.json([
        { name: digest, created_at: published.toISOString() },
      ]);
    },
  );
  expect(result).toEqual(published);
  expect(requests).toEqual([
    "https://api.github.com/orgs/example/packages/container/features%2Fnode/versions?per_page=100&page=1",
    "https://api.github.com/orgs/example/packages/container/features%2Fnode/versions?per_page=100&page=2",
  ]);
});

test.each([undefined, "not a timestamp"])(
  "rejects a matching version with publication time %s",
  async (created_at) => {
    await expect(
      publicationTime(name, feature, "synthetic-package-token", async () =>
        Response.json([{ name: digest, created_at }]),
      ),
    ).rejects.toThrow("no valid created_at");
  },
);

test("does not substitute a tagged version for an unavailable digest or hide API errors", async () => {
  await expect(
    publicationTime(name, feature, "synthetic-package-token", async () =>
      Response.json([{ name: oldDigest, created_at: published.toISOString() }]),
    ),
  ).rejects.toThrow("exact digest");
  await expect(
    publicationTime(
      name,
      feature,
      "synthetic-package-token",
      async () =>
        new Response("read:packages permission is required", { status: 403 }),
    ),
  ).rejects.toThrow("HTTP 403: read:packages permission is required");
});

test("runs the guard with package metadata access inside the existing required checks", () => {
  const { jobs } = workflow("node-ci");
  const job = jobs["static-checks"]!;
  const steps = job.steps!;
  const index = steps.findIndex(
    (step) => step.name === "Check devcontainer dependency cooldown",
  );
  expect(index).toBeGreaterThan(
    steps.findIndex((step) => step.name === "Install dependencies"),
  );
  expect(steps[index]!.run).toContain(
    "sdk/typescript/scripts/check-devcontainer-cooldown.mts",
  );
  expect(steps[index]!.env).toEqual({ GH_TOKEN: "${{ github.token }}" });
  expect(job.permissions).toEqual({ contents: "read", packages: "read" });
  expect(steps[0]!.with?.["fetch-depth"]).toBe(2);
});
