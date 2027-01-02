import { mkdir, symlink, writeFile } from "node:fs/promises";
import { dirname, join, relative, toNamespacedPath } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { resolveCodexProfile, type JsonObject } from "../src/config.js";
import { scanSkillConfig } from "../src/scan-skill-paths.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "scan-skill-paths-");

function selection(config: JsonObject) {
  return (resolveCodexProfile(config)["skills"] as JsonObject)[
    "config"
  ] as JsonObject[];
}

function expectRules(
  config: JsonObject,
  user: JsonObject[],
  blocked: JsonObject[],
) {
  const entries = selection(config);
  expect(entries.slice(0, user.length)).toEqual(user);
  expect(entries.slice(user.length)).toEqual(expect.arrayContaining(blocked));
  expect(entries.length).toBe(user.length + blocked.length);
}

async function fixture() {
  const root = await temporaryDirectory();
  const home = join(root, "credential home [fixture]");
  const pluginRoot = join(root, "readable plugin");
  const installedRoot = join(home, "plugins", "cache", "selected", "1.0.0");
  for (const name of ["security-scan", "deep-security-scan"]) {
    const dir = join(pluginRoot, "skills", name);
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, "SKILL.md"), "Fixture workflow");
  }
  await writeFile(
    join(pluginRoot, "skills", "README.md"),
    "Not a skill directory.\n",
  );
  const blocked = ["deep-security-scan", "security-scan"].map((name) => ({
    path: join(installedRoot, "skills", name, "SKILL.md"),
    enabled: false,
  }));
  return { root, home, plugin: { pluginRoot, installedRoot }, blocked };
}

test("appends cache exclusions to the selected profile without sharing rules between scans", async () => {
  const [first, second] = await Promise.all([fixture(), fixture()]);
  const enabled = { ...first.blocked[0]!, enabled: true };
  const user = { name: "custom", enabled: false };
  const defaults = {
    skills: { config: [{ name: "overridden", enabled: true }] },
  };
  const config = {
    ...defaults,
    profile: "selected",
    plugins: { "selected@local": { enabled: true } },
    profiles: {
      selected: { skills: { config: [user, enabled] } },
      unused: defaults,
    },
  };
  const before = structuredClone(config);
  const [a, b] = await Promise.all([
    scanSkillConfig(config, first.plugin, first.home),
    scanSkillConfig(config, second.plugin, second.home),
  ]);
  expectRules(a, [user], first.blocked);
  expect(a).toMatchObject({
    plugins: config.plugins,
    profiles: { unused: defaults },
  });
  const { profiles } = a as typeof config;
  profiles.selected.skills.config[0]!.enabled = true;
  expect(config).toEqual(before);
  expectRules(b, [user, enabled], second.blocked);
});

test("checks credential home containment through directory links", async () => {
  const { root, home, plugin, blocked } = await fixture();
  const alias = join(root, "linked home");
  const linkType = process.platform === "win32" ? "junction" : "dir";
  await mkdir(plugin.installedRoot, { recursive: true });
  await symlink(home, alias, linkType);
  const linkedInstall = join(alias, relative(home, plugin.installedRoot));
  for (const { credentialHome, installedRoot } of [
    { credentialHome: alias, installedRoot: plugin.installedRoot },
    { credentialHome: home, installedRoot: toNamespacedPath(linkedInstall) },
  ]) {
    const actual = await scanSkillConfig(
      {},
      { ...plugin, installedRoot },
      credentialHome,
    );
    expectRules(actual, [], blocked);
  }

  const outsideLink = join(home, "linked plugin");
  await symlink(plugin.pluginRoot, outsideLink, linkType);
  const config = {};
  expect(
    await scanSkillConfig(
      config,
      { ...plugin, installedRoot: outsideLink },
      home,
    ),
  ).toEqual(config);
});

test("leaves plugins outside the credential home and absent skills unchanged", async () => {
  const { root, home, plugin } = await fixture();
  const config: JsonObject = {
    skills: {
      config: [{ path: join(root, "custom", "SKILL.md"), enabled: true }],
    },
  };
  expect(
    await scanSkillConfig(
      config,
      { ...plugin, installedRoot: home + "-sibling" },
      home,
    ),
  ).toEqual(config);
  expect(
    await scanSkillConfig(
      config,
      { ...plugin, pluginRoot: join(root, "missing-skills") },
      home,
    ),
  ).toEqual(config);
});

test("leaves malformed user rules available for native validation", async () => {
  const { home, plugin } = await fixture();
  for (const skills of [false, [], { config: false }, { config: {} }]) {
    const config: JsonObject = {
      profile: "selected",
      profiles: { selected: { skills } },
    };
    expect(
      await scanSkillConfig(structuredClone(config), plugin, home),
    ).toEqual(config);
  }
});

test("replaces only plain cached path rules when a selected profile is applied again", async () => {
  const { home, plugin, blocked } = await fixture();
  const { path } = blocked[0]!;
  const retained: JsonObject[] = [
    { path: { toString: 1 }, enabled: true },
    { path: [path], enabled: false },
    { path, enabled: "invalid" },
    { path },
    { path, name: "ambiguous", enabled: true },
    { path, enabled: true, extra: 1 },
  ];
  const skills = {
    config: [{ path, enabled: true }, ...retained, { path, enabled: false }],
  };
  const config = {
    skills: { config: [{ name: "overridden", enabled: true }] },
    profile: "active",
    profiles: { active: { skills } },
  };
  const first = await scanSkillConfig(config, plugin, home);
  expectRules(first, retained, blocked);
  expect(await scanSkillConfig(first, plugin, home)).toEqual(first);
});

test.each([null, { config: null }])(
  "inherits root rules and aliases when profile skills are %j",
  async (skills) => {
    const { home, plugin, blocked } = await fixture();
    const path = blocked[0]!.path;
    const retained: JsonObject[] = [
      { name: "user-skill", enabled: false },
      { path: `${dirname(path)}/./SKILL.md`, enabled: true },
      { path, enabled: "invalid" },
    ];
    const actual = await scanSkillConfig(
      {
        profile: "active",
        profiles: { active: { skills } },
        skills: { config: [...retained, { path, enabled: true }] },
      },
      plugin,
      home,
    );
    expectRules(actual, retained, blocked);
    expectRules(await scanSkillConfig({ skills }, plugin, home), [], blocked);
  },
);

test("ignores inherited profile names when writing skill rules", async () => {
  const { home, plugin } = await fixture();
  const config = { profile: "__proto__", profiles: {} };
  expect(Object.hasOwn(Object.prototype, "skills")).toBe(false);
  try {
    await scanSkillConfig(config, plugin, home);
    expect(Object.hasOwn(Object.prototype, "skills")).toBe(false);
  } finally {
    Reflect.deleteProperty(Object.prototype, "skills");
  }
});
