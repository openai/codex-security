import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, posix, sep } from "node:path";
import { expect, test } from "bun:test";
import { parse } from "yaml";
import { PLUGIN_ROOT } from "./plugin-root.js";

function pluginJson(path: string) {
  return JSON.parse(readFileSync(join(PLUGIN_ROOT, path), "utf8"));
}

const { apps } = pluginJson(".app.json") as {
  apps: Record<
    string,
    {
      id: string;
      required?: boolean;
      category?: string;
      capabilities?: string[];
    }
  >;
};
const { mcpServers } = pluginJson(".mcp.json");

test("the packaged plugin declares metadata and includes its assets", () => {
  const manifest = pluginJson(".codex-plugin/plugin.json");
  expect(manifest).toMatchObject({
    name: "codex-security",
    author: { name: "OpenAI" },
    apps: "./.app.json",
    skills: "./skills/",
    mcpServers: "./.mcp.json",
  });
  expect(manifest.version).toMatch(/^\d+\.\d+\.\d+(?:-alpha)?$/u);
  for (const field of ["description", "license"])
    expect(manifest[field]).toMatch(/\S/u);
  for (const field of ["homepage", "repository"])
    expect(manifest[field]).toMatch(/^https:\/\//u);
  const display = manifest.interface;
  expect(display.displayName).toBe("Codex Security");
  expect(display.brandColor).toMatch(/^#[0-9a-f]{6}$/iu);
  expect(Array.isArray(display.screenshots)).toBe(true);
  for (const field of [
    "shortDescription",
    "longDescription",
    "developerName",
    "category",
  ])
    expect(display[field]).toMatch(/\S/u);
  for (const field of ["websiteURL", "privacyPolicyURL", "termsOfServiceURL"])
    expect(display[field]).toMatch(/^https:\/\//u);
  for (const values of [
    manifest.keywords,
    display.capabilities,
    display.defaultPrompt,
  ]) {
    expect(Array.isArray(values)).toBe(true);
    expect(values.length).toBeGreaterThan(0);
    for (const value of values) expect(value).toMatch(/\S/u);
  }
  for (const path of [display.composerIcon, display.logo]) {
    expect(path).toStartWith("./");
    expect(statSync(join(PLUGIN_ROOT, path)).isFile()).toBe(true);
  }
});

const source = new URL("../../../plugins/codex-security/", import.meta.url);
const shipped = new Set<string>(
  JSON.parse(readFileSync(new URL("plugin-files.json", source), "utf8"))
    .shippedExact,
);

test("all source skills ship with matching frontmatter and agent interfaces", () => {
  const skills = readdirSync(new URL("skills/", source), {
    withFileTypes: true,
  })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name);
  expect(skills).toContain("cloud-findings");
  for (const name of skills) {
    const skill = "skills/" + name + "/SKILL.md";
    const agent = "skills/" + name + "/agents/openai.yaml";
    for (const file of [skill, agent]) expect(shipped, file).toContain(file);
    const text = readFileSync(join(PLUGIN_ROOT, skill), "utf8");
    const header = /^---\r?\n(.*?)\r?\n---\r?\n/su.exec(text);
    expect(header, skill).not.toBeNull();
    expect(parse(header![1]!), skill).toEqual({
      name,
      description: expect.stringMatching(/\S/u),
    });
    const { interface: ui } = parse(
      readFileSync(join(PLUGIN_ROOT, agent), "utf8"),
    );
    for (const field of ["display_name", "short_description", "default_prompt"])
      expect(ui[field], agent + " " + field).toMatch(/\S/u);
  }
});

const library = "skills/security-references/assets/";

test("the reference skill mirrors the plugin’s shared files", () => {
  const shared = [...shipped].filter((path) =>
    /^(references|schemas|examples|templates)\//u.test(path),
  );
  const copies = [...shipped].filter((path) => path.startsWith(library));
  expect(copies.sort()).toEqual(shared.map((path) => library + path).sort());
  for (const path of shared) {
    expect(readFileSync(join(PLUGIN_ROOT, library, path)), path).toEqual(
      readFileSync(join(PLUGIN_ROOT, path)),
    );
  }
});

test("single-skill readers can follow external references in skills and shared guides", () => {
  for (const path of shipped) {
    if (!path.endsWith(".md") || path.startsWith("skills/security-references/"))
      continue;
    const skill = /^skills\/[^/]+\//u.exec(path)?.[0];
    const markdown = readFileSync(join(PLUGIN_ROOT, path), "utf8");
    const links =
      /(?:\]\(|`)((?:\.\.\/|schemas\/|<plugin_dir>\/)[\w./-]+\.(?:md|json))/gu;
    for (const [, link] of markdown.matchAll(links)) {
      const target = link!.startsWith("../")
        ? posix.join(posix.dirname(path), link!)
        : link!.replace("<plugin_dir>/", "");
      if (skill && !target.startsWith(skill)) {
        const entry = readFileSync(
          join(PLUGIN_ROOT, skill, "SKILL.md"),
          "utf8",
        );
        expect(entry, path).toContain("$codex-security:security-references");
      }
      const resource = target.startsWith("skills/") ? target : library + target;
      expect(shipped, `${path} -> ${link}`).toContain(resource);
    }
  }
});

test("hosted connectors are optional and security access uses the plugin MCP server", () => {
  expect(apps["codex-security-cloud"]).toMatchObject({
    id: "connector_openai_defense_factory",
    category: "Code Hosting & Security Findings",
  });
  expect(apps).not.toHaveProperty("codex-security-access");
  for (const app of Object.values(apps)) {
    expect(app.required).toBe(false);
    expect(app.id).not.toBe("connector_openai_codex_security_access");
  }
  expect(mcpServers["codex-security"].env_vars).toContain(
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
  );
  expect(mcpServers).not.toHaveProperty("codex-security-access");
});

test("skill links name declared connectors and tracking covers each issue provider", () => {
  const declared = new Set(Object.values(apps).map((app) => app.id));
  const tracking = new Set<string>();
  const root = join(PLUGIN_ROOT, "skills");
  for (const path of readdirSync(root, { recursive: true, encoding: "utf8" })) {
    if (!path.endsWith(".md")) continue;
    const markdown = readFileSync(join(root, path), "utf8");
    for (const [, id] of markdown.matchAll(/app:\/\/([\w-]+)/gu)) {
      expect(declared, path).toContain(id!);
      if (path.split(sep)[0] === "track-findings") tracking.add(id!);
    }
  }
  const providers = ["linear", "github", "atlassian"].map(
    (name) => apps[name]!.id,
  );
  expect(new Set(providers).size).toBe(providers.length);
  for (const id of providers) expect(tracking).toContain(id);
  expect(apps["atlassian"]!.id).toBe(
    "asdk_app_6a83901dde988191b3f3cefdcc19acfa",
  );
  expect(apps["atlassian"]!.capabilities?.toSorted()).toEqual([
    "read",
    "write",
  ]);
});
