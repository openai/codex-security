import assert from "node:assert/strict";
import { readdir, stat } from "node:fs/promises";
import { join, sep } from "node:path";
import test from "node:test";
import { parse } from "yaml";
import * as z from "zod/v4";
import { hasRequiredFindingText } from "../src/contract-values.ts";
import { readJson, readText } from "./support/json.ts";

const root = join(import.meta.dirname, "../..");
const skills = join(root, "skills");

function yaml(source: string) {
  // The native skill loader enforces YAML's printable character set.
  assert.doesNotMatch(
    source,
    /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ufffe\uffff]/u,
    "YAML contains a non-printable character",
  );
  return parse(source, { version: "1.1" });
}

const nonBlank = z.string().refine(hasRequiredFindingText);
const texts = z.array(nonBlank).min(1);
const https = z.string().startsWith("https://");
const asset = z.string().startsWith("./");

test("plugin manifest describes the plugin and references existing assets", async () => {
  const manifest = z
    .object({
      name: z.literal("codex-security"),
      version: z.string().regex(/^\d+\.\d+\.\d+(?:-alpha)?$/),
      description: nonBlank,
      author: z.strictObject({ name: z.literal("OpenAI") }),
      homepage: https,
      repository: https,
      license: nonBlank,
      keywords: texts,
      apps: z.literal("./.app.json"),
      skills: z.literal("./skills/"),
      mcpServers: z.literal("./.mcp.json"),
      interface: z.object({
        displayName: z.literal("Codex Security"),
        shortDescription: nonBlank,
        longDescription: nonBlank,
        developerName: nonBlank,
        category: nonBlank,
        websiteURL: https,
        privacyPolicyURL: https,
        termsOfServiceURL: https,
        capabilities: texts,
        defaultPrompt: texts,
        brandColor: z.string().regex(/^#[\da-f]{6}$/i),
        screenshots: z.array(z.unknown()),
        composerIcon: asset,
        logo: asset,
      }),
    })
    .parse(await readJson(root, ".codex-plugin/plugin.json"));
  const { composerIcon, logo } = manifest.interface;
  for (const path of [manifest.apps, manifest.mcpServers, composerIcon, logo]) {
    assert.ok((await stat(join(root, path))).isFile(), path);
  }
});

test("skill directories have matching frontmatter and agent interfaces", async (t) => {
  const agent = z.object({
    interface: z.object({
      display_name: nonBlank,
      short_description: nonBlank,
      default_prompt: nonBlank,
    }),
  });
  const { shippedExact } = await readJson(root, "plugin-files.json");
  const shipped = new Set<string>(shippedExact);
  const names = await readdir(skills, { withFileTypes: true });
  const directories = names.filter((entry) => entry.isDirectory());
  assert.ok(directories.length);
  for (const { name } of directories) {
    await t.test(name, async () => {
      const skillPath = `skills/${name}/SKILL.md`;
      const agentPath = `skills/${name}/agents/openai.yaml`;
      for (const path of [skillPath, agentPath]) {
        assert.ok(shipped.has(path), `missing from plugin-files.json: ${path}`);
      }
      const skill = await readText(root, skillPath);
      const frontmatter = /^---\r?\n(.*?)\r?\n---\r?\n/s.exec(skill);
      assert.ok(frontmatter, "missing YAML frontmatter");
      z.strictObject({ name: z.literal(name), description: nonBlank }).parse(
        yaml(frontmatter[1]),
      );
      agent.parse(yaml(await readText(root, agentPath)));
    });
  }
});

test("skill links reference declared apps and include all issue providers", async () => {
  const { apps } = await readJson(root, ".app.json");
  const declared = new Set(
    Object.values<{ id: string }>(apps).map((app) => app.id),
  );
  const trackingLinks = new Set<string>();
  for (const path of await readdir(skills, { recursive: true })) {
    if (!path.endsWith(".md")) continue;
    const markdown = await readText(skills, path);
    for (const [, id] of markdown.matchAll(/app:\/\/([\p{L}\p{N}_-]+)/gu)) {
      assert.ok(declared.has(id), `${path}: undeclared app ${id}`);
      if (path.split(sep).includes("track-findings")) trackingLinks.add(id);
    }
  }
  const providers = [apps.linear.id, apps.github.id, apps.atlassian.id];
  assert.equal(new Set(providers).size, providers.length);
  for (const id of providers) assert.ok(trackingLinks.has(id), id);
  assert.equal(apps.atlassian.id, "asdk_app_6a83901dde988191b3f3cefdcc19acfa");
  assert.deepEqual(apps.atlassian.capabilities.sort(), ["read", "write"]);
});
