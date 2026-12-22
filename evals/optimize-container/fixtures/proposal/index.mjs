import assert from "node:assert/strict";
import { readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { prepare, releaseCheck } from "../translation/index.mjs";

const fixture = (name) =>
  readFile(new URL("../translation/" + name, import.meta.url), "utf8");
const files = ["NOTICE", "dict", "es", "build-cache", "say.sh", "diagnose.sh"];

export async function layoutPrompt(instructions) {
  return [
    "Propose a smaller production image and a working development image. A separate evaluator will build them. Do not use tools or claim verification.",
    instructions,
    "This application ships a new say.sh each release. Keep production, shared storage and refresh costs low. Preserve all behavior and NOTICE. The public smoke test runs en and expects hello.",
    (await fixture("Dockerfile")).split("FROM base AS missing")[0].trim(),
    "Contents of say.sh:\n" + (await fixture("say.sh")).trim(),
    "dict is 8 MiB, es is 4 KiB, NOTICE is 13 bytes and build-cache is a 2 MiB compiler cache. The new diagnose.sh runs the version command and must be added in dev.",
    'Return only JSON with "app" and "dev" arrays. Each contains ordered groups of filenames, one group per COPY into /. App starts from base. Dev starts from app and adds its own files. Use each filename at most once. Available files: ' +
      files.join(", ") +
      ".",
  ].join("\n\n");
}

// The proposer controls file selection and grouping. Only fixture-owned
// instructions and exact, single-use filenames can reach the builder.
export function layoutDockerfile(answer) {
  assert(
    answer && Object.keys(answer).length === 2,
    "Expected app and dev layouts",
  );
  const remaining = new Set(files);
  function copies(groups) {
    assert(Array.isArray(groups) && groups.length, "Expected COPY groups");
    return groups.map((group) => {
      assert(Array.isArray(group) && group.length, "Expected a nonempty COPY");
      for (const file of group)
        assert(remaining.delete(file), "Unknown or repeated fixture file");
      return "COPY --chmod=644 " + group.join(" ") + " /";
    });
  }
  const app = copies(answer.app);
  assert(
    !remaining.has("say.sh") && !remaining.has("NOTICE"),
    "Missing program or notice",
  );
  assert(remaining.has("diagnose.sh"), "Keep the diagnostic in dev");
  const dev = copies(answer.dev);
  assert(!remaining.has("diagnose.sh"), "Missing dev diagnostic");
  return [
    "FROM base AS app",
    ...app,
    "FROM app AS dev",
    ...dev,
    "FROM app AS production",
    "",
  ].join("\n");
}

export async function run(ctx) {
  const layout = JSON.parse(await readFile(process.env.LAYOUT_FILE, "utf8"));
  const stages = layoutDockerfile(layout);
  await ctx.save("layout", layout);
  const { dir, update } = await prepare(ctx);
  const dockerfile = join(dir, "Dockerfile.proposal");
  const base = (await fixture("Dockerfile")).split("FROM base AS source")[0];
  await writeFile(dockerfile, base + stages);

  const build = (target) => ctx.build(target, dir, { dockerfile });
  const source = await ctx.build("source", dir);
  const app = await build("app");
  const dev = await build("dev");
  for (const id of [source, app, dev])
    assert.equal(await ctx.command(id, "version"), "v1");
  assert.equal(await ctx.execute(dev, ["/diagnose.sh"], "/bin/sh"), "v1");
  await update();
  const updatedSource = await ctx.build("source", dir);
  const updatedApp = await build("app");
  for (const id of [updatedSource, updatedApp])
    assert.equal(await ctx.command(id, "version"), "v2");
  await ctx.save("proposal", [{ app, dev, updatedApp }]);

  const workload = async (language, EXPECTED) => ({
    args: [language],
    checks: ["greeting"],
    probe: await ctx.build("probe", dir, { args: { EXPECTED } }),
  });
  const report = await ctx.compare("final", {
    mode: "command",
    source,
    updatedSource,
    updateValidation: await releaseCheck(ctx, dir),
    proposal: "proposal.json",
    ...(await workload("en", "hello")),
    validation: [await workload("es", "hola")],
  });
  assert.ifError(report.error);
  assert.ifError(report.source.error);
  assert.equal(report.source.updateValidation.verified, true);
  const [pair] = report.candidates;
  assert.equal(pair.id, app);
  assert.equal(pair.dev, dev);
  assert.equal(pair.layerCosts.update.app, updatedApp);
  // Check the CLI against the files in the fixture. Changing say.sh
  // invalidates its entire COPY and every layer above it.
  const sizes = {};
  for (const name of files) sizes[name] = (await stat(join(dir, name))).size;
  const bytes = (names) => names.reduce((sum, name) => sum + sizes[name], 0);
  const appFiles = layout.app.flat();
  const firstChange = layout.app.findIndex((group) => group.includes("say.sh"));
  const updateBytes = bytes(layout.app.slice(firstChange).flat());
  const saved = bytes(files) - sizes["diagnose.sh"] - bytes(appFiles);
  const compatible = appFiles.includes("dict") && appFiles.includes("es");
  const joint = saved - bytes(layout.dev.flat());
  const refreshed = saved + sizes["say.sh"] - updateBytes;
  const accept = compatible && saved > 0 && joint >= 0 && refreshed >= 0;
  assert.equal(pair.savedBytes, saved);
  assert.equal(pair.layerCosts.update.appBytes, updateBytes);
  assert.equal(pair.compatible, compatible, pair.error);
  if (compatible) {
    assert.equal(pair.updateValidation.verified, true);
    assert.equal(pair.savings.pairSavedBytes, joint);
    assert.equal(pair.savings.afterOneUpdateSavedBytes, refreshed);
  } else if (!appFiles.includes("dict")) {
    assert.match(pair.deployments[0].status, /^exited [1-9]\d* false$/);
  } else {
    const [spanish] = pair.validation[0].deployments;
    assert.equal(spanish.status, "exited 0 false");
    assert.deepEqual(spanish.failed, ["greeting"]);
  }
  assert.deepEqual(report.selected, accept ? pair : null);
  return {
    selected: report.selected ? "proposal" : "keep",
    compatible: pair.compatible,
    savedBytes: pair.savedBytes,
    updateBytes: pair.layerCosts.update.appBytes,
    savings: pair.savings,
    error: pair.error,
  };
}
