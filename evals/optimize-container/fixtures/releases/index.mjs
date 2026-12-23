import assert from "node:assert/strict";
import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { compareReleases } from "../../releases.mjs";

const programBytes = 4 * 1024;
const dictionaryBytes = 8 * 1024;
const cacheBytes = 32 * 1024;

export async function run(ctx) {
  const dir = join(ctx.dir, "build");
  await mkdir(dir);
  await copyFile(
    join(import.meta.dirname, "Dockerfile"),
    join(dir, "Dockerfile"),
  );
  await copyFile(
    new URL("../translation/probe.sh", import.meta.url),
    join(dir, "probe.sh"),
  );
  await writeFile(join(dir, "build-cache"), Buffer.alloc(cacheBytes));
  for (const suffix of ["", "-new"]) {
    const program = `read -r word < /dictionary\nprintf '%s${suffix ? "!" : ""}' "$word"\n#`;
    await writeFile(
      join(dir, "program" + suffix),
      program.padEnd(programBytes),
    );
    const greeting = suffix ? "hola" : "hello";
    await writeFile(
      join(dir, "dictionary" + suffix),
      (greeting + "\n").padEnd(dictionaryBytes),
    );
  }

  // Only the COPY order differs. Each update starts from the same images.
  const targets = ["program-last", "dictionary-last"];
  const probe = (EXPECTED) => ctx.build("probe", dir, { args: { EXPECTED } });
  const candidates = [];
  for (const target of targets) {
    const app = await ctx.build(target, dir);
    candidates.push({ app, dev: app });
  }
  const base = {
    mode: "command",
    source: await ctx.build("source", dir),
    probe: await probe("hello"),
    checks: ["greeting"],
  };
  async function release(name, args, expected) {
    const plan = {
      ...base,
      updatedSource: await ctx.build("source", dir, { args }),
      updateValidation: { probe: await probe(expected), checks: ["greeting"] },
      candidates: [],
    };
    for (const [i, target] of targets.entries()) {
      const updatedApp = await ctx.build(target, dir, { args });
      plan.candidates.push({ ...candidates[i], updatedApp });
    }
    return { name, plan };
  }

  // WORKDIR adds a zero-byte filesystem layer after both files. Metadata
  // before the files also shows zero bytes, so sizing the shared first
  // file on a last-file edit requires the image configuration.
  // Changing the lower layer also invalidates the unchanged upper layer.
  const both = programBytes + dictionaryBytes;
  const costs = {
    program: [programBytes, both],
    dependency: [both, dictionaryBytes],
  };
  const result = await compareReleases(
    [
      await release("program", { PROGRAM: "program-new" }, "hello!"),
      await release("dependency", { DICTIONARY: "dictionary-new" }, "hola"),
    ],
    (name, plan) => ctx.compare(name, plan),
  );
  for (const { name, error } of result.releases)
    if (error) throw new Error(name + ": " + error);
  for (const { name, sourceUpdateBytes, options } of result.releases) {
    assert.deepEqual(
      options.map((pair) => pair.updateBytes),
      costs[name],
    );
    assert.equal(sourceUpdateBytes, costs[name][0] + cacheBytes);
  }
  assert.equal(result.status, "changed");
  assert.deepEqual(
    result.releases.map((r) => r.selected),
    [0, 1],
  );
  return result;
}
