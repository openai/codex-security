import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { channel } from "node:diagnostics_channel";
import {
  mkdir,
  readFile,
  realpath,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [installedRoot, consumer] = process.argv.slice(2);
const repository = join(consumer, "owner-repository");
const plugin = join(installedRoot, "_bundled_plugin");
const input = join(
  plugin,
  "examples",
  "legacy-completed-scan",
  "findings.json",
);
const { findings } = JSON.parse(await readFile(input, "utf8"));
await mkdir(join(repository, "src"), { recursive: true });
await writeFile(join(repository, "CODEOWNERS"), "* @reviewer @backup\n");
await writeFile(join(repository, "src", "extract.py"), "pass\n".repeat(48));
const git = (...args) =>
  execFileSync("git", args, { cwd: repository, encoding: "utf8" }).trim();
git("init", "-q");
git("add", ".");
git(
  "-c",
  "user.name=Author",
  "-c",
  "user.email=author@example.test",
  "-c",
  "commit.gpgsign=false",
  "commit",
  "-qm",
  "Add fixture",
);

const scan = JSON.parse(
  execFileSync(
    process.execPath,
    [
      join(plugin, "mcp", "scan-owners.mjs"),
      repository,
      git("rev-parse", "HEAD"),
    ],
    { input: JSON.stringify([findings[0]]), encoding: "utf8" },
  ),
);
const cli = JSON.parse(
  execFileSync(
    process.execPath,
    [
      join(installedRoot, "bin", "codex-security.mjs"),
      "suggest-owners",
      input,
      "--source-root",
      repository,
      "--json",
    ],
    {
      cwd: consumer,
      encoding: "utf8",
      env: { ...process.env, CODEX_HOME: join(consumer, "owner-home") },
    },
  ),
);
assert.deepEqual(
  cli.results[0].suggestions.map(({ owner }) => owner.handle),
  ["reviewer", "backup"],
);
assert.deepEqual(scan.suggestions.slice(0, 2), cli.results[0].suggestions);
assert.equal(scan.suggestions[2].owner.email, "author@example.test");

// This fixture runs in its own Node process against the installed archive.
// Keep the explicit environment clean. Revision lookup uses the ambient PATH.
if (process.platform !== "win32") {
  const fromDist = (name) =>
    import(pathToFileURL(join(installedRoot, "dist", name)).href);
  const { withProtectedExecutableRoots, resolveTrustedExecutable } =
    await fromDist("trusted-executable.js");
  const { ownerPlugin } = await fromDist("owner-plugin.js");
  const { writeScanOwnerSuggestions } = await fromDist(
    "scan-owner-suggestions.js",
  );
  const environment = { ...process.env };
  const systemGit = await resolveTrustedExecutable("git", environment, []);
  assert.ok(systemGit);
  const sibling = join(await realpath(consumer), "other-selected-root");
  await mkdir(sibling);
  const alias = join(sibling, "git");
  await symlink(systemGit.executable, alias);
  const revision = git("rev-parse", "HEAD");
  const resolver = await ownerPlugin();
  const result = {
    manifest: {
      scan: { status: "completed", target: { kind: "git_revision", revision } },
    },
    findings: { findings: [] },
    scanDir: consumer,
  };
  let writes = 0;
  const writer = {
    async restore() {
      writes++;
    },
  };
  // Observe actual child paths, not just the eventual error. Node publishes
  // at construction, so inspect spawnfile after each operation completes.
  const children = [];
  const observe = ({ process: child }) => children.push(child);
  const usedAlias = () => children.some((child) => child.spawnfile === alias);
  const launches = channel("child_process");
  launches.subscribe(observe);
  try {
    process.env.PATH = sibling;
    // Prove the alias works with the same ambient PATH outside the campaign.
    assert.deepEqual(
      await resolver.findingsAtScanRevision(repository, revision, []),
      [],
    );
    assert.ok(usedAlias());
    children.length = 0;
    await withProtectedExecutableRoots([repository, sibling], async () => {
      await assert.rejects(
        writeScanOwnerSuggestions(repository, result, writer, { environment }),
        /checkout does not match the completed scan revision/,
      );
    });
    assert.equal(usedAlias(), false);
    assert.equal(writes, 0);

    // A trusted fallback must work without launching Git via the alias.
    process.env.PATH = sibling + ":" + (environment.PATH ?? "");
    await withProtectedExecutableRoots([repository, sibling], () =>
      writeScanOwnerSuggestions(repository, result, writer, { environment }),
    );
    assert.equal(usedAlias(), false);
    assert.equal(writes, 1);
  } finally {
    launches.unsubscribe(observe);
    if (environment.PATH === undefined) delete process.env.PATH;
    else process.env.PATH = environment.PATH;
  }
}
