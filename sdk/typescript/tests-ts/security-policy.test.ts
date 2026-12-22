import { gitText } from "./support/shell.js";
import { execFileSync } from "node:child_process";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, expect, spyOn, test } from "bun:test";
import * as artifactExport from "../src/artifact-export.js";
import * as policyDiff from "../src/security-policy-diff.js";
import {
  inspectSecurityPolicySources,
  readSecurityPolicy,
  resolveSecurityPolicyTarget,
  securityPolicyDiff,
  securityPolicyProtectedRoots,
} from "../src/security-policy.js";
import { preparePersistentOutputRoot } from "../src/runtime.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import {
  POLICY,
  createPolicyWorktree,
  createPolicyTestFixtures,
  policyCheckpoint,
  policyGit,
  policyGitDirectory,
  stageResult,
} from "./support/security-policy.js";

const { fixture, cleanup } = createPolicyTestFixtures();
afterEach(cleanup);

const windows = process.platform === "win32";
const dirLink = windows ? "junction" : "dir";
type Fixture = Awaited<ReturnType<typeof fixture>>;
const guidance = (root: string) => join(root, "SECURITY.md");
const policy = (root: string, contents = POLICY) =>
  writeFile(guidance(root), contents);
const inspect = async (repo: string, scope?: string) =>
  inspectSecurityPolicySources(await resolveSecurityPolicyTarget(repo, scope));
const projection = (f: Fixture) => join(f.outputDir, "threatmodel.md");
const init = (repo: string, ...args: string[]) =>
  policyGit(repo, "init", "--quiet", ...args);
const model = stageResult("threat_model").markdown;

function nodeModule(name: string, root: string) {
  const source = new URL("../src/" + name + ".ts", import.meta.url);
  const output = join(root, name + ".mjs");
  // In-process Bun builds can misread dependency files on macOS.
  execFileSync(process.execPath, [
    "build",
    fileURLToPath(source),
    "--target=node",
    "--format=esm",
    "--define",
    "import.meta.url=" + JSON.stringify(source.href),
    "--outfile=" + output,
  ]);
  return pathToFileURL(output).href;
}

test("a directory swap inside threat-model export cannot redirect publication", async () => {
  const f = await fixture();
  const archived = join(f.root, "archived");
  const project = artifactExport.writeThreatModel;
  using _export = spyOn(
    artifactExport,
    "writeThreatModel",
  ).mockImplementationOnce(async (...args) => {
    await rename(f.outputDir, archived);
    // An identical manifest is valid, but it belongs to a different directory.
    await cp(archived, f.outputDir, { recursive: true });
    return project(...args);
  });
  await expect(f.generate()).rejects.toThrow("Policy output directory changed");
  expect(await readdir(f.outputDir)).not.toContain("threatmodel.md");
  expect(await readdir(archived)).not.toContain("threatmodel.md");
});

test("stores policy drafts separately from scans and rejects linked state children", async () => {
  const f = await fixture();
  const state = join(f.root, "state");
  const directory = await preparePersistentOutputRoot(
    state,
    "policies",
    "sample project",
  );
  expect(directory).toBe(join(state, "policies", "sample-project"));
  if (process.platform !== "win32")
    expect((await stat(directory)).mode & 0o777).toBe(0o700);
  await symlink(
    f.repository,
    join(state, "policies", "linked"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(
    preparePersistentOutputRoot(state, "policies", "linked"),
  ).rejects.toThrow("Persistent policy output must use real directories");
  expect(await readdir(f.repository)).toEqual([]);
});

test("generation batches owner questions, carries evidence to later stages and saves deduplicated review notes", async () => {
  const f = await fixture();
  const before = "Report privately.";
  await policy(f.repository, before);
  const reporting = join(f.repository, ".github");
  await mkdir(reporting);
  await symlink("../SECURITY.md", guidance(reporting), "file");
  const questions = [
    "Public?",
    "Who deploys?",
    "Who can read backups?",
    "Operators?",
    "Tenants?",
    "Who owns login?",
    "Retention?",
  ];
  const batches: string[][] = [];
  const draft = await f.generate({
    answerQuestions: async (batch) => {
      batches.push([...batch]);
      return ["First answer", undefined, "Last answer"][batches.length - 1];
    },
    run: async (stage, prompt) => {
      expect(prompt).toContain("Synthetic inherited guidance");
      if (stage === "architecture")
        return {
          ...stageResult(stage),
          questions,
          reviewNotes: ["Operator boundary"],
        };
      expect(await readFile(join(f.outputDir, "project-spec.md"), "utf8")).toBe(
        stageResult("architecture").markdown,
      );
      for (const question of questions) expect(prompt).toContain(question);
      expect(prompt).toContain("Operator boundary");
      expect(prompt).toContain(
        JSON.stringify([
          { questions: questions.slice(0, 3), answer: "First answer" },
          { questions: ["Retention?"], answer: "Last answer" },
        ]),
      );
      if (stage === "threat_model")
        return {
          ...stageResult(stage),
          questions: ["Isolated backups?"],
          reviewNotes: ["Check backups"],
        };
      expect(await readFile(projection(f), "utf8")).toContain(model);
      expect(prompt).toContain("Isolated backups?");
      expect(prompt).toContain("Check backups");
      return {
        ...stageResult(stage),
        questions: ["Check scope", "Confirm access"],
        reviewNotes: ["Check scope"],
      };
    },
  });
  expect(batches).toEqual([
    questions.slice(0, 3),
    questions.slice(3, 6),
    ["Retention?"],
  ]);
  const notes = [
    "Check scope",
    "Confirm access",
    "Operator boundary",
    ...questions,
    "Check backups",
    "Isolated backups?",
  ];
  expect(draft.reviewNotes).toEqual(notes);
  expect(await policyCheckpoint(f)).toMatchObject({
    reviewNotes: notes,
    status: "completed",
  });
  expect(await readFile(guidance(reporting), "utf8")).toBe(before);
  expect(draft.previousContent).toBe(before);
  expect(await readFile(draft.draftPath, "utf8")).toBe(POLICY);
  if (!windows) expect((await stat(draft.draftPath)).mode & 0o777).toBe(0o600);
});
const maskTest =
  "policy evidence remains editable with owner read and write masked off";
test(maskTest, async () => {
  if (runTestInSubprocess(import.meta.path, maskTest)) return;
  const f = await fixture();
  const previous = process.umask(0o600);
  try {
    await f.generate();
  } finally {
    process.umask(previous);
  }
  for (const name of [
    "SECURITY.md",
    "previous-SECURITY.md",
    "project-spec.md",
    "threatmodel.md",
    "policy-draft.json",
  ]) {
    expect(
      (await stat(join(f.outputDir, name))).mode & (windows ? 0o600 : 0o777),
    ).toBe(0o600);
  }
});

test("a nested Git checkout losing its marker invalidates its policy binding", async () => {
  const f = await fixture();
  init(f.repository);
  const nested = join(f.repository, "component");
  await mkdir(nested);
  init(nested);
  const target = await resolveSecurityPolicyTarget(nested);
  await expect(
    f.generate({
      path: "component",
      run: async (stage) => {
        if (stage === "policy")
          await rename(join(nested, ".git"), join(f.root, "previous"));
        return stageResult(stage);
      },
    }),
  ).rejects.toThrow("Git metadata changed");
  expect(await policyCheckpoint(f)).toMatchObject({
    status: "threat_model_ready",
    threatModel: { content: model },
  });
  await expect(securityPolicyProtectedRoots(target)).rejects.toThrow(
    "Git metadata changed",
  );
});

test.each([false, true])(
  "requires a matching worktree for selected Git metadata (separate=%s)",
  async (separate) => {
    const f = await fixture();
    const metadata = separate
      ? join(f.root, "git-data")
      : join(f.repository, ".git");
    init(f.repository, ...(separate ? ["--separate-git-dir", metadata] : []));
    const resolve = () => resolveSecurityPolicyTarget(f.repository);
    if (separate) await expect(resolve()).rejects.toThrow("core.worktree");
    await expect(
      resolveSecurityPolicyTarget(join(metadata, "refs", "heads")),
    ).rejects.toThrow("inside Git metadata");
    if (!separate)
      await expect(
        resolveSecurityPolicyTarget(f.repository, ".git/refs/heads"),
      ).rejects.toThrow("inside Git metadata");
    const sibling = join(f.root, "sibling");
    await mkdir(sibling);
    policyGit(
      f.repository,
      "config",
      "core.worktree",
      separate ? f.root : sibling,
    );
    await expect(resolve()).rejects.toThrow(
      "does not match the selected checkout",
    );
    policyGit(f.repository, "config", "core.worktree", f.repository);
    expect((await resolve()).targetPath).toBe(guidance(f.repository));
  },
);

test("separate metadata under a checkout is excluded from both policy search and reporting paths", async () => {
  const f = await fixture();
  const parent = join(f.repository, ".metadata");
  const child = join(f.repository, "component");
  const metadata = join(f.repository, "docs");
  init(f.repository, "--separate-git-dir", parent);
  await mkdir(child);
  init(child, "--separate-git-dir", metadata);
  policyGit(child, "config", "core.worktree", child);
  for (const root of [
    f.repository,
    child,
    parent,
    metadata,
    join(metadata, "refs/heads"),
  ])
    await policy(root);
  const inventory = await inspect(f.repository);
  expect(inventory.policyPaths).toEqual([
    "SECURITY.md",
    "component/SECURITY.md",
  ]);
  expect(inventory.gitMetadataPaths).toEqual(
    expect.arrayContaining([parent, metadata]),
  );
});

test("detached or malformed Git directories remain protected beside ordinary source with Git-like names", async () => {
  const f = await fixture();
  init(f.repository);
  const metadata: string[] = [];
  for (const kind of ["detached", "explicit", "malformed"]) {
    const path = join(f.repository, kind);
    init(f.repository, "--bare", path);
    policyGit(path, "config", "core.bare", "false");
    if (kind === "explicit")
      policyGit(path, "config", "core.worktree", f.repository);
    if (kind === "malformed")
      await writeFile(join(path, "config"), "[malformed config\n");
    await policy(path);
    metadata.push(path);
  }
  for (const [file, contents, alias] of [
    ["HEAD", "application header"],
    ["header", "linked application header", "HEAD"],
    ["config", "[app]\nname = example\n"],
    ["app.config", "[app]\nname = example\n", "config"],
  ] as const) {
    const dir = join(f.repository, "source-" + file);
    await mkdir(join(dir, "objects"), { recursive: true });
    await mkdir(join(dir, "refs"));
    await writeFile(join(dir, file), contents);
    if (alias) await symlink(join(dir, file), join(dir, alias), "file");
    if ((alias ?? file) === "HEAD") await mkdir(join(dir, "commondir"));
    await policy(join(dir, "objects"));
  }
  const inventory = await inspect(f.repository);
  expect(inventory.policyPaths).toEqual([
    "source-HEAD/objects/SECURITY.md",
    "source-app.config/objects/SECURITY.md",
    "source-config/objects/SECURITY.md",
    "source-header/objects/SECURITY.md",
  ]);
  expect(inventory.gitMetadataPaths).toEqual(expect.arrayContaining(metadata));
  expect(await readFile(join(f.repository, "malformed/config"), "utf8")).toBe(
    "[malformed config\n",
  );
});

async function alternate(metadata: string, store: string) {
  await mkdir(join(store, "info"), { recursive: true });
  await mkdir(join(store, "pack"));
  await writeFile(join(metadata, "objects/info/alternates"), store + "\n");
  await policy(store);
}

test("copied worktree metadata protects its common directory and alternate object store", async () => {
  const f = await fixture();
  const linked = createPolicyWorktree(f.repository, f.root);
  const archived = join(f.repository, "archived-admin");
  await writeFile(
    join(f.repository, ".gitignore"),
    "/archived-admin/\n/shared-data/\n",
  );
  const common = join(f.repository, "shared-data");
  const store = join(f.repository, "cache");
  await cp(join(f.repository, ".git"), common, { recursive: true });
  await rm(join(common, "HEAD"));
  await cp(policyGitDirectory(linked), archived, { recursive: true });
  await writeFile(join(archived, "commondir"), common + "\r\n");
  await alternate(common, store);
  await policy(common);
  await policy(archived);
  const inventory = await inspect(f.repository);
  expect(inventory.policyPaths).toEqual([]);
  expect(inventory.gitMetadataPaths).toEqual(
    expect.arrayContaining([archived, common, store]),
  );
});

test.each(["commondir", "config", "objects/info/alternates", "objects/info"])(
  "policy discovery refuses linked Git metadata at %s",
  async (name) => {
    const { repository } = await fixture();
    init(repository);
    const archived = join(repository, "archived");
    init(repository, "--bare", archived);
    const pointer = join(archived, name);
    const target = join(archived, "original");
    if (name === "objects/info" || name === "config")
      await rename(pointer, target);
    else await writeFile(target, "objects\n");
    await symlink(target, pointer, name === "objects/info" ? dirLink : "file");
    const check = () =>
      expect(inspect(repository)).rejects.toThrow(
        "Unexpected symbolic link in Git metadata",
      );
    if (name === "commondir") await check();
    await rm(join(archived, "HEAD"));
    await check();
  },
);

test("bare and headless metadata protect relocated primary and alternate stores", async () => {
  const f = await fixture();
  const bare = join(f.repository, "metadata");
  const primary = join(f.repository, "relocated");
  const store = join(f.repository, "cache");
  init(f.repository, "--bare", bare);
  await alternate(bare, store);
  await rename(join(bare, "objects"), primary);
  await policy(primary);
  await symlink(primary, join(bare, "objects"), dirLink);
  await expect(resolveSecurityPolicyTarget(bare, "refs/heads")).rejects.toThrow(
    "inside Git metadata",
  );
  for (const headless of [false, true]) {
    if (headless) await rm(join(bare, "HEAD"));
    const inventory = await inspect(f.repository);
    expect(inventory.policyPaths).toEqual([]);
    expect(inventory.gitMetadataPaths).toEqual(
      expect.arrayContaining([bare, primary, store]),
    );
  }
});

test("worktree protection follows relocated objects, relative alternates and recursive cycles", async () => {
  const f = await fixture();
  init(f.repository);
  const metadata = join(f.repository, ".git");
  const primary = join(f.repository, "objects");
  const first = join(f.repository, "store-é");
  const second = join(f.root, "external");
  await rename(join(metadata, "objects"), primary);
  await symlink(primary, join(metadata, "objects"), dirLink);
  await alternate(metadata, first);
  await mkdir(join(second, "info"), { recursive: true });
  await writeFile(
    join(primary, "info/alternates"),
    "# shared\nmissing\n" +
      JSON.stringify(relative(primary, first)).replace("é", "\\303\\251") +
      "\n",
  );
  await writeFile(join(first, "info/alternates"), second + "\n");
  await writeFile(join(second, "info/alternates"), first + "\n");
  const target = await resolveSecurityPolicyTarget(f.repository);
  const inventory = await inspectSecurityPolicySources(target);
  const expected = expect.arrayContaining([primary, first, second]);
  expect(inventory.gitMetadataPaths).toEqual(expected);
  expect(await securityPolicyProtectedRoots(target)).toEqual(expected);
  expect(inventory.policyPaths).toEqual([]);
});

test("the Node reader recognizes Git's C-quoted alternate directory bytes", async () => {
  const f = await fixture();
  init(f.repository);
  const metadata = join(f.repository, ".git");
  const name = windows ? "store é" : 'store é\n\t"\\001\u0001\u0007\u000b';
  const store = join(f.repository, name);
  await alternate(metadata, store);
  const quoted = JSON.stringify(store)
    .replace("é", "\\303\\251")
    .replace("\\u0001", "\\001")
    .replace("\\u0007", "\\a")
    .replace("\\u000b", "\\v");
  await writeFile(join(metadata, "objects/info/alternates"), quoted + "\n");
  expect(gitText(["-C", f.repository, "count-objects", "--verbose"])).toContain(
    "alternate:",
  );
  // Bun's realpath treats a literal POSIX backslash as a separator.
  const script =
    "const {gitObjectDirectories}=await import(process.argv[1]);console.log(JSON.stringify(await gitObjectDirectories([process.argv[2]])));";
  const output = execFileSync(
    "node",
    [
      "--input-type=module",
      "-e",
      script,
      nodeModule("targets", f.root),
      metadata,
    ],
    { encoding: "utf8" },
  );
  expect(JSON.parse(output)).toContain(store);
});

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "inventories policies when an unrelated leaf directory only permits listing",
  async () => {
    const f = await fixture();
    policyGit(f.repository, "init", "--quiet");
    const leaf = join(f.repository, "data");
    await mkdir(leaf);
    await writeFile(join(leaf, "sample.txt"), "fixture\n");
    await writeFile(join(f.repository, "SECURITY.md"), POLICY);
    const target = await resolveSecurityPolicyTarget(f.repository);
    try {
      await chmod(leaf, 0o400);
      expect((await inspectSecurityPolicySources(target)).policyPaths).toEqual([
        "SECURITY.md",
      ]);
      await chmod(leaf, 0o700);
      await writeFile(join(leaf, "SECURITY.md"), POLICY);
      await chmod(leaf, 0o400);
      await expect(inspectSecurityPolicySources(target)).rejects.toMatchObject({
        code: "EACCES",
      });
    } finally {
      await chmod(leaf, 0o700);
    }
  },
);

test.skipIf(process.platform !== "linux")(
  "keeps a tracked policy distinct from an ignored non-UTF-8 filename",
  async () => {
    const f = await fixture();
    policyGit(f.repository, "init", "--quiet");
    const directory = "dependency-\uFFFD";
    const policy = `${directory}/SECURITY.md`;
    await mkdir(join(f.repository, directory));
    await writeFile(join(f.repository, policy), POLICY);
    policyGit(f.repository, "add", "--", policy);
    await writeFile(join(f.repository, ".gitignore"), "dependency-*\n");

    const ignored = Buffer.concat([
      Buffer.from(join(f.repository, "dependency-")),
      Buffer.from([0xff]),
    ]);
    await writeFile(ignored, "ignored file\n");
    try {
      const inventory = await inspectSecurityPolicySources(
        await resolveSecurityPolicyTarget(f.repository),
      );
      expect(inventory.policyPaths).toEqual([policy]);
    } finally {
      await rm(ignored);
    }
  },
);

test.skipIf(process.platform !== "linux")(
  "reports a non-UTF-8 directory name during policy discovery",
  async () => {
    const f = await fixture();
    init(f.repository);
    const raw = Buffer.concat([
      Buffer.from(join(f.repository, "dependency-")),
      Buffer.from([0xff]),
    ]);
    await mkdir(raw);
    try {
      await expect(inspect(f.repository)).rejects.toThrow("valid UTF-8");
    } finally {
      await rm(raw, { recursive: true });
    }
  },
);

test("leaves Git-ignored dependencies out of the policy inventory", async () => {
  const f = await fixture();
  policyGit(f.repository, "init", "--quiet");
  await writeFile(
    join(f.repository, ".gitignore"),
    "/SECURITY.md\nnode_modules/\n.venv/\n",
  );
  await writeFile(join(f.repository, "SECURITY.md"), POLICY);
  for (const directory of [
    "node_modules/dependency",
    "node_modules/dependency/nested",
    "node_modules/tracked",
    "node_modules/tracked/nested",
    ".venv/src/dependency",
    "services/api",
  ]) {
    await mkdir(join(f.repository, directory), { recursive: true });
    await writeFile(join(f.repository, directory, "SECURITY.md"), POLICY);
  }
  policyGit(join(f.repository, ".venv/src/dependency"), "init", "--quiet");
  policyGit(f.repository, "add", "--force", "node_modules/tracked");
  const inventory = await inspectSecurityPolicySources(
    await resolveSecurityPolicyTarget(f.repository),
  );
  expect(inventory.policyPaths).toEqual([
    "SECURITY.md",
    "node_modules/tracked/SECURITY.md",
    "node_modules/tracked/nested/SECURITY.md",
    "services/api/SECURITY.md",
  ]);
  const selectedDependency = await inspectSecurityPolicySources(
    await resolveSecurityPolicyTarget(f.repository, "node_modules/dependency"),
  );
  expect(selectedDependency.policyPaths).toEqual([
    "node_modules/dependency/SECURITY.md",
  ]);
});

test("does not silently drop inherited policies when Git is unavailable", async () => {
  const name =
    "does not silently drop inherited policies when Git is unavailable";
  if (runTestInSubprocess(import.meta.path, name)) return;
  const checkout = await fixture();
  const standalone = await fixture();
  execFileSync("git", ["init", "--quiet", checkout.repository]);
  policyGit(
    standalone.repository,
    "init",
    "--quiet",
    "--bare",
    join(standalone.repository, "cache.git"),
  );
  const component = join(checkout.repository, "component");
  await mkdir(component);
  await writeFile(join(checkout.repository, "SECURITY.md"), POLICY);
  const pathEntries = Object.entries(process.env).filter(
    ([key]) => key.toUpperCase() === "PATH",
  );
  try {
    for (const [key] of pathEntries) delete process.env[key];
    process.env["PATH"] = "";
    await expect(resolveSecurityPolicyTarget(component)).rejects.toThrow(
      "Could not determine the Git worktree root",
    );
    const target = await resolveSecurityPolicyTarget(standalone.repository);
    expect(target.repository).toBe(standalone.repository);
    await expect(inspectSecurityPolicySources(target)).rejects.toThrow(
      "Git is not available on a trusted PATH",
    );
  } finally {
    delete process.env["PATH"];
    for (const [key, value] of pathEntries) process.env[key] = value;
  }
});

test("rejects files, outside paths, and outside directory links", async () => {
  const f = await fixture();
  await writeFile(join(f.repository, "source.ts"), "export {};\n");
  await symlink(
    f.outputDir,
    join(f.repository, "external"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(
    resolveSecurityPolicyTarget(f.repository, "source.ts"),
  ).rejects.toThrow("must be a directory");
  await expect(resolveSecurityPolicyTarget(f.repository, "..")).rejects.toThrow(
    "outside the repository",
  );
  await expect(
    resolveSecurityPolicyTarget(f.repository, "external"),
  ).rejects.toThrow("outside the repository");
});

test.each(["service/jobs", ".github"])(
  "a change to %s guidance prevents draft completion",
  async (directory) => {
    const f = await fixture();
    const nested = join(f.repository, directory);
    await mkdir(join(f.repository, "service"));
    await mkdir(nested);
    await policy(nested, "Internal jobs only");
    await expect(
      f.generate({
        path: "service",
        run: async (stage, prompt) => {
          if (stage === "architecture") {
            expect(prompt).toContain("Internal jobs only");
            await policy(nested, "External jobs allowed");
          }
          return stageResult(stage);
        },
      }),
    ).rejects.toThrow("changed after");
    expect(await policyCheckpoint(f)).toMatchObject({
      status: "threat_model_ready",
    });
    expect(await readFile(guidance(nested), "utf8")).toBe(
      "External jobs allowed",
    );
  },
);

test("a blocked final policy retains its reason and review notes with the partial draft", async () => {
  const f = await fixture();
  await expect(
    f.generate({
      run: async (stage) => ({
        ...stageResult(stage),
        blockedReason:
          stage === "policy" ? "Missing interface definition" : null,
      }),
    }),
  ).rejects.toThrow("Missing interface definition");
  expect(await readFile(guidance(f.outputDir), "utf8")).toBe(POLICY);
  expect(await policyCheckpoint(f)).toMatchObject({
    status: "blocked",
    reviewNotes: expect.arrayContaining([
      ...stageResult("architecture").questions,
      ...stageResult("policy").reviewNotes,
      expect.stringContaining("Missing interface definition"),
    ]),
  });
});

test("an interrupted model stage preserves only completed evidence", async () => {
  const f = await fixture();
  const controller = new AbortController();
  const reason = new Error("stop");
  await expect(
    f.generate({
      signal: controller.signal,
      run: async (stage) => {
        if (stage === "threat_model") controller.abort(reason);
        return stageResult(stage);
      },
    }),
  ).rejects.toBe(reason);
  expect(await readFile(join(f.outputDir, "project-spec.md"), "utf8")).toBe(
    stageResult("architecture").markdown,
  );
  expect(await readdir(f.outputDir)).not.toContain("policy-draft.json");
  expect(await readdir(f.repository)).toEqual([]);
});

test.each(["blocked", "threat_model_ready"])(
  "a %s checkpoint retains its canonical model after generation stops",
  async (status) => {
    const f = await fixture();
    const saved = {
      status,
      threatModel: {
        format: "markdown",
        origin: "generated",
        content: model,
        scope: { includePaths: ["."], excludePaths: [] },
      },
    };
    await expect(
      f.generate({
        run: async (stage) => {
          if (stage === "threat_model" && status === "blocked")
            return {
              ...stageResult(stage),
              blockedReason: "Insufficient evidence",
            };
          if (stage === "policy") {
            expect(status).toBe("threat_model_ready");
            expect(await policyCheckpoint(f)).toMatchObject(saved);
            throw new Error("Insufficient evidence");
          }
          return stageResult(stage);
        },
      }),
    ).rejects.toThrow("Insufficient evidence");
    expect(await policyCheckpoint(f)).toMatchObject(saved);
    expect(await readFile(projection(f), "utf8")).toContain(model);
    expect(await readdir(f.outputDir)).not.toContain("SECURITY.md");
  },
);

test("a failed model projection leaves a complete draft and a remedy for exporting it", async () => {
  const f = await fixture();
  await mkdir(projection(f));
  const warnings: string[] = [];
  const draft = await f.generate({
    onWarning: (warning) => warnings.push(warning),
    run: async (stage, prompt) => {
      if (stage === "policy") expect(prompt).toContain("policy-draft.json");
      return stageResult(stage);
    },
  });
  expect(warnings).toContainEqual(
    expect.stringMatching(
      /Automatic threat model save failed:.*--artifact threat-model/su,
    ),
  );
  expect(draft.threatModelPath).toBeNull();
  expect(draft.content).toBe(POLICY);
  expect(draft.threatModel.content).toBe(model);
  expect(await policyCheckpoint(f)).toMatchObject({
    status: "completed",
    threatModel: draft.threatModel,
  });
});

test.each([false, true])(
  "a failed final save leaves a provisional model and honors cancellation (cancel=%s)",
  async (cancel) => {
    const f = await fixture();
    const saved = join(f.outputDir, "provisional.md");
    const controller = new AbortController();
    const reason = new Error("cancel final save");
    const generation = f.generate({
      run: async (stage) => {
        if (stage === "policy") {
          // The final projection must refuse to publish through a link.
          await rename(projection(f), saved);
          await symlink(saved, projection(f), "file");
        }
        return stageResult(stage);
      },
      signal: controller.signal,
      onWarning: () => {
        if (cancel) controller.abort(reason);
      },
    });
    if (cancel) await expect(generation).rejects.toBe(reason);
    else {
      const draft = await generation;
      expect(draft.threatModelPath).toBeNull();
      expect(draft.threatModel.content).toBe(model);
    }
    expect(await readFile(projection(f), "utf8")).toContain("provisional");
    expect(await policyCheckpoint(f)).toMatchObject({
      status: "completed",
      threatModel: { content: model },
    });
  },
);

test.each([
  ["architecture", "\ud800", "project-spec.md", ["previous-SECURITY.md"]],
  ["threat_model", "\ud800", "policy-draft.json", ["project-spec.md"]],
  [
    "policy",
    "\ud800",
    "SECURITY.md",
    ["project-spec.md", "policy-draft.json", "threatmodel.md"],
  ],
  ["policy", " \n\t", "SECURITY.md", ["policy-draft.json"]],
] as const)(
  "stage %s rejects invalid document %j before persistence",
  async (stage, markdown, missing, saved) => {
    const f = await fixture();
    await expect(
      f.generate({
        run: async (current) =>
          current === stage
            ? { ...stageResult(stage), markdown }
            : stageResult(current),
      }),
    ).rejects.toThrow(markdown.trim() ? "valid Unicode" : "empty document");
    const files = await readdir(f.outputDir);
    expect(files).toEqual(expect.arrayContaining([...saved]));
    expect(files).not.toContain(missing);
    expect(await readdir(f.repository)).toEqual([]);
  },
);

test("every stage reads and saves component policies and supporting evidence over 1 MiB", async () => {
  const f = await fixture();
  const component = join(f.repository, "component");
  await mkdir(component);
  const text = "é".repeat(600_000);
  const before = "Original\n" + text;
  await policy(component, before);
  const draft = await f.generate({
    path: "component",
    run: async (stage) => ({ ...stageResult(stage), markdown: stage + text }),
  });
  expect(draft.content).toBe("policy" + text);
  expect(draft.previousContent).toBe(before);
  expect(draft.threatModel.content).toBe("threat_model" + text);
  expect(await readFile(draft.specificationPath, "utf8")).toBe(
    "architecture" + text,
  );
  expect(await readFile(projection(f), "utf8")).toStartWith(
    "threat_model" + text,
  );
  expect(
    await readFile(join(f.outputDir, "previous-SECURITY.md"), "utf8"),
  ).toBe(before);
  expect(await readFile(draft.draftPath, "utf8")).toBe("policy" + text);
  expect(await readSecurityPolicy(draft.targetPath)).toBe(before);
});

test("preview through Node without Python accepts plain Markdown with no heading", async () => {
  const f = await fixture();
  const content = "Report privately.\n";
  const draft = await f.generate({
    run: async (stage) => stageResult(stage, content),
  });
  expect(await readFile(draft.draftPath, "utf8")).toBe(content);
  const missing = join(f.root, "missing");
  const output = execFileSync(
    Bun.which("node")!,
    [
      "--input-type=module",
      "-e",
      `
    import {readFileSync} from "node:fs";
    const {securityPolicyDiff}=await import(process.argv[1]);
    const draft=JSON.parse(readFileSync(0,"utf8"));
    for(const python of [undefined,process.env.PYTHON])process.stdout.write(await securityPolicyDiff(draft,python));
    `,
      nodeModule("security-policy", f.root),
    ],
    {
      encoding: "utf8",
      input: JSON.stringify(draft),
      env: {
        ...process.env,
        PATH: "",
        PYTHON: missing,
        CODEX_SECURITY_PYTHON_COMMAND: missing,
      },
    },
  );
  expect(output).toBe(
    "--- /dev/null\n+++ b/SECURITY.md\n@@ -0,0 +1 @@\n+Report privately.\n".repeat(
      2,
    ),
  );
  expect(await readdir(f.repository)).toEqual([]);
});

test("preview distinguishes an empty existing file, awaits legacy resolvers and propagates cancellation", async () => {
  const f = await fixture();
  await policy(f.repository, "");
  const draft = await f.generate();
  expect(await securityPolicyDiff(draft, async () => "unused")).toStartWith(
    "--- a/SECURITY.md\n+++ b/SECURITY.md\n",
  );
  const reason = new Error("stop");
  await expect(
    securityPolicyDiff(draft, async () => {
      throw reason;
    }),
  ).rejects.toBe(reason);
  await expect(
    securityPolicyDiff(draft, undefined, AbortSignal.abort(reason)),
  ).rejects.toBe(reason);
});

test("preview quotes direction and terminal controls in paths while preserving the source bytes", async () => {
  const f = await fixture();
  const scope =
    "team\u061c\u202e\u2068" + (windows ? "" : "\n+++ forged\tname");
  const component = join(f.repository, scope);
  await mkdir(component);
  const old = "Old naïve\r\nOld\u2028tail";
  const next = "New π 🛡️\r\nNew\u2029tail";
  await policy(component, old);
  const draft = await f.generate({
    path: scope,
    run: async (stage) => stageResult(stage, next),
  });
  const label =
    "team\\u061c\\u202e\\u2068" +
    (windows ? "" : "\\n+++ forged\\tname") +
    "/SECURITY.md";
  const diff = await securityPolicyDiff(draft);
  expect(diff).toBe(
    '--- "a/' +
      label +
      '"\n+++ "b/' +
      label +
      '"\n@@ -1,2 +1,2 @@\n-Old naïve\r\n-Old\u2028tail\n\\ No newline at end of file\n+New π 🛡️\r\n+New\u2029tail\n\\ No newline at end of file\n',
  );
});

test("preview detects a component re-rooted as its own checkout and the reverse", async () => {
  const f = await fixture();
  init(f.repository);
  const component = join(f.repository, "component");
  await mkdir(component);
  const nested = await f.generate({ path: "component" });
  init(component);
  await expect(securityPolicyDiff(nested)).rejects.toThrow(
    "destination changed",
  );
  const standalone = await resolveSecurityPolicyTarget(component);
  expect(standalone.repository).toBe(component);
  const draft = { ...nested, ...standalone };
  await rename(join(component, ".git"), join(f.root, "old"));
  await expect(securityPolicyDiff(draft)).rejects.toThrow(
    "destination changed",
  );
});

const changed = "changed after";
const inheritedChanged = "inherited SECURITY.md changed";
test("unchanged previews verify the target and every ancestor before returning an empty diff", async () => {
  const f = await fixture();
  const middle = join(f.repository, "services");
  const component = join(middle, "api");
  await mkdir(component, { recursive: true });
  await policy(f.repository, "Root");
  await policy(component);
  const draft = await f.generate({ path: "services/api" });
  const preview = () =>
    securityPolicyDiff(draft, async () => {
      throw new Error("unexpected resolver");
    });
  expect(await preview()).toBe("");
  await policy(component, "concurrent");
  await expect(preview()).rejects.toThrow(changed);
  await policy(component);
  await policy(middle);
  await expect(preview()).rejects.toThrow(inheritedChanged);
  await rm(guidance(middle));
  await policy(f.repository, "Changed");
  await expect(preview()).rejects.toThrow(inheritedChanged);
  await rm(guidance(f.repository));
  await expect(preview()).rejects.toThrow(inheritedChanged);
});

test("preview rechecks target and inherited policies after computing the diff", async () => {
  const f = await fixture();
  const component = join(f.repository, "component");
  await mkdir(component);
  const draft = await f.generate({ path: "component" });
  const compute = policyDiff.securityPolicyUnifiedDiff;
  const preview = spyOn(policyDiff, "securityPolicyUnifiedDiff");
  try {
    for (const directory of [component, f.repository]) {
      preview.mockImplementationOnce(async (...args) => {
        await policy(directory, "concurrent");
        return compute(...args);
      });
      await expect(securityPolicyDiff(draft)).rejects.toThrow(changed);
      await rm(guidance(directory));
    }
  } finally {
    preview.mockRestore();
  }
});

test("an inherited alias cannot widen draft scope, even through a missing case-folded destination", async () => {
  const f = await fixture();
  const component = join(f.repository, "component");
  await mkdir(component);
  const intermediate = join(f.repository, "intermediate");
  await symlink(intermediate, guidance(f.repository), "file");
  const generate = () => f.generate({ path: "component" });
  for (const path of [
    join(component, "\u017fECURITY.md"),
    guidance(component),
  ]) {
    if (path === guidance(component)) await policy(component);
    await symlink(path, intermediate, "file");
    await expect(generate()).rejects.toThrow("outside the selected component");
    await rm(intermediate);
  }
  await symlink(guidance(f.repository), intermediate, "file");
  await expect(generate()).rejects.toThrow("cycle");
  await rm(intermediate);
  await policy(f.root);
  await symlink(guidance(f.root), intermediate, "file");
  await expect(generate()).rejects.toThrow("outside the repository");
  expect(await readdir(f.outputDir)).toEqual([]);
});

test("a broken inherited link through a regular file is absent guidance and is bound to the draft", async () => {
  const f = await fixture();
  await mkdir(join(f.repository, "component"));
  const file = join(f.repository, "source");
  await writeFile(file, "source");
  await symlink(join(file, "policy.md"), guidance(f.repository), "file");
  const draft = await f.generate({ path: "component" });
  expect(await securityPolicyDiff(draft)).toContain("b/component/SECURITY.md");
  await rm(guidance(f.repository));
  await expect(securityPolicyDiff(draft)).rejects.toThrow(inheritedChanged);
});

test("preview binds inherited policy bytes and the chain of links independently", async () => {
  const f = await fixture();
  const reporting = join(f.repository, ".github");
  await mkdir(reporting);
  await mkdir(join(f.repository, "component"));
  const owner = guidance(reporting),
    link = guidance(f.repository);
  await policy(reporting);
  await symlink(owner, link, "file");
  const draft = await f.generate({ path: "component" });
  const preview = () => securityPolicyDiff(draft);
  expect(await preview()).toContain("b/component/SECURITY.md");
  await policy(reporting, "changed");
  await expect(preview()).rejects.toThrow(inheritedChanged);
  await rm(owner);
  await expect(preview()).rejects.toThrow(inheritedChanged);
  await policy(reporting);
  const intermediate = join(f.repository, "policy-link.md");
  await symlink(owner, intermediate, "file");
  await rm(link);
  await symlink(intermediate, link, "file");
  await expect(preview()).rejects.toThrow(inheritedChanged);
});
