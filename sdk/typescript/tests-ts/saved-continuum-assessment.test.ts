import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { hash } from "node:crypto";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import * as gitMetadata from "../src/local-git-metadata.js";
import type { ValidationItemRecord } from "../src/validation-provider.js";
import { continuumAssessmentVersion } from "../src/validation-assessment-store.js";
import {
  continuumObservations,
  type ContinuumObservation,
} from "../src/continuum-validation-evidence.js";
import {
  saveValidationAssessments,
  savedValidationAssessments,
  validationHistory,
} from "../src/saved-validation-assessments.js";

import { assessPluginFindings } from "../src/plugin-validation.js";
const config = { provider: "continuum", continuum: { environment_id: "env" } };
const prefix = "arn:aws:continuum:us-east-1:123456789012:environments/env";
const conclusion = {
  itemId: "occ_a",
  provider: "continuum" as const,
  findingId: "finding-a",
  findingArn: prefix + "/code-findings/finding-a",
  issueId: "issue-a",
  issueArn: prefix + "/code-issues/issue-a",
  validationArtifactId: "artifact-1",
  scoringArtifactId: "artifact-2",
  submittedAt: "2026-11-21T01:00:00Z",
  verdict: "UNCERTAIN",
  terminalStatus: "FAILED",
  resultScope: "issue" as const,
  issueFindingCount: 2,
  joinedValidatedIssue: true,
  claimMatch: "unknown" as const,
  freshness: { stale: true, reasons: ["pre-existing proof"] },
  reasons: [{ basis: "CODE", reason: "no deployment edge" }],
};
const expected = {
  itemId: "occ_a",
  provider: "continuum",
  verdict: "UNCERTAIN",
  terminalStatus: "FAILED",
  resultScope: "issue",
  joinedValidatedIssue: true,
  claimMatch: "unknown",
  freshness: { stale: true },
} as const;
const completed = {
  ...conclusion,
  resultScope: "finding" as const,
  verdict: "EXPLOITABLE",
  issueFindingCount: 1,
  joinedValidatedIssue: false,
  freshness: { stale: false, reasons: [], validatedAt: "2026-11-21T02:00:00Z" },
  terminalStatus: "COMPLETED",
};
const expectedCompleted = {
  ...expected,
  resultScope: "finding",
  verdict: "EXPLOITABLE",
  joinedValidatedIssue: false,
  freshness: { stale: false, validatedAt: completed.freshness.validatedAt },
  terminalStatus: "COMPLETED",
} as const;
const scored = {
  ...completed,
  providerSeverity: "critical",
  reachableFromAttacker: true,
  freshness: { ...completed.freshness, scoredAt: "2026-11-21T03:00:00Z" },
};

const pendingScore = {
  ...completed,
  scoringArtifactId: undefined,
  scoringPending: true,
};
const moved = {
  ...pendingScore,
  issueId: "next",
  issueArn: prefix + "/code-issues/next",
  verdict: "NOT_EXPLOITABLE",
  freshness: { ...completed.freshness, validatedAt: "2026-11-21T01:30:00Z" },
};
const validationTie = {
  ...completed,
  unavailable: "Conflicting validation artifacts (first, second)",
  verdict: "UNKNOWN",
  terminalStatus: undefined,
  resultScope: "issue" as const,
  validationArtifactId: undefined,
  scoringArtifactId: undefined,
  freshness: {
    stale: false,
    reasons: [],
    evidenceCreatedAt: completed.freshness.validatedAt,
  },
};

const unlinked = {
  ...validationTie,
  verdict: "UNAVAILABLE",
  unavailable: "Association pending",
  issueUnlinked: true as const,
  freshness: { stale: false, reasons: [] },
};
const newerValidation = {
  ...completed,
  validationArtifactId: "resolved",
  freshness: {
    ...completed.freshness,
    validatedAt: "2026-11-21T02:00:00.000001Z",
  },
};

const sibling = {
  ...newerValidation,
  resultScope: "issue",
  siblingOnly: true,
} as const;

const scoreTie = { ...pendingScore, freshness: scored.freshness };
const newerScore = {
  ...scored,
  freshness: { ...scored.freshness, scoredAt: "2026-11-21T03:00:00.000001Z" },
};
const olderValidation = {
  ...pendingScore,
  validationArtifactId: "earlier",
  freshness: { ...completed.freshness, validatedAt: "2026-11-21T01:30:00Z" },
};

let root: string;
let repo: string;
let path: string;
beforeEach(async () => {
  root = await fs.mkdtemp(join(tmpdir(), "saved-conclusion-"));
  repo = join(root, "repository");
  await fs.mkdir(repo);
  await fs.mkdir(join(root, "validation-providers"));
  path = join(root, "validation-providers", "scan.json");
  await fs.writeFile(path, JSON.stringify(config));
});
afterEach(() => fs.rm(root, { recursive: true, force: true }));
const read = ({ scan = "scan", ids = ["occ_a"], repository = repo } = {}) =>
  savedValidationAssessments(
    { CODEX_SECURITY_STATE_DIR: root },
    scan,
    repository,
    ids,
  );
function save(items: unknown[], overrides: object = {}) {
  return fs.writeFile(
    path + ".result",
    JSON.stringify({
      schemaVersion: continuumAssessmentVersion,
      configuration: config,
      repositoryPath: repo,
      result: { provider: "continuum" },
      records: { schemaVersion: 1, items },
      retry: null,
      ...overrides,
    }),
  );
}
async function cliDirectory() {
  const name = (await fs.readdir(root)).find((name) =>
    name.startsWith("cli-continuum-"),
  );
  if (!name) throw new Error("Missing CLI assessment directory");
  return join(root, name);
}

type Item = Omit<ValidationItemRecord, "severityBefore" | "severityAfter"> &
  ContinuumObservation;
function observation({
  siblingOnly,
  siblingArtifacts,
  issueChanged,
  ...item
}: Item) {
  const record = {
    severityBefore: "high",
    severityAfter: "high",
    ...structuredClone(item),
  };
  continuumObservations.set(record, {
    siblingOnly,
    siblingArtifacts,
    issueChanged,
  });
  return record;
}

function saveCli(
  items: Item[],
  requestedAt?: number,
  environment = "env",
  state = root,
) {
  return saveValidationAssessments(
    { CODEX_SECURITY_STATE_DIR: state },
    repo,
    "scan",
    { provider: "continuum", continuum: { environment_id: environment } },
    items.map(observation),
    requestedAt,
  );
}

async function pollPlugin(item: Item | Error, occurrences = ["occ_a"]) {
  const file = Bun.file(path + ".result");
  const previous = (await file.exists()) ? await file.json() : undefined;
  const result = await assessPluginFindings(
    config,
    occurrences.map((occurrenceId) => ({ occurrenceId })),
    { repositoryPath: repo },
    () => ({
      name: "continuum",
      version: "1",
      async validate({ occurrenceId }: Record<string, unknown>) {
        if (item instanceof Error) throw item;
        if (occurrenceId !== item.itemId) throw Error("Submission failed");
        return {
          disposition:
            item.unavailable || item.scoringPending ? "deferred" : "reportable",
          report: item.unavailable ?? item.verdict,
          unavailable: item.unavailable,
          provenance: { provider: "continuum", providerVersion: "1" },
          record: observation(item),
        };
      },
    }),
    previous?.retry ?? [],
    previous?.schemaVersion === continuumAssessmentVersion
      ? []
      : previous?.records.items,
    previous?.polls,
  );
  await save(result.records.items, {
    retry: result.retry,
    polls: result.polls,
  });
  return result;
}

const selected = async () =>
  (await read()).get("occ_a")?.find((item) => item.provider === "continuum");
const other = { ...conclusion, itemId: "occ_b" };
const otherEnvironment = {
  ...conclusion,
  findingArn: conclusion.findingArn.replace("/env/", "/other/"),
  issueArn: conclusion.issueArn.replace("/env/", "/other/"),
};
const resubmitted = { ...completed, submittedAt: "2026-11-21T01:20:00Z" };
const foreign = {
  ...completed,
  findingId: "other",
  findingArn: prefix + "/code-findings/other",
  verdict: "NOT_EXPLOITABLE",
};
const expectedPending = { ...expectedCompleted, scoringPending: true };
const timeout = { ...completed, verdict: "UNAVAILABLE" };
const failure = {
  provider: "continuum",
  itemId: "occ_a",
  verdict: "UNAVAILABLE",
};

test("only the requested bound conclusion reaches the model, stripped of provider text and identifiers", async () => {
  await fs.writeFile(join(repo, "validation.json"), JSON.stringify(conclusion));
  expect(await selected()).toBeUndefined();
  await save([{ ...conclusion, proofBody: "private" }, other]);
  expect([...(await read())]).toEqual([["occ_a", [expected]]]);
  expect((await read({ scan: "other-scan" })).size).toBe(0);
});

test("a failed submission permits a single CLI admission until receipts conflict", async () => {
  await save([failure]);
  expect(await saveCli([conclusion])).toBeUndefined();
  expect(await selected()).toEqual(expected);
  await saveCli([resubmitted]);
  expect(await selected()).toBeUndefined();
});

test("neither a malformed cache nor an ambiguous identity frees the occurrence for CLI selection", async () => {
  await saveCli([conclusion]);
  expect(await selected()).toEqual(expected);
  for (const extra of [
    { configuration: { ...config, extra: true } },
    { repositoryPath: "elsewhere" },
    { retry: undefined },
    { records: { schemaVersion: 1, items: [null] } },
  ]) {
    await save([conclusion], extra);
    expect(await selected(), JSON.stringify(extra)).toBeUndefined();
  }
  for (const items of [
    [conclusion, conclusion],
    [failure, failure],
    [{ ...failure, findingId: "incomplete" }],
    [{ ...conclusion, issueId: "other" }],
    [{ ...conclusion, findingId: "other" }],
    [{ ...conclusion, provider: "other" }],
    [otherEnvironment],
  ]) {
    await save(items);
    expect(await selected(), JSON.stringify(items)).toBeUndefined();
  }
});

test("protects Git metadata resolved with the caller's environment in both stores", async () => {
  await saveCli([conclusion]);
  await save([conclusion]);
  // Windows drive-relative Git metadata can resolve inside the selected state
  // path under the caller's environment even if the ambient drive differs.
  const environment = { CODEX_SECURITY_STATE_DIR: root, "=D:": root };
  using roots = spyOn(gitMetadata, "commandGitProtectionRoots");
  roots.mockImplementation(async (_repository, env) =>
    env["=D:"] === root ? [await fs.realpath(root)] : [],
  );
  const load = () =>
    savedValidationAssessments(environment, "scan", repo, ["occ_a"]);
  expect((await load()).size).toBe(0);
  await fs.rm(path);
  expect((await load()).size).toBe(0);
  await expect(
    saveValidationAssessments(environment, repo, "scan", config, [
      observation(conclusion),
    ]),
  ).rejects.toThrow();
});

test("rejects an otherwise valid plugin result accessible through a checkout link", async () => {
  await save([completed]);
  const file = path + ".result";
  const alias = join(repo, "alias.json");
  await fs.link(file, alias);
  expect(await selected()).toBeUndefined();
  await fs.rm(file);
  await fs.symlink(alias, file);
  expect(await selected()).toBeUndefined();
});
test.skipIf(process.platform === "win32")(
  "accepts read-only sharing but rejects writable plugin files and ancestors",
  async () => {
    await save([conclusion]);
    await fs.chmod(dirname(path), 0o775);
    expect((await read()).size).toBe(0);
    await fs.chmod(dirname(path), 0o755);
    for (const file of [path, path + ".result"]) {
      await fs.chmod(file, 0o664);
      expect(await selected()).toBeUndefined();
      expect((await fs.lstat(file)).mode & 0o777).toBe(0o664);
      await fs.chmod(file, 0o644);
    }
    expect(await selected()).toEqual(expected);
    await fs.chmod(root, 0o777);
    expect(await selected()).toBeUndefined();
  },
);

test("a writer can populate the assessment directory after another observes it empty", async () => {
  const list = fs.readdir;
  using listing = spyOn(fs, "readdir");
  listing.mockImplementation(async (...args) => {
    const entries = await Reflect.apply(list, fs, args);
    const directory = String(args[0]);
    if (
      entries.length === 0 &&
      basename(directory).startsWith("cli-continuum-")
    ) {
      // Interleave another writer's temporary file with any emptiness check.
      await fs.writeFile(join(directory, "concurrent.tmp"), "");
    }
    return entries;
  });
  await saveCli([conclusion]);
  expect(await selected()).toEqual(expected);
});

test("loads only the requested occurrences from concurrent partial CLI batches", async () => {
  await fs.rm(path);
  await Promise.all([
    saveCli([conclusion, { ...other, verdict: "UNAVAILABLE" }]),
    saveCli([{ ...conclusion, issueUrl: "https://console.example/issue" }]),
    saveCli([other]),
  ]);
  expect([...(await read()).entries()]).toEqual([["occ_a", [expected]]]);
  const both = await read({ ids: ["occ_a", "occ_b"] });
  expect(both.get("occ_b")).toEqual([{ ...expected, itemId: other.itemId }]);
  expect((await read({ scan: "other" })).size).toBe(0);
  expect((await read({ repository: root })).size).toBe(0);
});

test.skipIf(process.platform === "win32")(
  "keeps a new assessment directory traversable under a restrictive owner umask",
  async () => {
    const previous = process.umask(0o100);
    try {
      await saveCli([conclusion]);
    } finally {
      process.umask(previous);
    }
    expect(await selected()).toEqual(expected);
  },
);

test.skipIf(process.platform === "win32")(
  "rejects a shared assessment directory on reads and writes without changing its permissions",
  async () => {
    await saveCli([conclusion]);
    const directory = await cliDirectory();
    await fs.chmod(directory, 0o770);
    expect(await selected()).toBeUndefined();
    await expect(saveCli([conclusion])).rejects.toThrow();
    expect((await fs.lstat(directory)).mode & 0o777).toBe(0o770);
  },
);

test("plugin binding restricts an ambiguous CLI selection to its destination", async () => {
  await saveCli([otherEnvironment], undefined, "other");
  expect(await selected()).toBeUndefined();
  await saveCli([conclusion]);
  expect(await selected()).toEqual(expected);
  await fs.writeFile(path, "{");
  expect(await selected()).toBeUndefined();
  const continuum = { ...config.continuum, aws_region: "other" };
  await fs.writeFile(path, JSON.stringify({ ...config, continuum }));
  expect(await selected()).toBeUndefined();
  await fs.rm(path);
  expect(await selected()).toBeUndefined();
});

test("keeps CLI storage outside repository control for writes and reloads", async () => {
  await expect(saveCli([conclusion], undefined, "env", repo)).rejects.toThrow();
  await saveCli([conclusion]);
  const dir = await cliDirectory();
  const moved = join(repo, "state");
  await fs.rename(dir, moved);
  await fs.symlink(
    moved,
    dir,
    process.platform === "win32" ? "junction" : "dir",
  );
  expect(await selected()).toBeUndefined();
  await expect(saveCli([conclusion])).rejects.toThrow();
});

test("rejects an external state path routed through a repository link before creating it", async () => {
  const destination = join(root, "destination");
  await fs.mkdir(destination);
  const relay = join(repo, "relay");
  const alias = join(root, "alias");
  const type = process.platform === "win32" ? "junction" : "dir";
  await fs.symlink(destination, relay, type);
  await fs.symlink(relay, alias, type);
  await expect(
    saveCli([conclusion], undefined, "env", join(alias, "new-state")),
  ).rejects.toThrow();
  expect(await fs.readdir(destination)).not.toContain("new-state");
});

test("a corrupted newer snapshot invalidates only its own occurrence across caches", async () => {
  await save([completed]);
  await saveCli([newerValidation]);
  const dir = await cliDirectory();
  const name = (await fs.readdir(dir)).find((name) => name.endsWith(".json"))!;
  const file = join(dir, name);
  const raw = await fs.readFile(file, "utf8");
  await saveCli([other]);
  await fs.writeFile(file, raw.replace('"EXPLOITABLE"', '"NOT_EXPLOITABLE"'));
  const results = await read({ ids: ["occ_a", "occ_b"] });
  expect([...results]).toEqual([["occ_b", [{ ...expected, itemId: "occ_b" }]]]);
});

test("each readable legacy plugin version pins the original submission without admitting its verdict", async () => {
  const versions = [undefined, 2, 3, 4, 5, 6];
  await saveCli([resubmitted]);
  for (const schemaVersion of versions) {
    await save([completed], { schemaVersion });
    expect(await selected(), String(schemaVersion)).toBeUndefined();
  }
  await saveCli([conclusion]);
  for (const schemaVersion of versions) {
    await save([completed], { schemaVersion });
    expect(await selected(), String(schemaVersion)).toEqual(expected);
  }
});

test("v6 CLI snapshots remain untouched and cannot mask a refreshed assessment", async () => {
  // #2794 wrote version 6 in a separate directory.
  const repositoryPath = await fs.realpath(repo);
  const digest = (value: string) => hash("sha256", value);
  const directory = join(
    root,
    "cli-continuum-v6-" + digest(JSON.stringify([repositoryPath, "scan"])),
  );
  await fs.mkdir(directory, { mode: 0o700 });
  const entries = [{ environmentId: "env", record: completed }];
  const raw = JSON.stringify({
    schemaVersion: 6,
    repositoryPath,
    scanId: "scan",
    entries,
    checksum: digest(JSON.stringify(entries)),
  });
  const file = join(
    directory,
    [completed.itemId, "env"].map(digest).join(".") + ".json",
  );
  await fs.writeFile(file, raw);
  expect(await selected()).toBeUndefined();
  await saveCli([conclusion]);
  expect(await selected()).toEqual(expected);
  expect(await fs.readFile(file, "utf8")).toBe(raw);
});

test("an explicit CLI retry supersedes a plugin timeout only for the same admission", async () => {
  await save([timeout], { retry: [timeout] });
  const previous = await fs.readFile(path + ".result", "utf8");
  expect(await saveCli([resubmitted, foreign])).toContain("occ_a");
  expect((await selected())?.verdict).toBe("UNAVAILABLE");
  await saveCli([completed]);
  expect(await selected()).toEqual(expectedCompleted);
  expect(await fs.readFile(path + ".result", "utf8")).toBe(previous);
});

test("validation selection needs a unique newest artifact across stores at microsecond precision", async () => {
  await saveCli([completed]);
  await save([conclusion]);
  expect(await selected()).toBeUndefined();
  const newest = {
    ...validationTie,
    freshness: {
      ...validationTie.freshness,
      evidenceCreatedAt: newerValidation.freshness.validatedAt,
    },
  };
  await save([newest]);
  expect((await selected())?.verdict).toBe("UNKNOWN");
  await saveCli([newest]);
  await save([completed]);
  expect((await selected())?.verdict).toBe("UNKNOWN");
  await save([newerValidation]);
  expect(await selected()).toBeUndefined();
  const resolved = {
    ...newerValidation,
    freshness: {
      ...newerValidation.freshness,
      validatedAt: "2026-11-21T02:00:00.000002Z",
    },
  };
  await saveCli([resolved]);
  expect((await selected())?.verdict).toBe("EXPLOITABLE");
  await save([{ ...resolved, validationArtifactId: "conflicting" }]);
  expect(await selected()).toBeUndefined();
});

test("retains a terminal decline that has no issue across transport failures", async () => {
  const declined = {
    ...conclusion,
    issueId: undefined,
    issueArn: undefined,
    terminalStatus: undefined,
    verdict: "DISCARDED",
  };
  await saveCli([declined]);
  await saveCli([{ ...declined, verdict: "UNAVAILABLE" }]);
  expect((await selected())?.verdict).toBe("DISCARDED");
});

test("CLI-only admission follows request order through opt-in and late duplicate receipts within one account", async () => {
  await fs.rm(path);
  await saveValidationAssessments(
    { CODEX_SECURITY_STATE_DIR: root },
    repo,
    "scan",
    {
      ...config,
      continuum: { ...config.continuum, include_local_validation: true },
    },
    [observation(resubmitted)],
    2,
  );
  expect(await saveCli([conclusion], 1)).toContain("occ_a");
  expect(await selected()).toEqual(expectedCompleted);
  await saveCli([conclusion], 4);
  await saveCli([foreign], 3);
  await saveCli([conclusion], 1);
  expect(await selected()).toEqual(expected);
  await saveCli([
    {
      ...completed,
      findingArn: completed.findingArn.replace("123456789012", "000000000000"),
      issueArn: completed.issueArn.replace("123456789012", "000000000000"),
    },
  ]);
  expect(await selected()).toBeUndefined();
});

test("rescoring one validation follows score time across stores, membership counts, ties and timeouts", async () => {
  const later = {
    ...newerScore,
    issueFindingCount: 3,
    scoringArtifactId: "new",
    providerSeverity: "low",
  };
  const rescored = {
    verdict: "EXPLOITABLE",
    issueSeverity: "low",
    issueReachableFromAttacker: true,
  };
  await save([later]);
  await saveCli([scored, pendingScore]);
  expect(await selected()).toMatchObject(rescored);
  await save([scored]);
  await saveCli([{ ...scoreTie, freshness: later.freshness }]);
  expect(await selected()).toEqual(expectedPending);
  const resolved = {
    ...later,
    freshness: { ...later.freshness, scoredAt: "2026-11-21T03:00:00.000002Z" },
  };
  await saveCli([resolved]);
  expect(await selected()).toMatchObject(rescored);
  await saveCli([{ ...resolved, scoringArtifactId: "conflict" }]);
  expect(await selected()).toEqual(expectedPending);
});
test("workbench bindings follow CODEX_HOME and explicit state overrides", async () => {
  const home = join(root, "home");
  const otherHome = join(root, "other");
  const state = join(home, "state/plugins/codex-security");
  await fs.mkdir(state, { recursive: true });
  await save([completed]);
  await fs.rename(dirname(path), join(state, "validation-providers"));
  const readHome = (CODEX_HOME: string, CODEX_SECURITY_STATE_DIR?: string) =>
    savedValidationAssessments(
      { CODEX_HOME, CODEX_SECURITY_STATE_DIR },
      "scan",
      repo,
      ["occ_a"],
    );
  expect((await readHome(home)).get("occ_a")?.[0]).toEqual(expectedCompleted);
  expect((await readHome(otherHome)).size).toBe(0);
  expect((await readHome(otherHome, state)).get("occ_a")?.[0]).toEqual(
    expectedCompleted,
  );
});

test("a failed legacy refresh retains only the admission for a valid same-submission CLI result", async () => {
  const legacy = {
    ...completed,
    claimMatch: "on_target",
    proofObservation: { kind: "execution" },
  };
  await save([legacy], { schemaVersion: 3 });
  const result = await pollPlugin(Error("signed out"));
  expect(result.records.items[0]).toMatchObject({
    findingArn: completed.findingArn,
    submittedAt: completed.submittedAt,
    claimMatch: "unknown",
    verdict: "UNAVAILABLE",
  });
  expect(result.records.items[0]).not.toHaveProperty("proofObservation");
  await saveCli([conclusion]);
  expect(await selected()).toEqual(expected);
});

test.each(["duplicate", "invalid"])(
  "failed refreshes of a %s legacy admission keep unrelated CLI evidence out until recovery",
  async (kind) => {
    const third = {
      ...completed,
      findingId: "third",
      findingArn: prefix + "/code-findings/third",
      verdict: "NOT_EXPLOITABLE",
    };
    const legacy =
      kind === "duplicate"
        ? [completed, foreign]
        : [{ ...completed, findingId: "wrong" }];
    await save(legacy, { schemaVersion: kind === "duplicate" ? 4 : 3 });
    await saveCli([third]);
    expect(await selected()).toBeUndefined();
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await pollPlugin(Error("signed out"));
      expect(result.summary).toContain("ambiguous");
      expect(await selected()).toBeUndefined();
    }
    await pollPlugin(completed);
    expect(await selected()).toEqual(expectedCompleted);
  },
);

test("a confirmed issue move supersedes the old verdict and score in CLI request order", async () => {
  await fs.rm(path);
  // The old poll finishes late and has newer evidence for a different issue.
  await saveCli([moved], 2);
  expect(await saveCli([scored], 1)).toContain("occ_a");
  const active = await selected();
  expect(active?.verdict).toBe("NOT_EXPLOITABLE");
  expect(active?.issueSeverity).toBeUndefined();
  expect(active?.issueReachableFromAttacker).toBeUndefined();

  // A failed lookup on the way back cannot revive either verdict.
  await saveCli([timeout], 3);
  expect(await selected()).toBeUndefined();
  expect(await saveCli([pendingScore], 4)).toBeUndefined();
  expect(await selected()).toEqual(expectedPending);
  await fs.writeFile(path, JSON.stringify(config));
  await save([scored]);
  expect((await selected())?.issueSeverity).toBeUndefined();
});

test("returning to an issue does not settle a disputed verdict", async () => {
  await saveCli([validationTie]);
  await saveCli([moved]);
  await saveCli([completed]);
  expect(await selected()).toBeUndefined();
  await saveCli([newerValidation]);
  expect((await selected())?.verdict).toBe("EXPLOITABLE");
});

test("undated evidence from a detached issue cannot mask a dated confirmation", async () => {
  await saveCli([{ ...completed, freshness: { stale: false, reasons: [] } }]);
  await saveCli([unlinked]);
  await saveCli([completed]);
  expect(await selected()).toEqual(expectedCompleted);
});

test("a fallback for other members cannot mask a confirmed validation after relinking", async () => {
  const fallback = { ...newerValidation, resultScope: "issue" as const };
  await saveCli([fallback]); // Older releases did not mark other members' runs.
  await saveCli([unlinked]);
  await saveCli([
    { ...completed, siblingArtifacts: [fallback.validationArtifactId] },
  ]);
  expect(await selected()).toEqual(expectedCompleted);
});

test("a return during one CLI poll cannot restore the score from an earlier visit", async () => {
  await saveCli([scored]);
  await saveCli([{ ...pendingScore, issueChanged: true }]);
  expect(await selected()).toEqual(expectedPending);
});

test("issue moves require ordered CLI evidence and agreement with the workbench", async () => {
  await saveCli([completed, moved], 1);
  expect(await selected()).toBeUndefined();
  await save([completed]);
  expect(await saveCli([moved], 2)).toContain("occ_a");
  expect(await selected()).toBeUndefined();
  await save([timeout]);
  expect(await selected()).toBeUndefined();
  await save([moved]);
  expect((await selected())?.verdict).toBe("NOT_EXPLOITABLE");
});

test("a confirmed unlink suppresses previous verdicts until the issue is established again", async () => {
  await saveCli([completed]);
  await save([unlinked]);
  expect(await selected()).toBeUndefined();
  await fs.rm(path + ".result");
  await saveCli([unlinked]);
  expect((await selected())?.verdict).toBe("UNAVAILABLE");
  await saveCli([moved]);
  expect((await selected())?.verdict).toBe("NOT_EXPLOITABLE");
});

test("a validation dispute survives unlinking until a newer validation arrives", async () => {
  await pollPlugin(validationTie);
  await pollPlugin(unlinked);
  for (const validatedAt of [
    completed.freshness.validatedAt,
    "2026-11-21T01:59:00Z",
  ]) {
    const result = await pollPlugin({
      ...completed,
      issueFindingCount: 3,
      providerSeverity: "high",
      freshness: { ...completed.freshness, validatedAt },
    });
    expect(result.status).toBe("incomplete");
    expect(result.records.items[0]).toMatchObject({
      verdict: "UNKNOWN",
      issueFindingCount: 3,
      providerSeverity: "high",
    });
    expect(result.report).toContain(validationTie.unavailable);
    expect(result.report).not.toContain(completed.verdict);
  }
  expect((await pollPlugin(newerValidation)).status).toBe("complete");
});

test("a validation dispute does not block a different issue", async () => {
  await pollPlugin(validationTie);
  const result = await pollPlugin({
    ...completed,
    issueId: moved.issueId,
    issueArn: moved.issueArn,
  });
  expect(result.status).toBe("complete");
});

test("a first association without evidence can be completed by the CLI", async () => {
  await pollPlugin({
    ...unlinked,
    issueUnlinked: undefined,
    issueChanged: true,
  });
  await saveCli([scored]);
  expect((await selected())?.issueSeverity).toBe("critical");
});

test("a sibling-only bundle cannot resolve a disputed issue score after a move", async () => {
  await pollPlugin({ ...scoreTie, resultScope: "issue", siblingOnly: false });
  await pollPlugin(unlinked);
  await pollPlugin(sibling);
  await saveCli([sibling]);
  expect(await selected()).toBeUndefined();
});

test("a fresh score dispute also applies to an unmarked copy of the same issue fallback", async () => {
  await saveCli([{ ...scored, resultScope: "issue" }]);
  await saveCli([{ ...scoreTie, resultScope: "issue", siblingOnly: true }]);
  expect((await selected())?.scoringPending).toBe(true);
});

test("a failed score lookup preserves the dispute but its error clears on retry", async () => {
  await pollPlugin(scoreTie);
  const unavailable = "Score lookup failed";
  const failed = await pollPlugin({
    ...pendingScore,
    unavailable,
    reasons: [{ basis: "INFERRED", reason: unavailable }],
  });
  expect(failed.report).toContain(unavailable);
  expect(failed.records.items[0]?.freshness.scoredAt).toBe(
    scored.freshness.scoredAt,
  );
  const retry = await pollPlugin({
    ...scored,
    freshness: { ...scored.freshness, scoredAt: "2026-11-21T02:59:00Z" },
  });
  expect(retry.report).toContain("newer score");
  expect(JSON.stringify(retry.records)).not.toContain(unavailable);
});

test("returning to an issue requires confirming its validation and resolving its score dispute", async () => {
  await pollPlugin(scoreTie);
  expect((await pollPlugin(olderValidation)).records.items[0]?.verdict).toBe(
    completed.verdict,
  );
  await pollPlugin(moved);
  expect((await pollPlugin(olderValidation)).records.items[0]?.verdict).toBe(
    "UNKNOWN",
  );

  expect((await pollPlugin(scored)).retry).not.toBeNull();
  expect(await selected()).toEqual({
    ...expectedCompleted,
    scoringPending: true,
    freshness: {
      ...expectedCompleted.freshness,
      scoredAt: scored.freshness.scoredAt,
    },
  });
  expect((await pollPlugin(newerScore)).retry).toBeNull();
  expect(await selected()).toMatchObject({
    verdict: "EXPLOITABLE",
    issueSeverity: "critical",
    issueReachableFromAttacker: true,
  });
});

test("only a CLI request started after the plugin saw the issue return can confirm its score", async () => {
  // A failed first submission leaves a retry without a corresponding record.
  const retry = (item: Item) => pollPlugin(item, ["occ_b", "occ_a"]);
  await retry(scoreTie);
  await retry(moved);
  await retry(olderValidation);
  await saveCli([newerScore], 1);
  expect((await selected())?.issueSeverity).toBeUndefined();
  await saveCli([scored]);
  expect(await selected()).toEqual(expectedPending);
  await retry(pendingScore);
  expect((await selected())?.issueSeverity).toBeUndefined();
  await saveCli([newerScore]);
  expect((await selected())?.issueSeverity).toBe("critical");
  await retry(olderValidation);
  expect((await selected())?.issueSeverity).toBe("critical");
});

test("a fresh workbench poll can confirm a verdict before its score after a CLI-only unlink", async () => {
  await pollPlugin(scoreTie);
  await saveCli([unlinked]);
  await saveCli([olderValidation]);
  expect(await selected()).toBeUndefined();
  await pollPlugin(scored);
  const pending = await selected();
  expect(pending?.verdict).toBe("EXPLOITABLE");
  expect(pending?.issueSeverity).toBeUndefined();
  await pollPlugin(newerScore);
  expect((await selected())?.issueSeverity).toBe("critical");
});

test("a workbench batch spanning a CLI unlink cannot confirm the return", async () => {
  await save([scored], {
    polls: { occ_a: { requestedAt: 1, changedAt: 4 } },
  });
  await saveCli([unlinked], 2);
  await saveCli([timeout], 3);
  expect(await selected()).toBeUndefined();
});

test.each(["move", "unlink"])(
  "a workbench score read after a CLI %s but during an unlink cannot confirm the return",
  async (firstResult) => {
    // The first CLI request finishes after the second and the workbench poll.
    await saveCli([firstResult === "move" ? moved : unlinked], 2);
    await pollPlugin(scored);
    await saveCli([unlinked], 1);
    await saveCli([pendingScore]);
    expect((await selected())?.scoringPending).toBe(true);
  },
);

test("a CLI verdict from before unlinking cannot return when plugin retries finish", async () => {
  const opposite = { ...newerValidation, verdict: "NOT_EXPLOITABLE" } as const;
  await saveCli([opposite], 1);
  await pollPlugin(unlinked);
  expect((await pollPlugin(pendingScore)).retry).not.toBeNull();
  expect(await selected()).toBeUndefined();
  expect((await pollPlugin(completed)).retry).toBeNull();
  expect(await selected()).toBeUndefined();
  await saveCli([opposite]);
  expect((await selected())?.verdict).toBe(opposite.verdict);
});

test.each([
  ["older run", pendingScore, olderValidation],
  ["sibling-only run", pendingScore, sibling],
  [
    "sibling-only run after an issue verdict",
    { ...pendingScore, resultScope: "issue", siblingOnly: false },
    sibling,
  ],
] as const)(
  "a score retry cannot accept a contrary %s",
  async (_, prior, replacement) => {
    await pollPlugin(prior);
    await pollPlugin(Error("Connection lost"));
    const result = await pollPlugin({
      ...replacement,
      scoringPending: undefined,
      scoringArtifactId: "other-score",
      verdict: "NOT_EXPLOITABLE",
    });
    expect(result.status).toBe("incomplete");
    expect(result.records.items[0]?.scoringArtifactId).toBeUndefined();
    const { resultScope } = prior;
    expect(await selected()).toEqual({ ...expectedPending, resultScope });
    expect((await pollPlugin({ ...scored, resultScope })).status).toBe(
      "complete",
    );
  },
);

test.each([
  ["score conflict", scoreTie],
  ["score timeout", pendingScore],
] as const)(
  "a newer score after a %s cannot resolve tied validations",
  async (_, prior) => {
    await pollPlugin(prior);
    const conflict = await pollPlugin({
      ...scored,
      validationArtifactId: "other",
      verdict: "NOT_EXPLOITABLE",
    });
    expect(conflict.records.items[0]?.verdict).toBe("UNKNOWN");
    expect(conflict.records.items[0]?.validationArtifactId).toBeUndefined();
    expect((await pollPlugin(newerScore)).status).toBe("incomplete");
    expect((await pollPlugin(newerValidation)).status).toBe("complete");
  },
);

test("a pending linked score survives transport failures until a move is observed", async () => {
  const prior = { ...completed, scoringPending: true };
  await pollPlugin(prior);
  const failed = {
    ...timeout,
    unavailable: "signed out",
    terminalStatus: undefined,
    validationArtifactId: undefined,
  };
  for (const result of [Error("signed out"), failed]) {
    expect((await pollPlugin(result)).retry?.[0]?.record).toMatchObject({
      verdict: "EXPLOITABLE",
      validationArtifactId: prior.validationArtifactId,
      scoringPending: true,
      unavailable: failed.unavailable,
    });
  }
  const movedResult = await pollPlugin({
    ...failed,
    issueId: moved.issueId,
    issueArn: moved.issueArn,
  });
  expect(movedResult.retry?.[0]?.record).toMatchObject({
    issueId: moved.issueId,
    verdict: "UNAVAILABLE",
    validationArtifactId: undefined,
  });
});

test("snapshot timestamps are optional and must fit the JavaScript Date range", async () => {
  await saveCli([conclusion]);
  const dir = await cliDirectory();
  const name = (await fs.readdir(dir)).find((name) => name.endsWith(".json"))!;
  const file = join(dir, name);
  const saved = JSON.parse(await fs.readFile(file, "utf8"));
  const entry = saved.entries[0];
  async function rewrite() {
    saved.checksum = hash("sha256", JSON.stringify(saved.entries));
    await fs.writeFile(file, JSON.stringify(saved));
  }
  const environment = { CODEX_SECURITY_STATE_DIR: root };
  const limit = 8_640_000_000_000_000;
  for (const time of [undefined, 0.5, -limit, limit]) {
    entry.requestedAt = time;
    entry.completedAt = time;
    await rewrite();
    expect(await selected()).toEqual(expected);
  }
  for (const field of ["requestedAt", "completedAt"]) {
    for (const invalid of [limit + 1, -limit - 1, "yesterday"]) {
      entry[field] = invalid;
      await rewrite();
      await expect(
        validationHistory(environment, "scan", repo, ["occ_a"]),
      ).rejects.toThrow("Cannot verify the saved validation history.");
      expect(await selected()).toBeUndefined();
    }
    delete entry[field];
  }
});
