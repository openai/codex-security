import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  symlinkSync,
  unlinkSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, test } from "bun:test";
// Public 0.1.2 package, Fulcio certificate and decoded SLSA statement from
// npm audit signatures --json --include-attestations. Tests exercise our checks
// after npm verifies the signature, using a small local tarball stand-in.
import release from "./fixtures/npm-release-0.1.2.json" with { type: "json" };
import { git, gitFixtureEnv, initGitFixture } from "./git-fixture.js";
import { releaseRunner } from "./support/release-runner.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import {
  gitText,
  bashCommand,
  jqSetup,
  runCommand,
  writeSource,
} from "./support/shell.js";
import {
  workflow,
  expression,
  bindValues,
  namedStep,
  type Workflow,
  type WorkflowStep,
} from "./support/workflow.js";
import { readStepOutputs } from "./support/workflow-script.js";

import {
  type ReleaseMetadata,
  parseReviewedReleaseNotes,
  extractHistoricalReleaseSummary,
  resolveReleaseSummary,
  releaseVersion,
  releaseTagVersion,
  requireReleaseIncrease,
  publishedReleaseMode,
  requirePublishedReleaseIncrease,
  releaseHistory,
  verifyPublishedRelease,
  verifyGitHubPublishedRelease,
  verifySignatureAudit,
  verifyRecoveredSignatureAudit,
  verifyGitHubRelease,
} from "../scripts/release-automation.mjs";

const automationScript = new URL(
  "../scripts/release-automation.mjs",
  import.meta.url,
);

const releaseCommit = "1e03c89ad22d2df5ae65b146be1483b3608572a9";
const tagObject = "a".repeat(40);
const otherCommit = "b".repeat(40);
const packageName = "@openai/codex-security";
const releaseRun = "30481596229";
const releaseRepository = "openai/codex-security";
const combinedPublisher = "Publish npm and container images";
const recoveryPublisher = "Verify existing npm release";
const releaseWorkflowTimeout = process.platform === "win32" ? 20_000 : 10_000;

const directories = createTemporaryDirectoriesSync(true);
afterEach(directories.cleanup);

function lines(path: string) {
  return existsSync(path)
    ? readFileSync(path, "utf8").split(/\r?\n/u).filter(Boolean)
    : [];
}

const bash = bashCommand();

function runShell(
  script: string,
  env: NodeJS.ProcessEnv,
  options: { cwd?: string; timeout?: number } = {},
) {
  return runCommand(bash, ["-c", `${jqSetup}\n${script}`], {
    ...options,
    env: { ...gitFixtureEnv(), ...env },
  });
}

function releaseWorkspace(cwd = directories.create("release workflow ")) {
  const sdk = join(cwd, "sdk/typescript");
  mkdirSync(sdk, { recursive: true });
  symlinkSync(
    fileURLToPath(new URL("../scripts", import.meta.url)),
    join(sdk, "scripts"),
    process.platform === "win32" ? "junction" : "dir",
  );
  return cwd;
}

const summaryStart = "<!-- codex-security-release-summary:start -->";
const summaryEnd = "<!-- codex-security-release-summary:end -->";
function summaryBlock(text: string) {
  return `${summaryStart}\n${text}\n${summaryEnd}`;
}

const tagError = "tag must still point to the verified commit";
const assetError = "asset must match the verified npm artifact";
const existingError = "Unable to resolve the existing GitHub Release";
const preload = new URL("./fixtures/gh-release-publisher.mjs", import.meta.url);
const tagPreload = new URL("./fixtures/release-tag-api.mjs", import.meta.url);
const resolverPath =
  ".github/actions/revalidate-release-tag/resolve-release-tag.cjs";
const resolver = readFileSync(
  new URL("../../../" + resolverPath, import.meta.url),
  "utf8",
);
const history = createTemporaryDirectoriesSync(true);
afterAll(history.cleanup);
function createHistory() {
  const checkout = history.create("release history ");
  initGitFixture(checkout, { README: "initial" });
  git(checkout, "tag", "npm-v0.1.0");
  const commit = () => {
    git(checkout, "add", ".");
    git(checkout, "commit", "--allow-empty", "-qm", "release");
    return git(checkout, "rev-parse", "HEAD");
  };
  const legacy = commit();
  writeSource(checkout, resolverPath, resolver);
  writeSource(checkout, ".github/release.yml", "changelog: {}");
  const current = commit();
  const header = "<!-- release-version: 0.1.2 -->\n";
  writeSource(checkout, ".github/release-notes.md", header + "Reviewed");
  const reviewed = commit();
  writeSource(
    checkout,
    ".github/release-notes.md",
    header + "Reviewed\0summary",
  );
  const invalid = commit();
  git(checkout, "tag", "npm-v0.1.1");
  // Build a real tree entry without writing its blob to the object database.
  const entry = `100644,${otherCommit},.github/release-notes.md`;
  git(checkout, "update-index", "--cacheinfo", entry);
  const tree = git(checkout, "write-tree", "--missing-ok");
  const unreadable = git(
    checkout,
    "commit-tree",
    tree,
    "-p",
    reviewed,
    "-m",
    "partial",
  );
  releaseWorkspace(checkout);
  return { checkout, legacy, current, reviewed, invalid, unreadable };
}
let commits: ReturnType<typeof createHistory>;
type Publication = {
  request?: string[];
  writes: { action: string; latest?: string; path?: string; notes?: string }[];
};
async function runPublisher(options: {
  source?: Exclude<keyof typeof commits, "checkout">;
  hasAction?: boolean;
  existingStatus?: number | "malformed" | "network";
  latestStatus?: number;
  latestTag?: string;
  existingNotes?: string;
  generatedNotes?: string;
  generateStatus?: number;
  exit?: number;
  tagType?: "missing" | "tag";
  moveTag?: "generate" | "latest";
  downloadedArchive?: string;
  registryVersions?: readonly string[];
}) {
  const { checkout } = (commits ??= createHistory());
  const sha = commits[options.source ?? "current"];
  const input = directories.create("verified release ");
  const path = join(input, "verified archive.tgz");
  writeFileSync(path, archive);
  const receipt = join(input, "requests.json");
  writeFileSync(receipt, '{"writes":[]}');
  const step = namedStep(
    githubReleaseWorkflow.jobs["release"]!.steps!,
    "Publish GitHub Release and generated notes",
  );
  const result = await runShell(
    step.run!,
    {
      ...bindValues(step.env!, {
        github: { token: "fixture-token", sha: commits.invalid },
        steps: {
          release: { outputs: { sha, tag: releaseTag, version: "0.1.2" } },
          action: { outputs: { present: options.hasAction ? "true" : "" } },
          artifact: { outputs: { archive: path } },
        },
      }),
      NODE_OPTIONS: "--import=" + preload.href,
      GITHUB_REPOSITORY: releaseRepository,
      PUBLISH_INPUT: JSON.stringify({ receipt, digest, ...options }),
    },
    { cwd: checkout },
  );
  const { request, writes } = JSON.parse(
    readFileSync(receipt, "utf8"),
  ) as Publication;
  if (result.status === 0 || writes.length) {
    expect(request?.sort()).toEqual([
      ...(options.source === "legacy"
        ? []
        : ["configuration_file_path=.github/release.yml"]),
      "previous_tag_name=npm-v0.1.0",
      "tag_name=npm-v0.1.2",
      "target_commitish=" + sha,
    ]);
  }
  const mutations = writes.map(({ path, ...mutation }) => {
    if (path) expect(existsSync(path)).toBe(false);
    return mutation;
  });
  return { ...result, writes: mutations };
}

const archive = Buffer.from("verified codex security release artifact");
const integrity =
  "sha512-" + createHash("sha512").update(archive).digest("base64");
const sha512 = createHash("sha512").update(archive).digest("hex");
const digest = "sha256:" + createHash("sha256").update(archive).digest("hex");
const protectedReleaseWorkflow = workflow("node-release");
const releaseCutWorkflow = workflow("node-release-cut");
const githubReleaseWorkflow = workflow("node-github-release");
const releaseLabelsWorkflow = workflow("node-release-labels");
const titleWorkflow = workflow("validate-pr-title");
const expected = {
  version: "0.1.2",
  gitHead: releaseCommit,
  repository: releaseRepository,
  runId: releaseRun,
};
const verified = {
  version: "0.1.2",
  gitHead: releaseCommit,
  integrity,
  sha256: digest.slice("sha256:".length),
};
const provenance = { ...expected, runAttempt: "1", sha512 };
const predicateType = "https://slsa.dev/provenance/v1";
const attestations = { provenance: { predicateType } };
const publishedMetadata = {
  name: packageName,
  version: "0.1.2",
  gitHead: releaseCommit,
  "dist.integrity": integrity,
  "dist.attestations": attestations,
};

// From npm 11.12.1 audit signatures --json --include-attestations for 0.1.2.
// npm verifies the signatures. Our verifier consumes the claims in its output.
// Keep the original statement, substituting only the digest of our small archive.
type Statement = typeof release.statement;
const cert = (rawBytes: string) => ({ certificate: { rawBytes } });
function signatureAudit(
  edit?: (s: Statement) => void,
  verificationMaterial: object = cert(release.certificate),
) {
  const statement = structuredClone(release.statement);
  statement.subject[0]!.digest.sha512 = sha512;
  edit?.(statement);
  const payload = Buffer.from(JSON.stringify(statement)).toString("base64");
  const bundle = { verificationMaterial, dsseEnvelope: { payload } };
  const entry = {
    ...release.package,
    attestationBundles: [
      { predicateType: release.publishPredicate },
      { predicateType, bundle },
    ],
  };
  return { invalid: [], missing: [], verified: [entry] };
}

// Change one Fulcio extension, preserving the DER lengths and all other claims.
function alterExtension(id: number, value: string, replacement: string) {
  const bytes = Buffer.from(release.certificate, "base64");
  const prefix = Buffer.from("2b0601040183bf3001", "hex");
  const oid = bytes.indexOf(Buffer.concat([prefix, Buffer.from([id])]));
  const next = bytes.indexOf(prefix, oid + prefix.length);
  const pos = bytes.indexOf(value, oid + prefix.length + 1);
  if (
    oid < 0 ||
    pos < 0 ||
    (next >= 0 && next < pos) ||
    Buffer.byteLength(value) !== Buffer.byteLength(replacement)
  )
    throw new Error("Invalid replacement for Fulcio extension " + id);
  bytes.write(replacement, pos);
  return cert(bytes.toString("base64"));
}

const attempt = (number: string) => (s: Statement) => {
  s.predicate.runDetails.metadata.invocationId =
    "https://github.com/openai/codex-security/actions/runs/30481596229/attempts/" +
    number;
};
const signedAudit = signatureAudit(
  attempt("3"),
  alterExtension(21, "/attempts/1", "/attempts/3"),
);

function workflowStepShell(workflow: Workflow, stepName: string) {
  const step = namedStep(
    Object.values(workflow.jobs).flatMap((job) => job.steps ?? []),
    stepName,
  );
  if (typeof step.run !== "string") {
    throw new Error(`Workflow step has no shell script: ${stepName}`);
  }
  return step.run;
}

const releaseTag = "npm-v0.1.2";
const runFields = {
  path: ".github/workflows/node-release.yml@refs/tags/npm-v0.1.2",
  head_sha: releaseCommit,
  head_branch: releaseTag,
  event: "workflow_dispatch",
  status: "completed",
  conclusion: "success",
};
const lightweight = { type: "commit", sha: releaseCommit };
const annotated = { type: "tag", sha: tagObject };
const tagAction = Bun.YAML.parse(
  readFileSync(
    new URL(
      "../../../.github/actions/revalidate-release-tag/action.yml",
      import.meta.url,
    ),
    "utf8",
  ),
) as { runs: { steps: WorkflowStep[] } };
const cut = workflowStepShell(
  releaseCutWorkflow,
  "Create the exact merged release tag",
);
const validate = tagAction.runs.steps[0]!.run!;
const resolve = workflowStepShell(
  githubReleaseWorkflow,
  "Resolve the successful protected release",
);

async function runTagStep(
  script: string,
  {
    tag = lightweight as typeof lightweight | null,
    peeled = lightweight,
    runId = releaseRun,
    ref = "refs/tags/" + releaseTag,
    fields = {} as Partial<typeof runFields>,
    initialStatus = "",
    lookupFailure = "",
    trigger = otherCommit,
  } = {},
) {
  const root = directories.create("release wait '-");
  const { checkout, current } = (commits ??= createHistory());
  if (script !== cut) writeSource(root, resolverPath, resolver);
  const base = "repos/" + releaseRepository;
  const run = { ...runFields, ...fields };
  const responses = (body: object) =>
    JSON.stringify({
      [`${base}/git/ref/tags/${releaseTag}`]: tag && { object: tag },
      [`${base}/git/tags/${tagObject}`]: { object: peeled },
      [`${base}/commits/${releaseTag}`]: { sha: otherCommit }, // A same-named branch.
      [`${base}/actions/runs/${releaseRun}`]: body,
      list: [
        { databaseId: 99, status: "in_progress", conclusion: null },
        { databaseId: 100, status: "completed", conclusion: "failure" },
        {
          databaseId: Number(releaseRun),
          status: "completed",
          conclusion: "success",
        },
      ],
    });
  const result = await runShell(
    `
sleep() { echo "$1" >> waits; RESPONSES=$AFTER; }
gh() {
  local endpoint=$2
  if [[ "$1 $2 $3" == "api --method POST" ]]; then
    echo "$4" >> writes
    shift 4
    for field do [[ "$field" == *=* ]] && echo "$field" >> writes; done
    return 0
  fi
  if [[ "$1 $2" == "run list" ]]; then
    [[ " $* " == *" --commit $RELEASE_SHA "* && " $* " == *" --workflow node-release.yml "* ]] || return 64
  fi
  local filter
  while [[ "$#" -gt 0 ]]; do
    if [[ "$1" == --jq ]]; then filter="$2"; break; fi
    shift
  done
  jq -r --arg key "$endpoint" '(.[$key] // error($key)) | '"$filter" <<< "$RESPONSES"
}
${script}`,
    {
      GITHUB_REPOSITORY: releaseRepository,
      GITHUB_SHA: trigger,
      GIT_DIR: join(checkout, ".git"),
      GITHUB_WORKFLOW_SHA: current,
      GITHUB_ACTION_PATH: join(root, ".github/actions/revalidate-release-tag"),
      RUNNER_TEMP: root,
      NODE_OPTIONS: `--import=${tagPreload}`,
      RELEASE_SHA: releaseCommit,
      RELEASE_TAG: releaseTag,
      LOOKUP_FAILURE: lookupFailure,
      GITHUB_REF_TYPE: "tag",
      GITHUB_REF: ref,
      GITHUB_REF_NAME: releaseTag,
      GITHUB_OUTPUT: "outputs",
      INPUT_TAG: releaseTag,
      INPUT_RUN_ID: runId,
      RESPONSES: responses(
        initialStatus
          ? { ...run, status: initialStatus, conclusion: null }
          : run,
      ),
      AFTER: responses(run),
    },
    { cwd: root, timeout: releaseWorkflowTimeout },
  );
  return {
    ...result,
    outputs: lines(join(root, "outputs")),
    waits: lines(join(root, "waits")),
    writes: lines(join(root, "writes")),
  };
}

type LabelHistory = readonly (readonly [label: string, actor: string | null])[];
const labelHead = {
  repo: { id: 42 },
  ref: "fix/$(whoami)",
  sha: releaseCommit,
};
const labelPr = {
  number: 17,
  head: labelHead,
  state: "open",
  base: { ref: "main" },
  created_at: "2026-01-01T00:00:00Z",
  closed_at: null as string | null,
  merged_at: null as string | null,
};
async function runReleaseLabels(
  title: string,
  history: LabelHistory = [],
  race = false,
  pulls = [labelPr],
  associated: number[] = [],
) {
  const events = history.map(([name, login]) => ({
    event: "labeled",
    label: { name },
    actor: login === null ? null : { login },
  }));
  const labels = [...new Set(history.map(([name]) => name))].map((name) => ({
    name,
  }));
  const script = workflowStepShell(
    releaseLabelsWorkflow,
    "Categorize pull request without checking out its code",
  );
  const mock = `
issue=repos/test/codex-security/issues/17
repo_labels=repos/test/codex-security/labels
gh() {
  [[ "$1" == api ]] || return 64
  shift
  local method=GET
  if [[ "$1" == --method ]]; then method="$2"; shift 2; fi
  local endpoint="$1"
  case "$method $endpoint" in
    "GET repos/test/codex-security/pulls")
      [[ " $* " == *" head=$HEAD_FILTER "* ]] || return 65
      echo "$PULLS" ;;
    "GET $issue/timeline?per_page=100")
      [[ "$2" == --paginate ]] || return 65
      jq -c '.[] | [.]' <<< "$EVENTS" ;;
    "GET $repo_labels/"*) [[ "$LABEL_EXISTS" == true ]] ;;
    "POST $repo_labels") LABEL_EXISTS=true; return 1 ;; # Concurrent creation.
    "DELETE $issue/labels/"*) echo "-\${endpoint##*/}" >> mutations ;;
    "POST $issue/labels")
      [[ "$2" == -f && "$3" == "labels[]="* && "$LABEL_EXISTS" == true ]] || return 65
      echo "+\${3#*=}" >> mutations ;;
    *) return 66 ;;
  esac
}`;
  const cwd = directories.create("release labels ");
  writeFileSync(
    join(cwd, "event.json"),
    JSON.stringify({
      workflow_run: {
        head_repository: { id: labelHead.repo.id, owner: { login: "fork" } },
        head_branch: labelHead.ref,
        head_sha: labelHead.sha,
        created_at: "2026-01-01T00:00:01Z",
        pull_requests: associated.map((number) => ({ number })),
        display_title: "feat: obsolete title",
      },
    }),
  );
  const result = await runShell(
    `${mock}\n${script}`,
    {
      GITHUB_REPOSITORY: "test/codex-security",
      GITHUB_EVENT_PATH: "event.json",
      HEAD_FILTER: `fork:${labelHead.ref}`,
      PULLS: JSON.stringify(pulls.map((pr) => ({ ...pr, title, labels }))),
      EVENTS: JSON.stringify(events),
      LABEL_EXISTS: String(!race),
    },
    { cwd },
  );
  return {
    ...result,
    mutations: lines(join(cwd, "mutations")),
  };
}

describe("reviewed release note helpers", () => {
  const header = "<!-- release-version: 1.2.3 -->";
  test("removes a matching version header and trailing newlines without flattening the notes", () => {
    expect(
      parseReviewedReleaseNotes(
        "1.2.3",
        `${header}\n## Highlights\n\nDetails\n\n`,
      ),
    ).toBe("## Highlights\n\nDetails");
  });

  test.each([
    "Reviewed summary",
    header,
    `${header}\n \t\u00a0\u2007\u202f\ufeff`,
    `${header}\nReviewed\0summary`,
  ])("rejects invalid reviewed notes %j", (notes) => {
    expect(() => parseReviewedReleaseNotes("1.2.3", notes)).toThrow(
      "include a reviewed summary",
    );
  });

  test("recognizes standalone historical markers only at the beginning of the notes", () => {
    const summary = `Historical ${summaryStart} text`;
    const marked =
      `${summaryBlock(summary)}\n\nGenerated ${summaryEnd}`.replaceAll(
        "\n",
        "\r\n",
      );
    expect(extractHistoricalReleaseSummary(marked)).toBe(summary);
    expect(
      extractHistoricalReleaseSummary(`Generated title\n${marked}`),
    ).toBeNull();
    expect(
      extractHistoricalReleaseSummary(`Title ${summaryStart}text${summaryEnd}`),
    ).toBeNull();
  });

  test.each([
    [summaryStart, "markers are malformed"],
    [
      `${summaryBlock("Reviewed")}\n\nGenerated\n${summaryStart}`,
      "markers are malformed",
    ],
    [`${summaryBlock("Reviewed")}\nGenerated`, "markers are malformed"],
    [summaryBlock(" \t"), "summary is empty"],
    [summaryBlock("Reviewed\0summary"), "summary is empty"],
  ])("rejects invalid historical notes %j", (notes, message) => {
    expect(() => extractHistoricalReleaseSummary(notes)).toThrow(message);
  });

  test("does not fall back when a tagged summary is invalid", () => {
    expect(() =>
      resolveReleaseSummary(
        "1.2.3",
        "<!-- release-version: 1.2.2 -->\nWrong version",
        "<!-- codex-security-release-summary:start -->\nHistorical summary\n<!-- codex-security-release-summary:end -->",
      ),
    ).toThrow("Release notes must start with <!-- release-version: 1.2.3 -->");
  });
});

describe("stable npm release versions", () => {
  test("rejects another package", () => {
    expect(() =>
      releaseVersion({ name: "codex-security", version: "0.1.2" }),
    ).toThrow("Release package must be @openai/codex-security.");
  });

  test.each(["0.1.2-beta.1", "01.1.2", "0.1"])(
    "rejects unstable or malformed version %s",
    (version) => {
      expect(() =>
        releaseVersion({ name: "@openai/codex-security", version }),
      ).toThrow("Release package must have a stable X.Y.Z version.");
    },
  );
});

describe("protected Git release refs", () => {
  test.each([
    ["branch", "refs/tags/npm-v0.1.2", releaseTag, "real Git tag"],
    ["tag", "refs/tags/npm-v0.1.3", releaseTag, "real Git tag"],
    [
      "tag",
      "refs/tags/npm-v0.1.2-beta",
      "npm-v0.1.2-beta",
      "stable npm-vX.Y.Z",
    ],
    [
      "tag",
      "refs/tags/npm-v0.1.3",
      "npm-v0.1.3",
      "match the stable package version",
    ],
  ] as const)("rejects %s %s with ref name %s", (type, ref, name, message) => {
    expect(() =>
      releaseTagVersion(type, ref, name, {
        name: packageName,
        version: "0.1.2",
      }),
    ).toThrow(message);
  });
});

describe("monotonic stable release versions", () => {
  test("requires a strictly increasing numeric version, including beyond the safe integer limit", () => {
    expect(
      requireReleaseIncrease("9007199254740993.0.0", "9007199254740992.9.9"),
    ).toBe("9007199254740993.0.0");
    for (const version of ["0.1.1", "0.1.2"]) {
      expect(() => requireReleaseIncrease(version, "0.1.2")).toThrow(
        "greater than the previous stable version",
      );
    }
    expect(() => requireReleaseIncrease("0.1.3-beta.1", "0.1.2")).toThrow(
      "stable X.Y.Z",
    );
  });

  test("compares every published stable version numerically", () => {
    expect(
      requirePublishedReleaseIncrease("0.1.11", [
        "0.1.9",
        "0.1.10",
        "0.2.0-beta.1",
      ]),
    ).toBe("0.1.11");
  });

  test("rejects a registry response containing a string instead of version history", () => {
    expect(() => publishedReleaseMode("0.1.2", "0.1.2")).toThrow(
      "must be an array",
    );
  });

  test("rejects a previously published release version", () => {
    expect(() =>
      requirePublishedReleaseIncrease("0.1.2", ["0.1.0", "0.1.2"]),
    ).toThrow(
      "Release version must be greater than every published stable version.",
    );
  });
});

describe("published GitHub and npm release history", () => {
  test("chooses the highest reachable published predecessor using stable npm and GitHub versions", () => {
    expect(
      releaseHistory("npm-v0.1.14", {
        registryVersions: ["0.1.9", "0.1.11", "0.1.14", "0.1.15-beta.1"],
        githubReleaseTags: [
          "npm-v0.1.10",
          "npm-v0.1.8",
          "npm-v0.1.14",
          "npm-v0.1.15-beta.1",
          "action-v0.1.12",
          "action-v0.1.15-beta.1",
          "container-v99.0.0",
        ],
        // 11 was published on another branch. Only the Action was published for 12.
        reachableTags: [
          "npm-v0.1.8",
          "npm-v0.1.9",
          "npm-v0.1.10",
          "npm-v0.1.12",
          "npm-v0.1.14",
        ],
      }),
    ).toEqual({ previousTag: "npm-v0.1.10", makeLatest: true });
  });

  test("uses npm history for backfills with no GitHub releases", () => {
    expect(
      releaseHistory("npm-v0.1.2", {
        registryVersions: ["0.1.1", "0.1.3"],
        githubReleaseTags: [],
        reachableTags: ["npm-v0.1.1"],
      }),
    ).toEqual({ previousTag: "npm-v0.1.1", makeLatest: false });
  });

  test("rejects invalid release history inputs", () => {
    expect(() =>
      releaseHistory("0.1.2", {
        registryVersions: [],
        githubReleaseTags: [],
        reachableTags: [],
      }),
    ).toThrow("Release tags must identify a stable npm-vX.Y.Z version.");
  });
});

describe("published npm release verification", () => {
  test("rejects a branch name even when both gitHead values agree", () => {
    expect(() =>
      verifyPublishedRelease(
        { ...publishedMetadata, gitHead: "main" },
        archive,
        { ...expected, gitHead: "main" },
      ),
    ).toThrow("commit SHA");
  });

  test.each([
    [{ version: "0.1.3" }, "match the release version"],
    [
      { "dist.integrity": "sha512-wrong" },
      "match the verified release artifact",
    ],
    [{ "dist.attestations": undefined }, "SLSA v1 provenance"],
  ])("rejects unexpected metadata %j", (fields, message) => {
    expect(() =>
      verifyPublishedRelease(
        { ...publishedMetadata, ...fields },
        archive,
        expected,
      ),
    ).toThrow(message);
  });
});

const verifiedNpm = `npm() {
  case "$1" in
    view) [[ "$2" == "$PACKAGE" ]] || return 64; echo "$METADATA" ;;
    install) [[ "\${!#}" == "$PACKAGE" && " $* " == *" --ignore-scripts "* ]] ;;
    audit) [[ "$2" == signatures && " $* " == *" --include-attestations "* ]] || return 64; echo "$AUDIT" ;;
    pack) [[ "\${EXPIRED:-}" == true && "$2" == "$PACKAGE" && " $* " == *" --ignore-scripts "* ]] || return 64
      printf '%s' "$ARCHIVE" > dist/release.tgz ;;
    *) return 65 ;;
  esac
}`;

describe("protected npm verification", () => {
  const daybreak = { ...publishedMetadata, name: "@openai/daybreak" };
  const audit = signatureAudit((statement) => {
    statement.subject[0]!.name = "pkg:npm/%40openai/daybreak@0.1.2";
  });
  audit.verified[0]!.name = daybreak.name;
  const wrongSubject = signatureAudit();
  wrongSubject.verified[0]!.name = daybreak.name;

  const codex = publishedMetadata;
  test.each([
    ["publish", "", daybreak, audit, archive, releaseRun],
    ["recover", "", daybreak, audit, archive, "123"],
    [
      "publish",
      "integrity",
      daybreak,
      audit,
      Buffer.from("rebuilt"),
      releaseRun,
    ],
    ["recover", "integrity", daybreak, audit, Buffer.from("rebuilt"), "123"],
    ["publish", "successful release run", daybreak, audit, archive, "123"],
    ["recover", "must be @openai/daybreak", codex, audit, archive, "123"],
    ["recover", "exact published", daybreak, wrongSubject, archive, "123"],
    ["legacy", "", codex, signatureAudit(), archive, "123"],
  ] as const)(
    "checks the uploaded candidate for %s (error %j)",
    (mode, error, metadata, report, candidate, run) => {
      const cwd = releaseWorkspace();
      const legacy = mode === "legacy";
      const script = ".github/scripts/verify-npm-release.sh";
      writeSource(
        cwd,
        script,
        readFileSync(new URL("../../../" + script, import.meta.url)),
      );
      writeSource(
        cwd,
        legacy ? "dist/release.tgz" : "dist/daybreak/release.tgz",
        candidate,
      );
      const execute = releaseRunner(cwd, {
        needs: { verify: { outputs: { version: expected.version } } },
        steps: { daybreak: { outputs: { mode } } },
      });
      const result = execute(
        protectedReleaseWorkflow,
        legacy ? "recover" : "publish",
        legacy
          ? "Verify recovered npm release provenance"
          : "Verify Daybreak publication and provenance",
        {
          PACKAGE:
            (legacy ? packageName : daybreak.name) + "@" + expected.version,
          GITHUB_SHA: releaseCommit,
          GITHUB_REPOSITORY: releaseRepository,
          GITHUB_RUN_ID: run,
          METADATA: JSON.stringify(metadata),
          AUDIT: JSON.stringify(report),
        },
        `
${verifiedNpm}
export -f npm`,
      );
      expect(result.status, result.stderr).toBe(error ? 1 : 0);
      if (error) expect(result.stderr).toContain(error);
    },
  );
});

describe("GitHub release publication verification", () => {
  test("accepts nested public npm metadata", () => {
    const metadata = {
      name: packageName,
      version: "0.1.2",
      gitHead: releaseCommit,
      dist: { integrity, attestations },
    };
    expect(
      verifyGitHubPublishedRelease(metadata, archive, expected, provenance),
    ).toEqual(verified);
  });

  test.each(["0.1.0", "0.1.1"])(
    "recovers the missing gitHead only from verified provenance for %s",
    (version) => {
      const metadata: ReleaseMetadata = { ...publishedMetadata, version };
      delete metadata["gitHead"];

      expect(
        verifyGitHubPublishedRelease(
          metadata,
          archive,
          { ...expected, version },
          { ...provenance, version },
        ),
      ).toEqual({ ...verified, version });

      expect(() =>
        verifyPublishedRelease(metadata, archive, { ...expected, version }),
      ).toThrow("npm package gitHead must match release commit");
    },
  );

  test("rejects a missing gitHead on all later npm releases", () => {
    const metadata: ReleaseMetadata = { ...publishedMetadata };
    delete metadata["gitHead"];

    expect(() =>
      verifyGitHubPublishedRelease(metadata, archive, expected, provenance),
    ).toThrow("Only npm releases 0.1.0 and 0.1.1 may omit gitHead.");
  });

  test("rejects a mismatched historical npm gitHead", () => {
    expect(() =>
      verifyGitHubPublishedRelease(
        {
          ...publishedMetadata,
          version: "0.1.0",
          gitHead: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        },
        archive,
        { ...expected, version: "0.1.0" },
        { ...provenance, version: "0.1.0" },
      ),
    ).toThrow("npm package gitHead must match release commit");
  });

  test.each([
    { version: "0.1.1" },
    { gitHead: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
    { repository: "different/codex-security" },
    { runId: "30481596228" },
    { sha512: "0".repeat(128) },
  ])("rejects signed provenance that does not match %j", (mismatch) => {
    expect(() =>
      verifyGitHubPublishedRelease(publishedMetadata, archive, expected, {
        ...provenance,
        ...mismatch,
      }),
    ).toThrow("Verified signed npm provenance must match the GitHub release.");
  });

  test("rejects missing verified provenance", () => {
    expect(() =>
      verifyGitHubPublishedRelease(
        publishedMetadata,
        archive,
        expected,
        // @ts-expect-error Verification always requires signed provenance.
        undefined,
      ),
    ).toThrow("Verified signed npm provenance must match the GitHub release.");
  });
});

describe("verified npm provenance", () => {
  const verify = (report: ReleaseMetadata) =>
    verifySignatureAudit(report, archive, expected);
  const recover = (report: ReleaseMetadata) =>
    verifyRecoveredSignatureAudit(report, archive, {
      version: "0.1.2",
      gitHead: releaseCommit,
      repository: releaseRepository,
    });
  const report = signatureAudit();
  const entry = report.verified[0]!;

  test("selects the package, version and SLSA bundle from npm's audit", () => {
    const decoy = { ...entry, attestationBundles: [] };
    expect(
      verify({
        ...report,
        verified: [
          { ...decoy, name: "@openai/codex" },
          { ...decoy, version: "0.1.3" },
          entry,
        ],
      }),
    ).toEqual(provenance);
    const chain = {
      x509CertificateChain: {
        certificates: [{ rawBytes: release.certificate }],
      },
    };
    expect(verify(signatureAudit(undefined, chain))).toEqual(provenance);
  });

  test("the signer and statement authenticate the run and attempt during recovery", () => {
    expect(recover(signedAudit)).toEqual({ ...provenance, runAttempt: "3" });
    expect(() => recover(signatureAudit(attempt("2")))).toThrow(
      "exact release run",
    );
    expect(() =>
      verifySignatureAudit(report, archive, { ...expected, runId: "123" }),
    ).toThrow("successful release run");
    for (const value of ["", "0", "01", "1/extra", "1?attempt=2"])
      expect(() => recover(signatureAudit(attempt(value)))).toThrow(
        "protected release run",
      );
  });

  test("requires an intact report, public registry and SLSA v1 bundle", () => {
    for (const field of ["invalid", "missing"]) {
      expect(() => verify({ ...report, [field]: [entry] })).toThrow(
        "registry signatures",
      );
    }
    for (const [edit, reason] of [
      [{ version: "0.1.3" }, "cryptographically verified attestation"],
      [{ registry: "https://registry.example/" }, "public npm registry"],
      [{ attestations: {} }, "SLSA v1 provenance"],
      [{ attestationBundles: {} }, "bundle is missing"],
      [{ attestationBundles: [null] }, "bundle is missing"],
    ] as const)
      expect(() =>
        recover({ ...report, verified: [{ ...entry, ...edit }] }),
      ).toThrow(reason);
  });

  test("the signed source, build and package must match the requested release", () => {
    const reject = (edit: (s: Statement) => void, reason: string) =>
      expect(() => recover(signatureAudit(edit))).toThrow(reason);
    reject((s) => {
      s.subject[0]!.name = "pkg:npm/other@0.1.2";
    }, "exact published tarball");
    reject((s) => {
      s.subject[0]!.digest.sha512 = "wrong";
    }, "exact published tarball");
    const workflow = (s: Statement) =>
      s.predicate.buildDefinition.externalParameters.workflow;
    for (const field of ["repository", "path", "ref"] as const)
      reject((s) => {
        workflow(s)[field] += "-other";
      }, "protected release workflow");
    const dep = (s: Statement) =>
      s.predicate.buildDefinition.resolvedDependencies[0]!;
    reject((s) => {
      dep(s).uri += "-other";
    }, "exact release source");
    reject((s) => {
      dep(s).digest.gitCommit = otherCommit;
    }, "gitHead must match");
    reject((s) => {
      s.predicate.runDetails.builder.id += "-other";
    }, "GitHub-hosted release runner");
  });

  test("rejects missing, noncanonical and malformed certificates", () => {
    for (const material of [{}, cert(release.certificate + "\n"), cert("MAA=")])
      expect(() => verify(signatureAudit(undefined, material))).toThrow(
        "certificate is invalid",
      );
  });

  test.each([
    [1, "token.actions", "other.actions", "OIDC issuer"],
    [8, "token.actions", "other.actions", "OIDC issuer"],
    [9, "node-release.yml", "fake-release.yml", "protected release workflow"],
    [12, "codex-security", "other-security", "protected release workflow"],
    [14, "refs/tags", "refs/head", "protected release workflow"],
    [18, "node-release.yml", "fake-release.yml", "protected release workflow"],
    [10, releaseCommit, otherCommit, "exact release commit"],
    [13, releaseCommit, otherCommit, "exact release commit"],
    [19, releaseCommit, otherCommit, "exact release commit"],
    [11, "github-hosted", "tenant-hosted", "GitHub-hosted release runner"],
    [21, releaseRun, "30481596228", "exact release run"],
    [23, "npm", "dev", "protected npm environment"],
    [24, "environment:npm", "environment:dev", "protected npm environment"],
  ] as const)(
    "rejects a contradictory Fulcio claim in extension %d",
    (id, from, to, reason) => {
      const material = alterExtension(id, from, to);
      expect(() => verify(signatureAudit(undefined, material))).toThrow(reason);
    },
  );
});

describe("idempotent GitHub release verification", () => {
  const tag = "npm-v0.1.2";
  const name = "openai-codex-security-0.1.2.tgz";
  const asset = { name, digest };
  const verify = (fields: ReleaseMetadata, bytes?: Uint8Array) =>
    verifyGitHubRelease(
      {
        tag_name: tag,
        draft: false,
        prerelease: false,
        assets: [asset],
        ...fields,
      },
      archive,
      tag,
      name,
      bytes,
    );

  test("finds the exact asset by name and authenticates it by digest or downloaded bytes", () => {
    expect(
      verify({ assets: [null, { name: "decoy", digest: "wrong" }, asset] }),
    ).toEqual({ tag, asset: name, digest });
    expect(verify({ assets: [{ name }] }, archive)).toEqual({
      tag,
      asset: name,
      digest,
    });
  });

  test.each([
    [{ tag_name: "npm-v0.1.1" }, "match the release tag"],
    [{ draft: true }, "published and stable"],
    [{ prerelease: true }, "published and stable"],
    [{ assets: {} }, assetError],
    [{ assets: [{ name: "other.tgz", digest }] }, assetError],
    [{ assets: [{ name }] }, assetError],
  ])("rejects the existing release %j", (fields, message) => {
    expect(() => verify(fields)).toThrow(message);
  });

  test("rejects a contradictory digest even with valid downloaded bytes", () => {
    expect(() =>
      verify({ assets: [{ name, digest: "wrong" }] }, archive),
    ).toThrow(assetError);
  });
});

describe("GitHub release workflow safeguards", () => {
  test("stops reading inherited pipes when a command times out", async () => {
    const result = await runCommand(
      bash,
      [
        "-c",
        "(sleep 1; printf 'late stdout'; printf 'late stderr' >&2) & wait",
      ],
      { timeout: 100 },
    );
    expect(result.status).toBeNull();
    expect(result.stdout).not.toContain("late stdout");
    expect(result.stderr).not.toContain("late stderr");
  });

  test("requires reviewed notes for new npm publications", () => {
    const step = namedStep(
      protectedReleaseWorkflow.jobs["eligibility"]!.steps!,
      "Validate reviewed release notes",
    );
    expect(step.if).toBe("steps.release.outputs.mode == 'publish'");
    expect(step.env?.["RELEASE_VERSION"]).toBe(
      "${{ steps.release.outputs.version }}",
    );
  });

  test.each([
    ["legacy", "0.1.2", "must include .github/release-notes.md"],
    ["reviewed", "0.1.3", "release-version: 0.1.3"],
    ["invalid", "0.1.2", "include a reviewed summary"],
    ["reviewed", "0.1.2", ""],
  ] as const)(
    "validates the %s tagged notes for version %s before publishing",
    async (source, version, error) => {
      commits ??= createHistory();
      const result = await runShell(
        workflowStepShell(
          protectedReleaseWorkflow,
          "Validate reviewed release notes",
        ),
        { GITHUB_SHA: commits[source], RELEASE_VERSION: version },
        { cwd: commits.checkout },
      );
      expect(result.status, result.stderr).toBe(error ? 1 : 0);
      if (error) expect(result.stderr).toContain(error);
    },
  );

  test("uses the supported minimum Node runtime for verification and the release runtime for cutting", () => {
    for (const [job, expected] of [
      [protectedReleaseWorkflow.jobs["verify"], "22.22.2"],
      [protectedReleaseWorkflow.jobs["smoke"], "22.22.2"],
      [releaseCutWorkflow.jobs["cut"], "24.15.0"],
    ] as const) {
      const setup = job!.steps!.find((step) =>
        step.uses?.startsWith("actions/setup-node@"),
      );
      expect(setup?.with?.["node-version"]).toBe(expected);
    }
  });

  test.each([
    ["workflow_run", "push", "success", "main", true],
    ["workflow_run", "pull_request", "success", "main", false],
    ["workflow_run", "push", "failure", "main", false],
    ["workflow_run", "push", "success", "other", false],
    ["workflow_dispatch", "", "", "", true],
  ] as const)(
    "gates release cutting for %s %s %s %s",
    (event, source, conclusion, branch, expected) => {
      expect(
        expression(releaseCutWorkflow.jobs["cut"]!.if!, {
          github: {
            repository: releaseRepository,
            event_name: event,
            event: {
              workflow_run: { event: source, conclusion, head_branch: branch },
            },
          },
        }),
      ).toBe(expected);
    },
  );

  const manifest = "sdk/typescript/package.json";
  const notesPath = ".github/release-notes.md";
  function createReleaseAncestryFixture() {
    const cwd = releaseWorkspace();
    const env = {
      PATH: process.env["PATH"],
      SYSTEMROOT: process.env["SYSTEMROOT"],
      HOME: cwd,
      USERPROFILE: cwd,
      GIT_CONFIG_NOSYSTEM: "1",
    };
    const git = (...args: string[]) => gitText(args, { cwd, env }).trim();
    git("init", "--quiet", "--template=", "-b", "main");
    git("config", "user.name", "Release fixture");
    git("config", "user.email", "release@example.invalid");
    git("remote", "add", "origin", "."); // No network during the workflow's fetch.
    function commitVersion(version: string) {
      writeSource(
        cwd,
        manifest,
        JSON.stringify({ name: packageName, version }),
      );
      writeSource(
        cwd,
        notesPath,
        `<!-- release-version: ${version} -->\nReviewed\n`,
      );
      git("add", manifest, notesPath);
      git("commit", "--allow-empty", "-qm", version);
      return git("rev-parse", "HEAD");
    }
    const base = commitVersion("0.1.5");
    const qualified = commitVersion("0.1.6");
    const main = commitVersion("0.1.6");
    const candidate = git(
      "commit-tree",
      `${main}^{tree}`,
      "-p",
      qualified,
      "-m",
      "off-main",
    );
    async function resolveCut(sha: string, options: NodeJS.ProcessEnv = {}) {
      const output = join(cwd, "outputs");
      writeFileSync(output, "");
      const script = workflowStepShell(
        releaseCutWorkflow,
        "Resolve the stable package version",
      );
      const result = await runCommand(
        bash,
        [
          "-c",
          `
npm() {
  [[ "$1 $2 $3" == "view @openai/codex-security versions" ]] || return 64
  echo "$VERSIONS"
  return "$NPM_EXIT"
}
${script}`,
        ],
        {
          cwd,
          env: {
            ...env,
            GITHUB_EVENT_NAME: "workflow_run",
            GITHUB_OUTPUT: output,
            GITHUB_REF: "refs/heads/main",
            GITHUB_SHA: main,
            RELEASE_SHA: sha,
            VERSIONS: '["0.1.5"]',
            NPM_EXIT: "0",
            ...options,
          },
        },
      );
      return {
        ...result,
        output: lines(output),
      };
    }
    return {
      cwd,
      env,
      base,
      qualified,
      main,
      candidate,
      git,
      commitVersion,
      resolveCut,
    };
  }

  test("checks both workflow and release ancestry before reading package metadata", async () => {
    const { cwd, git, qualified, main, candidate, resolveCut } =
      createReleaseAncestryFixture();
    writeFileSync(join(cwd, manifest), "broken manifest");
    for (const [workflow, release] of [
      [main, candidate],
      [candidate, qualified],
    ] as const) {
      // actions/checkout detaches HEAD at the selected release SHA.
      git("update-ref", "--no-deref", "HEAD", release);
      const result = await resolveCut(release, {
        GITHUB_SHA: workflow,
        NPM_EXIT: "1",
      });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("only be cut from commits on main");
      expect(result.output).toEqual([]);
    }
  });

  test("only builds the triggering tag at its exact commit on protected main", async () => {
    const { cwd, env, git, qualified, candidate, main } =
      createReleaseAncestryFixture();
    const script = workflowStepShell(
      protectedReleaseWorkflow,
      "Verify the release tag is on main",
    );
    for (const [commit, event, status] of [
      [qualified, qualified, 0],
      [candidate, candidate, 1],
      [qualified, main, 1],
    ] as const) {
      git("tag", "-fa", "npm-v0.1.6", commit, "-m", "release");
      const result = await runShell(
        script,
        {
          ...env,
          GITHUB_SHA: event,
          GITHUB_REF_TYPE: "tag",
          GITHUB_REF: "refs/tags/npm-v0.1.6",
        },
        { cwd },
      );
      expect(result.status, result.stderr).toBe(status);
      if (status) expect(result.stderr).toContain("triggering commit on main");
    }
  });

  test("cuts unpublished releases after CI while respecting existing tags and ancestry", async () => {
    const { base, qualified, main, candidate, git, resolveCut } =
      createReleaseAncestryFixture();
    const tag = "refs/tags/npm-v0.1.6";
    const cut = ["changed=true", "tag=npm-v0.1.6"];
    const skip = ["changed=false"];
    // qualified bumps 0.1.5 to 0.1.6. main is a later fix with the same version.
    for (const [sha, tagged, expected] of [
      [main, null, cut],
      [main, main, cut],
      [main, candidate, cut],
      [main, base, cut],
      [qualified, candidate, cut],
      [main, qualified, skip],
    ] as const) {
      if (tagged) git("update-ref", tag, tagged);
      const result = await resolveCut(sha);
      expect(result.status, result.stderr).toBe(0);
      expect(result.output, `release ${sha}, tagged ${tagged}`).toEqual(
        expected,
      );
    }
    const manual = await resolveCut(main, {
      GITHUB_EVENT_NAME: "workflow_dispatch",
    });
    expect(manual.output, manual.stderr).toEqual(cut);
    git("update-ref", "-d", tag);
    const published = await resolveCut(main, { VERSIONS: '["0.1.6"]' });
    expect(published.output, published.stderr).toEqual(skip);
  });

  test("does not cut a tag for a downgrade, an unverified registry, or a non-main dispatch", async () => {
    const { main, resolveCut, commitVersion } = createReleaseAncestryFixture();
    for (const [options, error] of [
      [{ GITHUB_REF: "refs/heads/other" }, "only be cut from main"],
      [
        { VERSIONS: '["0.1.5","0.1.7"]' },
        "greater than every published stable version",
      ],
    ] as const) {
      const result = await resolveCut(main, {
        GITHUB_EVENT_NAME: "workflow_dispatch",
        ...options,
      });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(error);
      expect(result.output).toEqual([]);
    }
    const rollback = commitVersion("0.1.0");
    const lower = await resolveCut(rollback, { VERSIONS: "[]" });
    expect(lower.status).toBe(1);
    expect(lower.stderr).toContain("greater than the previous stable version");
    const missing = await resolveCut(rollback, {
      GITHUB_EVENT_NAME: "workflow_dispatch",
      NPM_EXIT: "1",
      VERSIONS: '{"error":{"code":"E404"}}',
    });
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain(
      "Unable to verify published npm release history",
    );
  });

  test("requires the previous manifest blob when its Git object ID exists", async () => {
    const { cwd, base, qualified, git, resolveCut } =
      createReleaseAncestryFixture();
    const blob = git("rev-parse", `${base}:${manifest}`);
    unlinkSync(join(cwd, ".git/objects", blob.slice(0, 2), blob.slice(2)));
    const result = await resolveCut(qualified);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(blob);
    expect(result.output).toEqual([]);
  });

  test("checks the selected commit's release notes before consulting npm", async () => {
    const { base, git, resolveCut } = createReleaseAncestryFixture();
    git("rm", notesPath);
    git("commit", "-qm", "remove notes");
    for (const [sha, message] of [
      [base, "release-version: 0.1.6"],
      [git("rev-parse", "HEAD"), "must include .github/release-notes.md"],
    ] as const) {
      const result = await resolveCut(sha, { NPM_EXIT: "1" });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(message);
      expect(result.output).toEqual([]);
    }
  });

  test("creates a missing tag at the successful CI commit", async () => {
    const result = await runTagStep(cut, { tag: null });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).not.toContain("lookup refused");
    expect(result.writes.sort()).toEqual([
      "ref=refs/tags/npm-v0.1.2",
      "repos/openai/codex-security/git/refs",
      "sha=" + releaseCommit,
    ]);
  });

  test.each([
    'HTTP/2.0 403 Forbidden\n\n{"status":"404"}',
    'HTTP/2.0 404 Not Found\n\n{"status":"403"}',
    "HTTP/2.0 404 Not Found\n\ninvalid",
    "network failure",
  ])("refuses to create a tag on lookup failure %j", async (lookupFailure) => {
    const result = await runTagStep(cut, { lookupFailure });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Unable to query release tag");
    expect(result.stderr).toContain("lookup refused");
    expect(result.writes).toEqual([]);
  });

  // The cut checks RELEASE_SHA, publication checks GITHUB_SHA.
  const atRelease = { tag: lightweight };
  const atTrigger = {
    tag: annotated,
    peeled: { ...lightweight, sha: otherCommit },
  };
  const tree = { tag: annotated, peeled: { type: "tree", sha: releaseCommit } };
  test.each([
    ["cut accepts the release", cut, atRelease, null],
    [
      "cut rejects a moved tag",
      cut,
      atTrigger,
      "already points to a different commit",
    ],
    [
      "cut cannot recreate a tree tag",
      cut,
      tree,
      "does not identify a valid commit",
    ],
    ["publication accepts the trigger", validate, atTrigger, null],
    ["publication rejects a moved tag", validate, atRelease, tagError],
  ] as const)("%s", async (_name, step, options, error) => {
    const result = await runTagStep(step, options);
    expect(result.status, result.stderr).toBe(error ? 1 : 0);
    if (error) expect(result.stderr).toContain(error);
    expect(result.writes).toEqual([]);
  });

  test.each([{ tag: null }, { ref: "refs/heads/" + releaseTag }])(
    "publication requires a live tag %j",
    async (options) => {
      const result = await runTagStep(validate, {
        ...options,
        trigger: releaseCommit,
      });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(tagError);
    },
  );

  test.each([
    ["refs/heads/npm-v0.1.0", "[]", "real Git tag"],
    [
      "refs/tags/npm-v0.1.0",
      '{"error":{"code":"E404"}}',
      "Unable to verify published npm release history",
    ],
    [
      "refs/tags/npm-v0.1.0",
      '["0.1.0","0.1.1"]',
      "greater than every published stable version",
    ],
    ["refs/tags/npm-v0.1.0", '["0.1.0","0.1.1-beta.1"]', "recover"],
    ["refs/tags/npm-v0.1.0", '["0.0.9"]', "publish"],
  ])(
    "selects the protected publication mode for %s and npm history %s",
    async (ref, versions, outcome) => {
      const cwd = releaseWorkspace();
      writeSource(
        cwd,
        manifest,
        JSON.stringify({ name: packageName, version: "0.1.0" }),
      );
      const script = workflowStepShell(
        protectedReleaseWorkflow,
        "Validate release tag",
      );
      const result = await runShell(
        `
git() { return 0; }
sfw() {
  [[ "$1 $2 $3 $4" == "npm view @openai/codex-security versions" ]] || return 64
  echo "$VERSIONS"
  [[ "$VERSIONS" != *E404* ]]
}
${script}`,
        {
          GITHUB_OUTPUT: "outputs",
          GITHUB_REF: ref,
          GITHUB_REF_NAME: "npm-v0.1.0",
          GITHUB_REF_TYPE: ref.includes("/heads/") ? "branch" : "tag",
          GITHUB_SHA: releaseCommit,
          VERSIONS: versions,
        },
        { cwd },
      );
      const output = join(cwd, "outputs");
      if (outcome === "recover" || outcome === "publish") {
        expect(result.status, result.stderr).toBe(0);
        expect(lines(output)).toEqual(["version=0.1.0", `mode=${outcome}`]);
      } else {
        expect(result.status).toBe(1);
        expect(result.stderr).toContain(outcome);
        expect(existsSync(output)).toBe(false);
      }
    },
  );

  test("verifies recovered npm versions in a protected read-only job", () => {
    const {
      verify,
      publish,
      recover,
      "macos-review-items": macos,
    } = protectedReleaseWorkflow.jobs;
    const archive = namedStep(
      verify!.steps!,
      "Recover the published npm release archive",
    );
    const audit = namedStep(
      recover!.steps!,
      "Verify recovered npm release provenance",
    );
    expect(archive.if).toBe("needs.eligibility.outputs.mode == 'recover'");
    expect(archive["continue-on-error"]).toBeFalsy();
    expect(recover).toMatchObject({
      needs: ["verify", "smoke", "test"],
      name: recoveryPublisher,
      environment: "npm",
    });
    expect(recover?.permissions).toEqual({ contents: "read" });
    expect(audit.if).toBeUndefined();
    expect(audit["continue-on-error"]).toBeFalsy();
    for (const mode of ["publish", "recover", ""]) {
      const context = { needs: { verify: { outputs: { mode } } } };
      expect(expression(macos!.if!, context)).toBe(mode === "publish");
      expect(expression(publish!.if!, context)).toBe(mode === "publish");
      expect(expression(recover!.if!, context)).toBe(mode === "recover");
    }
  });

  test("requires a single package ID before any release download", () => {
    const root = directories.create("release package ");
    const outputs = { "artifact-id": "", "daybreak-artifact-id": "" };
    const run = releaseRunner(root, { needs: { verify: { outputs } } });
    for (const [job, label, key] of [
      ["smoke", "package", "artifact-id"],
      ["smoke", "Daybreak package", "daybreak-artifact-id"],
      ["macos-review-items", "package", "artifact-id"],
      ["publish", "package", "artifact-id"],
      ["recover", "package", "artifact-id"],
      ["publish", "Daybreak package", "daybreak-artifact-id"],
    ] as const) {
      const steps = protectedReleaseWorkflow.jobs[job]!.steps!;
      const download = namedStep(steps, "Download verified " + label);
      const check = "Require the verified " + label + " ID";
      const guard = steps[steps.indexOf(download) - 1]!;
      expect(guard.name).toBe(check);
      expect(guard.if).toBe(download.if);
      expect(guard["continue-on-error"]).toBeFalsy();
      expect(download.uses).toStartWith("actions/download-artifact@");
      expect(download["continue-on-error"]).toBeFalsy();
      expect(download.with).toMatchObject({
        "artifact-ids": "${{ needs.verify.outputs." + key + " }}",
        "digest-mismatch": "error",
      });
      for (const id of ["", "0", "12,13", "12x", "12"]) {
        outputs[key] = id;
        const result = run(protectedReleaseWorkflow, job, check);
        expect(result.status === 0).toBe(id === "12");
      }
    }
  });

  test("only prepares the Daybreak artifact for opted-in new releases", () => {
    const verify = protectedReleaseWorkflow.jobs["verify"]!;
    const steps = verify.steps!;
    const pairedSmoke = namedStep(
      protectedReleaseWorkflow.jobs["smoke"]!.steps!,
      "Verify Daybreak and side-by-side installation",
    );
    const upload = namedStep(steps, "Upload verified Daybreak package");
    for (const [flag, mode, enabled] of [
      ["", "publish", false],
      ["false", "publish", false],
      ["true", "recover", false],
      ["true", "publish", true],
    ] as const) {
      const context = {
        vars: { PUBLISH_DAYBREAK: flag },
        needs: { eligibility: { outputs: { mode } } },
      };
      expect(expression(upload.if!, context)).toBe(enabled);
      expect(
        expression(pairedSmoke.if!, {
          needs: { verify: { outputs: { paired: String(enabled) } } },
        }),
      ).toBe(enabled);
    }
    const inspect = namedStep(steps, "Inspect package");
    expect(inspect.env?.["PACK_DAYBREAK"]).toBe(upload.if);
    expect(pairedSmoke.run).toContain("smoke-daybreak.mjs --audit");
    expect(upload.with).toMatchObject({
      path: "dist/daybreak/*.tgz",
      "if-no-files-found": "error",
    });
    expect(verify.outputs?.["paired"]).toBe(
      `\${{ steps.${upload.id}.outcome == 'success' }}`,
    );
    expect(verify.outputs?.["daybreak-artifact-id"]).toBe(
      `\${{ steps.${upload.id}.outputs.artifact-id }}`,
    );
  });

  test("uses the inspected archives throughout the release workflow", () => {
    const { verify, smoke, publish, recover } = protectedReleaseWorkflow.jobs;
    const build = verify!.steps!;
    const inspect = namedStep(build, "Inspect package");
    const checksums = namedStep(build, "Record inspected archive checksums");
    const restore = namedStep(
      build,
      "Recover the published npm release archive",
    );
    expect(build.indexOf(inspect)).toBeLessThan(build.indexOf(restore));
    expect(build.indexOf(restore)).toBeLessThan(build.indexOf(checksums));
    for (const label of ["package", "Daybreak package"]) {
      expect(
        build.indexOf(namedStep(build, "Upload verified " + label)),
      ).toBeGreaterThan(build.indexOf(checksums));
    }
    expect(smoke!.needs).toBe("verify");
    expect(smoke!.permissions).toEqual({ contents: "read" });
    expect(smoke!.environment).toBeUndefined();
    expect(smoke!.if).toBeUndefined();
    expect(smoke!.outputs).toBeUndefined();
    expect(smoke!["continue-on-error"]).toBeFalsy();
    const installed = smoke!.steps!;
    expect(
      installed.some((step) =>
        step.uses?.startsWith("actions/upload-artifact@"),
      ),
    ).toBe(false);
    const steps = publish!.steps!;
    const compare = namedStep(steps, "Check inspected archive checksums");
    const isGuard = (step: WorkflowStep) => step.name === compare.name;
    expect(installed.filter(isGuard)).toEqual([compare, compare]);
    const before = installed.findIndex(isGuard);
    const after = installed.findLastIndex(isGuard);
    const paired = "Verify Daybreak and side-by-side installation";
    const daybreak = namedStep(installed, "Download verified Daybreak package");
    for (const name of [
      "Check installed SDK",
      "Smoke test package",
      "Check Action against the release candidate",
      paired,
    ]) {
      const check = namedStep(installed, name);
      expect(check.if).toBe(name === paired ? daybreak.if : undefined);
      expect(check["continue-on-error"]).toBeFalsy();
      expect(installed.indexOf(check)).toBeGreaterThan(before);
      expect(installed.indexOf(check)).toBeLessThan(after);
      for (const job of [verify!, publish!, recover!]) {
        expect(job.steps!.some((step) => step.name === name)).toBe(false);
      }
    }
    const recovery = recover!.steps!;
    const audit = namedStep(
      recovery,
      "Verify recovered npm release provenance",
    );
    expect(recovery.filter(isGuard)).toEqual([compare]);
    expect(recovery.findIndex(isGuard)).toBeLessThan(recovery.indexOf(audit));
    const macos = protectedReleaseWorkflow.jobs["macos-review-items"]!.steps!;
    const exercise = namedStep(
      macos,
      "Exercise packaged review items on macOS arm64",
    );
    const macGuard = namedStep(macos, "Check inspected SDK checksum");
    expect(macGuard.run).toBe(compare.run);
    expect(macGuard.if).toBeUndefined();
    expect(macGuard["continue-on-error"]).toBeFalsy();
    expect(
      macos.slice(macos.indexOf(exercise) - 1, macos.indexOf(exercise) + 2),
    ).toEqual([macGuard, exercise, macGuard]);
    for (const jobSteps of [installed, steps, recovery]) {
      const lastDownload = jobSteps.findLastIndex((step) =>
        step.uses?.startsWith("actions/download-artifact@"),
      );
      expect(lastDownload).toBeLessThan(jobSteps.findIndex(isGuard));
    }
    const reinspect = namedStep(
      steps,
      "Reinspect release archives without executing them",
    );
    expect(steps.indexOf(compare)).toBeLessThan(steps.indexOf(reinspect));
    expect(steps.indexOf(reinspect)).toBeLessThan(
      steps.findIndex((step) => step.run?.startsWith("npm publish ")),
    );
    for (const guard of [inspect, checksums, compare, reinspect]) {
      expect(guard.if).toBeUndefined();
      expect(guard["continue-on-error"]).toBeFalsy();
    }
    expect(reinspect.run).toBe(inspect.run);
    expect(reinspect.env?.["PACK_DAYBREAK"]).toBe("false");
    const commands = inspect
      .run!.split("\n")
      .filter((line) => line.includes("check-package.mjs"));
    expect(commands).toHaveLength(2);
    expect(commands.every((line) => line.endsWith('"$contract"'))).toBe(true);
  });

  test.each([false, true])(
    "checks release archive checksums (paired=%s)",
    (paired) => {
      const root = directories.create("release copies ");
      const paths = ["dist/sdk.tgz"];
      if (paired) paths.push("dist/daybreak/paired.tgz");
      for (const path of paths) writeSource(root, path, "original");
      const run = releaseRunner(root, {
        vars: { PUBLISH_DAYBREAK: String(paired) },
        needs: { eligibility: { outputs: { mode: "publish" } } },
      });
      const record = () => run(protectedReleaseWorkflow, "verify", "checksums");
      const recorded = record();
      expect(recorded.status, recorded.stderr).toBe(0);
      const verify = protectedReleaseWorkflow.jobs["verify"]!;
      const outputs = bindValues(
        {
          checksum: verify.outputs!["checksum"],
          "daybreak-checksum": verify.outputs!["daybreak-checksum"],
        },
        { steps: { checksums: { outputs: recorded.outputs } } },
      );
      const downloaded = releaseRunner(root, {
        needs: { verify: { outputs: { ...outputs, paired: String(paired) } } },
      }).bind(null, protectedReleaseWorkflow);
      const check = (overrides = {}, hash = "") =>
        downloaded(
          "publish",
          "Check inspected archive checksums",
          overrides,
          hash,
        );
      const checkMac = () =>
        downloaded("macos-review-items", "Check inspected SDK checksum");
      expect(check().status).toBe(0);
      const failed = 'sha256sum() { echo "$CHECKSUM"; return 1; }';
      expect(check({}, failed).status).not.toBe(0);
      expect(checkMac().status).toBe(0);
      expect(check({ CHECKSUM: "" }).status).not.toBe(0);
      if (paired) expect(check({ DAYBREAK_CHECKSUM: "" }).status).not.toBe(0);
      for (const path of paths) {
        writeSource(root, path, "replaced");
        expect(check().status).not.toBe(0);
        // macOS only downloads and exercises the SDK, including in paired releases.
        expect(checkMac().status === 0).toBe(path !== "dist/sdk.tgz");
        writeSource(root, path, "original");
      }
      writeSource(root, "dist/extra.tgz", "original");
      expect(record().status).not.toBe(0);
      expect(check().status).not.toBe(0);
    },
  );

  test("revalidates the protected tag before each npm publish and verifies Daybreak first when paired", () => {
    const steps = protectedReleaseWorkflow.jobs["publish"]!.steps!;
    const download = namedStep(steps, "Download verified Daybreak package");
    const history = namedStep(steps, "Check Daybreak publication history");
    const publishers = steps.filter((step) =>
      step.run?.startsWith("npm publish "),
    );
    expect(publishers).toHaveLength(2);
    const publish = publishers[0]!;
    const legacy = publishers[1]!;
    expect(legacy.if).toBeUndefined();
    expect(legacy.run).toContain("npm publish ./dist/*.tgz --provenance");
    for (const publisher of publishers) {
      const guard = steps[steps.indexOf(publisher) - 1]!;
      expect(guard.uses).toBe("$/.github/actions/revalidate-release-tag");
      expect(guard.if).toBe(publisher.if);
      expect(guard["continue-on-error"]).toBeFalsy();
      expect(publisher["continue-on-error"]).toBeFalsy();
    }
    const verify = namedStep(
      steps,
      "Verify Daybreak publication and provenance",
    );
    expect(verify["continue-on-error"]).toBeFalsy();
    expect(download.with?.["path"]).toBe("dist/daybreak");
    expect(publish.run).toContain(
      'npm publish "./dist/daybreak/openai-daybreak-$RELEASE_VERSION.tgz" --provenance --access public --tag latest',
    );
    const sequence = [download, history, publish, verify, legacy];
    expect(steps.filter((step) => sequence.includes(step))).toEqual(sequence);
    for (const [flag, mode, enabled] of [
      ["false", "", []],
      ["true", "recover", [download, history, verify]],
      ["true", "publish", [download, history, publish, verify]],
    ] as const) {
      const context = {
        needs: {
          verify: { outputs: { paired: flag, version: expected.version } },
        },
        steps: { [history.id!]: { outputs: { mode } } },
      };
      expect(
        sequence.slice(0, -1).filter((step) => expression(step.if!, context)),
      ).toEqual([...enabled]);
      expect(bindValues(publish.env, context)["RELEASE_VERSION"]).toBe(
        expected.version,
      );
    }
  });

  test.each([
    [1, '{"error":{"code":"E404"}}', null],
    [0, "[]", null],
    [0, '"0.0.0-alpha.0"', "publish"],
    [0, '"0.1.2"', "recover"],
    [0, "", null],
    [0, '["0.1.1"]', "publish"],
    [0, '["0.1.1","0.1.2"]', "recover"],
    [0, '["0.1.2","0.1.3"]', null],
    [1, '{"error":{"code":"E403"}}', null],
  ] as const)(
    "resolves Daybreak publication from npm status %i and history %s",
    (status, versions, mode) => {
      const execute = releaseRunner(releaseWorkspace(), {
        needs: { verify: { outputs: { version: expected.version } } },
      });
      const result = execute(
        protectedReleaseWorkflow,
        "publish",
        "Check Daybreak publication history",
        { NPM_EXIT: String(status), VERSIONS: versions },
        `
npm() {
  [[ "$1 $2 $3" == "view @openai/daybreak@>=0.0.0-0 version" ]] || return 64
  [[ " $* " == *" --registry=https://registry.npmjs.org/ "* ]] || return 65
  printf '%s\\n' "$VERSIONS"
  return "$NPM_EXIT"
}`,
      );
      expect(result.status === 0, result.stderr).toBe(mode !== null);
      expect(result.outputs).toEqual(mode ? { mode } : {});
    },
  );

  test("queues each protected publication and GitHub backfill", () => {
    expect(protectedReleaseWorkflow.concurrency).toMatchObject({
      group: "${{ github.workflow }}",
      queue: "max",
    });
    expect(githubReleaseWorkflow.concurrency).toMatchObject({
      group: "node-github-release",
      queue: "max",
    });
  });

  test("requires every release test shard before protected publication", () => {
    const { jobs } = protectedReleaseWorkflow;
    expect(jobs["verify"]?.permissions).toEqual({ contents: "read" });
    expect(jobs["eligibility"]?.permissions).toEqual({ contents: "read" });
    expect(githubReleaseWorkflow.jobs["installed"]?.needs).toBe("release");
    const matrix = jobs["test"]?.strategy?.matrix as
      Record<string, unknown> | undefined;
    expect(matrix?.["suite"]).toEqual([1, 2, 3, "mcp"]);
    expect(jobs["test"]?.strategy?.["fail-fast"]).toBe(false);
    expect(jobs["test"]?.permissions).toEqual({ contents: "read" });
    expect(jobs["test"]?.env).toEqual(jobs["verify"]?.env);
    expect(jobs["publish"]?.needs).toEqual([
      "verify",
      "smoke",
      "test",
      "macos-review-items",
    ]);
    expect(jobs["publish"]?.name).toBe(combinedPublisher);
    expect(jobs["publish"]?.environment).toBe("npm");
    expect(jobs["publish"]?.permissions).toEqual({
      contents: "read",
      "id-token": "write",
    });
    const steps = jobs["test"]!.steps!;
    expect(namedStep(steps, "Test TypeScript shard").run).toContain(
      "scripts/run-ci-tests.mts ${{ matrix.suite }}/3",
    );
    expect(namedStep(steps, "Test MCP app").run).toContain("run test:mcp");
  });

  test("dispatches GitHub releases from a dedicated job only after successful publication", () => {
    const dispatch = protectedReleaseWorkflow.jobs["dispatch-github-release"]!;
    expect(dispatch).toMatchObject({
      needs: ["publish", "recover"],
      permissions: { actions: "write" },
    });
    const results = ["success", "failure", "skipped", "cancelled"];
    for (const publish of results) {
      for (const recover of results) {
        const needs = {
          publish: { result: publish },
          recover: { result: recover },
        };
        const allowed =
          [publish, recover].sort().join(",") === "skipped,success";
        expect(
          expression(dispatch.if!, { needs, cancelled: () => false }),
        ).toBe(allowed);
        expect(expression(dispatch.if!, { needs, cancelled: () => true })).toBe(
          false,
        );
      }
    }
    expect(Object.keys(githubReleaseWorkflow.on)).toEqual([
      "workflow_dispatch",
    ]);
  });

  test.each([
    [40, "E404", 41, 40, 0],
    [100, "E404", 61, 60, 1],
    [1, "E401", 1, 0, 1],
  ] as const)(
    "bounds retries before GitHub verification after %i registry responses with %s",
    async (missingAttempts, errorCode, calls, waits, status) => {
      const script = workflowStepShell(
        githubReleaseWorkflow,
        "Wait for the published npm package",
      );
      const workspace = directories.create(
        "codex-security-release-visibility-",
      );
      const callLog = join(workspace, "calls.log");
      writeFileSync(callLog, "");
      const mocks = `
npm() {
  [[ "$1 $2" == "view @openai/codex-security@0.1.2" ]] || return 64
  echo query >> "$MOCK_CALL_LOG"
  if (( attempt <= MOCK_MISSING_ATTEMPTS )); then
    echo '{"error":{"code":"${errorCode}","summary":"synthetic registry diagnostic"}}'
    return 1
  fi
  echo '"0.1.2"'
}
sleep() { [[ "$1" == 30 ]] && echo wait >> "$MOCK_CALL_LOG"; }
# Reuse the real parser result for identical command arguments and registry input.
node() {
  local body request cached
  IFS= read -r body
  printf -v request '%q ' "$@" "$body"
  if [[ -f "$MOCK_CALL_LOG.parsed" ]]; then
    IFS= read -r cached < "$MOCK_CALL_LOG.parsed"
    [[ "$request" == "$cached" ]] && return 0
  fi
  command node "$@" <<< "$body" && echo "$request" > "$MOCK_CALL_LOG.parsed"
}`;
      const result = await runShell(
        `${mocks}\n${script}`,
        {
          MOCK_CALL_LOG: callLog,
          MOCK_MISSING_ATTEMPTS: String(missingAttempts),
          RELEASE_VERSION: "0.1.2",
        },
        { timeout: releaseWorkflowTimeout },
      );
      const events = readFileSync(callLog, "utf8").split("\n");
      expect(result.status).toBe(status);
      expect(events.filter((event) => event === "query")).toHaveLength(calls);
      expect(events.filter((event) => event === "wait")).toHaveLength(waits);
      expect(result.stderr).toContain("synthetic registry diagnostic");
      expect(result.stderr).toContain(errorCode);
    },
  );

  test.each([
    {
      workflow: workflow("container-release"),
      job: "dispatch",
      target: "node-github-release.yml",
      fields: ["-f", "ref=main", "-f", "inputs[tag]=npm-v0.1.2"],
    },
    {
      workflow: releaseCutWorkflow,
      job: "cut",
      target: "node-release.yml",
      fields: ["-f", "ref=npm-v0.1.2"],
    },
    {
      workflow: protectedReleaseWorkflow,
      job: "dispatch-github-release",
      target: "node-github-release.yml",
      fields: [
        "-f",
        "ref=main",
        "-f",
        "inputs[tag]=npm-v0.1.2",
        "-f",
        `inputs[run_id]=${releaseRun}`,
      ],
    },
  ])(
    "$job dispatches $target with exact release inputs and records its run",
    ({ workflow, job, target, fields }) => {
      const steps = {
        release: { outputs: { tag: releaseTag } },
        dispatch: { outputs: {} },
      };
      const run = releaseRunner(
        directories.create("release dispatch "),
        {
          github: {
            token: "fixture-token",
            run_id: releaseRun,
            ref_name: job === "dispatch-github-release" ? releaseTag : "main",
            event: { workflow_run: { head_sha: releaseCommit } },
          },
          needs: { source: { outputs: { version: "0.1.2" } } },
          steps,
        },
        { GITHUB_REPOSITORY: releaseRepository },
      );
      const mock = "gh() { printf '%s\\n' \"$@\" >&2; echo 12345; }";
      const result = run(workflow, job, "dispatch", {}, mock);
      expect(result.status).toBe(0);
      expect(result.stderr.trim().split("\n")).toEqual([
        "api",
        "--method",
        "POST",
        "-H",
        "X-GitHub-Api-Version: 2026-03-10",
        `repos/${releaseRepository}/actions/workflows/${target}/dispatches`,
        ...fields,
        "--jq",
        ".workflow_run_id",
      ]);
      expect(result.outputs).toEqual({ "run-id": "12345" });
      const failed = run(workflow, job, "dispatch", {}, "gh() { return 1; }");
      expect(failed.status).toBe(1);
      expect(failed.outputs).toEqual({});

      const observer = "Start release progress observer";
      const jobSteps = workflow.jobs[job]!.steps!;
      const step = namedStep(jobSteps, observer);
      expect(jobSteps.slice(0, jobSteps.indexOf(step))).toContainEqual(
        expect.objectContaining({ id: "dispatch" }),
      );
      expect(step["continue-on-error"]).toBe(true);
      expect(step.if).toBe("steps.dispatch.outputs.run-id != ''");
      steps.dispatch.outputs = result.outputs;
      const watch = run(
        workflow,
        job,
        observer,
        {},
        "timeout() { printf '%s\\n' \"$@\"; }",
      );
      expect(watch.status).toBe(0);
      expect(watch.stdout.trim().split("\n")).toEqual([
        "--kill-after=5s",
        "10s",
        "gh",
        "workflow",
        "run",
        "release-progress.yml",
        "--repo",
        releaseRepository,
        "--ref",
        "main",
        "-f",
        "run-id=12345",
        "-f",
        "watch=true",
      ]);
    },
  );

  test("runs GitHub releases from the selected main commit", () => {
    const release = githubReleaseWorkflow.jobs["release"]!;
    const checkout = namedStep(release.steps!, "Checkout release automation");
    expect(checkout.with?.["ref"]).toBe("${{ github.sha }}");
    for (const [ref, allowed] of [
      ["refs/heads/main", true],
      ["refs/tags/main", false],
    ] as const) {
      expect(
        expression(release.if!, {
          github: { ref, repository: releaseRepository },
        }),
      ).toBe(allowed);
    }
  });

  test.each([
    [{ tag: annotated, runId: "", fields: { event: "push" } }, []],
    [{ initialStatus: "queued" }, ["2"]],
    [{ initialStatus: "in_progress" }, ["2"]],
  ] as const)(
    "passes the completed tag, commit and run to publication for %j",
    async (options, waits) => {
      const result = await runTagStep(resolve, options);
      expect(result.status, result.stderr).toBe(0);
      expect(result.waits).toEqual([...waits]);
      expect(result.outputs.sort()).toEqual([
        "run-id=" + releaseRun,
        "sha=" + releaseCommit,
        "tag=" + releaseTag,
        "version=0.1.2",
      ]);
    },
  );

  const wrongRun = "must successfully publish the exact tagged commit";
  test.each([
    [{ tag: null }, "require an existing stable"],
    [
      { tag: annotated, peeled: { type: "blob", sha: releaseCommit } },
      "does not identify a valid commit",
    ],
    [{ runId: "01" }, "No successful protected npm release"],
    [
      { fields: { head_sha: otherCommit }, initialStatus: "in_progress" },
      wrongRun,
    ],
    [{ fields: { path: ".github/workflows/other.yml" } }, wrongRun],
    [{ fields: { head_branch: "main" } }, wrongRun],
    [{ fields: { conclusion: "failure" } }, wrongRun],
    [{ fields: { event: "pull_request" } }, wrongRun],
  ] as const)(
    "rejects unauthenticated release %j before waiting or dispatching",
    async (options, error) => {
      const result = await runTagStep(resolve, options);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(error);
      expect(result.outputs).toEqual([]);
      expect(result.waits).toEqual([]);
    },
  );

  test("times out safely if the protected run never completes", async () => {
    const result = await runTagStep(resolve, {
      fields: { status: "in_progress" },
    });
    expect(result.waits).toEqual(Array(29).fill("2"));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Timed out waiting");
    expect(result.outputs).toEqual([]);
  });

  test.each([0, 17, 143])(
    "publishes the backfill and cleans up after exit %d",
    async (exit) => {
      const result = await runPublisher({ existingStatus: 404, exit });
      expect(result.status, result.stderr).toBe(exit);
      expect(result.stdout).toContain("release output");
      expect(result.writes).toEqual([
        { action: "create", latest: "--latest=false", notes: "Generated" },
      ]);
    },
  );

  test.each([
    [{ existingStatus: 401 }, existingError],
    [{ existingStatus: "malformed" }, existingError],
    [{ existingStatus: "network" }, existingError],
    [
      { existingStatus: 404, tagType: "missing" },
      "Unable to query release tag",
    ],
    [{ existingStatus: 404, moveTag: "generate" }, tagError],
    [
      {
        existingNotes: "Stale",
        tagType: "tag",
        moveTag: "latest",
      },
      tagError,
    ],
    [{ downloadedArchive: "wrong bytes", existingNotes: "Stale" }, assetError],
    [
      { latestStatus: 500, existingNotes: "Stale" },
      "Unable to resolve the current Latest GitHub Release",
    ],
    [
      { existingNotes: summaryBlock("One") + "\n\n" + summaryBlock("Two") },
      "markers are malformed",
    ],
    [{ source: "invalid" }, "include a reviewed summary"],
    [
      { generatedNotes: "" },
      "Generated GitHub release notes must not be empty",
    ],
  ] as const)("refuses to publish %j", async (options, error) => {
    const result = await runPublisher(options);
    expect(result.writes).toEqual([]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(error);
  });

  test("stops publication when the tagged release notes blob is missing", async () => {
    const result = await runPublisher({
      source: "unreadable",
      existingStatus: 404,
    });
    expect(result.status).toBeGreaterThan(0);
    expect(result.writes).toEqual([]);
  });

  test("propagates the note-generation exit status before parsing a broken response", async () => {
    const result = await runPublisher({
      existingStatus: 404,
      generateStatus: 17,
    });
    expect(result.status).toBe(17);
    expect(result.writes).toEqual([]);
  });

  const recoveryRun = "30481596228";
  function job(name: string, conclusion = "success", recovery = "skipped") {
    return {
      name,
      conclusion,
      steps: [
        {
          name: "Verify recovered npm release provenance",
          conclusion: recovery,
        },
      ],
    };
  }
  const combinedJob = job(combinedPublisher);
  const failedJob = job(combinedPublisher, "failure");
  const recoveredJob = job(recoveryPublisher, "success", "success");
  const legacyRecovery = job("publish", "success", "success");
  async function verifyReleaseArtifact({
    resolvedRun = releaseRun,
    resolvedJob = recoveredJob,
    signingJob = combinedJob as ReturnType<typeof job> | null,
    signingCommit = releaseCommit,
    metadata = publishedMetadata,
    audit = signedAudit as object,
    expired = false,
  } = {}) {
    const cwd = releaseWorkspace();
    const download = workflowStepShell(
      githubReleaseWorkflow,
      "Download the verified or durable npm release artifact",
    );
    const verify = workflowStepShell(
      githubReleaseWorkflow,
      "Verify the public npm package and signed provenance",
    );
    const result = await runShell(
      `
PACKAGE="@openai/codex-security@0.1.2"
${verifiedNpm}
gh() {
  local runs="repos/$GITHUB_REPOSITORY/actions/runs"
  local json
  if [[ "$1 $2" == "run download" ]]; then
    [[ "$3" == "$RELEASE_RUN_ID" && "$EXPIRED" == false ]] || return 1
    printf '%s' "$ARCHIVE" > dist/release.tgz
    return
  fi
  [[ "$1" == api ]] || return 64
  echo "$2" >> queries
  case "$2" in
    "$runs/${releaseRun}/attempts/3/jobs?per_page=100")
      [[ -n "$SIGNING_JOBS" ]] || return 68
      json="$SIGNING_JOBS" ;;
    "$runs/$RELEASE_RUN_ID/jobs?per_page=100") json="$RESOLVED_JOBS" ;;
    "$runs/${releaseRun}/jobs?per_page=100") json="$LATEST_JOBS" ;;
    "$runs/${releaseRun}") json="$SIGNING_RUN" ;;
    *) return 65 ;;
  esac
  jq -r "\${!#}" <<< "$json"
}
${download}
${verify}`,
      {
        GITHUB_REPOSITORY: releaseRepository,
        GITHUB_OUTPUT: "outputs",
        RELEASE_VERSION: "0.1.2",
        RELEASE_TAG: "npm-v0.1.2",
        RELEASE_SHA: releaseCommit,
        RELEASE_RUN_ID: resolvedRun,
        ARCHIVE: archive.toString(),
        EXPIRED: String(expired),
        AUDIT: JSON.stringify(audit),
        METADATA: JSON.stringify(metadata),
        SIGNING_JOBS: signingJob ? JSON.stringify({ jobs: [signingJob] }) : "",
        RESOLVED_JOBS: JSON.stringify({ jobs: [resolvedJob] }),
        LATEST_JOBS: JSON.stringify({ jobs: [failedJob] }),
        SIGNING_RUN: JSON.stringify({
          path: ".github/workflows/node-release.yml",
          status: "completed",
          head_sha: signingCommit,
          head_branch: "npm-v0.1.2",
        }),
      },
      { cwd, timeout: releaseWorkflowTimeout },
    );
    const output = join(cwd, "outputs");
    return {
      ...result,
      outputs: existsSync(output) ? readStepOutputs(output) : {},
      queries: lines(join(cwd, "queries")),
    };
  }

  test("rejects an invalid npm audit before looking up recovery jobs", async () => {
    const result = await verifyReleaseArtifact({
      resolvedRun: recoveryRun,
      audit: {},
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      "npm registry signatures and attestations must verify",
    );
    expect(result.queries).toEqual([]);
    expect(result.outputs).toEqual({});
  });

  const pairedJob = job(combinedPublisher);
  pairedJob.steps.push({
    name: "Verify Daybreak publication and provenance",
    conclusion: "success",
  });
  const approved = { approval: true, paired: false };
  const unapproved = { approval: false, paired: false };
  test.each([
    [
      "paired recovery",
      { resolvedRun: recoveryRun, signingJob: pairedJob },
      { approval: true, paired: true },
    ],
    ["failed-jobs-only rerun of a successful signer", {}, approved],
    [
      "recovery in a later attempt of the same signing run",
      { signingJob: failedJob },
      unapproved,
    ],
    [
      "historical attempt whose jobs are unavailable",
      { signingJob: null },
      unapproved,
    ],
    [
      "legacy recovery of an expired combined archive",
      { resolvedRun: recoveryRun, resolvedJob: legacyRecovery, expired: true },
      approved,
    ],
    [
      "failed signer after Daybreak verification",
      {
        resolvedRun: recoveryRun,
        signingJob: { ...pairedJob, conclusion: "failure" },
      },
      { approval: false, paired: true },
    ],
    [
      "recovery from a historical npm-only publisher",
      { resolvedRun: recoveryRun, signingJob: job("publish") },
      unapproved,
    ],
  ] as const)(
    "the signed attempt controls container approval and Daybreak installation during %s",
    async (_scenario, options, { approval, paired }) => {
      const { status, stderr, outputs } = await verifyReleaseArtifact(options);
      expect(status, stderr).toBe(0);
      expect(outputs["archive"]).toBe("dist/release.tgz");
      const steps = {
        release: { outputs: { version: "0.1.2", sha: releaseCommit } },
        artifact: { outputs },
        container: { outputs: { present: "true" } },
        action: { outputs: { present: "true" } },
        "container-tarball": { outputs: {} },
      };
      const { release, container, installed } = githubReleaseWorkflow.jobs;
      const needs = {
        release: { outputs: bindValues(release!.outputs, { steps }) },
      };
      const input = (value: unknown) => expression(String(value), { needs });
      expect(input(container!.with!["release-integrity"])).toBe(integrity);
      expect(input(container!.with!["combined-approval"])).toBe(approval);
      const context = {
        inputs: {
          version: input(installed!.with!["version"]),
          paired: input(installed!.with!["paired"]),
        },
        github: { event_name: "workflow_dispatch" },
        vars: {},
      };
      const install = workflow("published-install-smoke").jobs["install"]!;
      const daybreak = namedStep(install.steps!, "Install and start Daybreak");
      expect(expression(daybreak.if!, context)).toBe(paired);
      expect(bindValues(install.env, context)["PUBLISHED_VERSION"]).toBe(
        "0.1.2",
      );
    },
  );

  test.each([
    [
      { resolvedJob: job("publish") },
      "must identify the resolved successful release run",
    ],
    [
      { resolvedJob: job(combinedPublisher, "success", "success") },
      "must identify the resolved successful release run",
    ],
    [
      { signingCommit: otherCommit },
      "must identify the exact protected release",
    ],
    [
      { metadata: { ...publishedMetadata, "dist.integrity": "invalid" } },
      "must match the verified release artifact",
    ],
  ])(
    "rejects unauthenticated recovery %j before exposing artifacts",
    async (options, error) => {
      const result = await verifyReleaseArtifact({
        resolvedRun: recoveryRun,
        ...options,
      });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(error);
      expect(result.outputs).toEqual({});
    },
  );

  const reviewed = summaryBlock("Reviewed");
  const composed = `${reviewed}\n\n<details>\n<summary>All changes</summary>\n\nGenerated\n\n</details>`;
  test.each([
    [{ existingNotes: `${reviewed}\n`.replaceAll("\n", "\r\n") }, composed],
    [
      {
        existingNotes: summaryStart,
        source: "reviewed",
      },
      composed,
    ],
    [{ existingNotes: `Generated title\n${reviewed}` }, "Generated"],
    [
      { existingNotes: "Generated\0old", generatedNotes: "Generated\0new" },
      "Generated\0new",
    ],
  ] as const)(
    "sends the reconciled notes file when updating %j",
    async (options, notes) => {
      const result = await runPublisher(options);
      expect(result.status, result.stderr).toBe(0);
      expect(result.writes).toEqual([
        { action: "edit", latest: "--latest=false", notes },
      ]);
    },
  );

  test.each([
    {
      existingNotes: "Generated\r\n",
      generatedNotes: "Generated\n\n",
      source: "legacy",
    },
    { existingNotes: "\ud800", generatedNotes: "\ufffd" },
    {
      existingNotes: composed,
      latestTag: "npm-v0.1.2",
      registryVersions: ["0.1.2"],
    },
  ] as const)(
    "does not rewrite equivalent release bytes for %j",
    async (options) => {
      const result = await runPublisher(options);
      expect(result.status, result.stderr).toBe(0);
      expect(result.writes).toEqual([]);
    },
  );

  test.each([
    [{ latestStatus: 404, registryVersions: ["0.1.2"] }, "--latest=true"],
    [{ latestTag: "npm-v0.1.2" }, "--latest=false"],
  ])(
    "corrects Latest for %j without rewriting current notes",
    async (options, latest) => {
      const result = await runPublisher({
        ...options,
        tagType: "tag",
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.writes).toEqual([{ action: "edit", latest }]);
    },
  );

  test("leaves Latest for the Action when publishing or repairing CLI notes", async () => {
    const options = {
      hasAction: true,
      registryVersions: ["0.1.2"],
      latestTag: "action-v0.1.2",
    };
    const created = await runPublisher({
      ...options,
      latestTag: "action-v0.1.1",
      existingStatus: 404,
    });
    expect(created.status, created.stderr).toBe(0);
    expect(created.writes).toEqual([
      { action: "create", latest: "--latest=false", notes: "Generated" },
    ]);
    const repaired = await runPublisher({ ...options, existingNotes: "Stale" });
    expect(repaired.status, repaired.stderr).toBe(0);
    expect(repaired.writes).toEqual([{ action: "edit", notes: "Generated" }]);
    const retry = await runPublisher({ ...options, latestTag: "npm-v0.1.2" });
    expect(retry.status, retry.stderr).toBe(0);
    expect(retry.writes).toEqual([]);
  });

  test("a CLI backfill respects a newer Latest missing from the release list", async () => {
    const result = await runPublisher({
      registryVersions: ["0.1.2"],
      latestTag: "action-v0.1.10",
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.writes).toEqual([]);
  });

  test.each([
    ["0.1.2", "action-v0.1.1", ["0.1.2"], "promote"],
    ["0.1.2", "action-v0.1.1", ["0.1.1"], "missing"],
    ["0.1.10", "npm-v0.1.10", ["0.1.2", "0.1.10"], "promote"],
    ["0.1.2", "action-v0.1.2", ["0.1.2"], "skip"],
    ["0.1.2", "action-v0.1.10", ["0.1.2"], "skip"],
    ["0.1.2", "npm-v0.1.10", ["0.1.2"], "skip"],
    ["0.1.2", "action-v0.1.1", ["0.1.2", "0.1.10"], "skip"],
  ] as const)(
    "promotes verified Action %s only when needed (Latest %s, published %j)",
    (version, latestTag, registryVersions, outcome) => {
      const root = directories.create("action promotion ");
      releaseWorkspace(join(root, "automation"));
      const receipt = join(root, "requests.json");
      const run = releaseRunner(
        root,
        {
          github: { token: "fixture-token" },
          needs: {
            release: { outputs: { version } },
            "action-verify": {
              outputs: {
                "verified-attempt": "1",
                "distribution-digest": "a".repeat(64),
              },
            },
          },
        },
        {
          GITHUB_REPOSITORY: releaseRepository,
          NODE_OPTIONS: "--import=" + preload.href,
          PUBLISH_INPUT: JSON.stringify({
            receipt,
            expectedActionTag: `action-v${version}`,
            latestTag,
            registryVersions,
          }),
        },
      );
      const result = run(
        githubReleaseWorkflow,
        "action",
        "Promote the latest Action release",
      );
      if (outcome === "missing") {
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain(
          "until npm lists @openai/codex-security@0.1.2",
        );
      } else {
        expect(result.status, result.stderr).toBe(0);
      }
      const writes = existsSync(receipt)
        ? JSON.parse(readFileSync(receipt, "utf8")).writes
        : [];
      expect(writes).toEqual(
        outcome === "promote"
          ? [{ action: "edit", latest: "--latest=true" }]
          : [],
      );
    },
  );

  test("release jobs unpack the verified npm archive from the Socket Firewall without running an installer", async () => {
    const action = "./.github/actions/setup-release-npm";
    for (const [workflow, job] of [
      [protectedReleaseWorkflow, "publish"],
      [protectedReleaseWorkflow, "recover"],
      [githubReleaseWorkflow, "release"],
    ] as const) {
      const { jobs } = workflow;
      expect(jobs[job]?.steps?.map((step) => step.uses)).toContain(action);
    }
    const manifest = new URL(`../../../${action}/action.yml`, import.meta.url);
    const { runs } = Bun.YAML.parse(readFileSync(manifest, "utf8")) as {
      runs: { steps: WorkflowStep[] };
    };
    const [node, install, verifyPath] = runs.steps;
    expect(node?.uses).toMatch(/^actions\/setup-node@[a-f0-9]{40}$/);
    expect(node?.with).toEqual({
      "node-version": "24.15.0",
      "registry-url": "https://registry.npmjs.org",
      "package-manager-cache": false,
    });
    const root = directories.create("release npm ");
    const script = ".github/scripts/release-npm.sh";
    writeSource(
      root,
      script,
      readFileSync(new URL(`../../../${script}`, import.meta.url), "utf8"),
    );
    const result = await runShell(
      `set -euo pipefail
RUNNER_TEMP="$PWD"
GITHUB_PATH="$PWD/path"
source ${script}
mkdir -p package/bin
echo "#!/usr/bin/env node" > package/bin/npm-cli.js
echo "console.log(process.env.TEST_NPM_VERSION ?? '$release_npm_version')" >> package/bin/npm-cli.js
echo "process.exitCode = Number(process.env.TEST_NPM_STATUS ?? 0)" >> package/bin/npm-cli.js
chmod +x package/bin/npm-cli.js
tar -czf download.tgz package
curl() {
  [[ "\${!#}" == "https://openai.firewall.socket.dev/npm/npm/-/npm-$release_npm_version.tgz" ]] || return 1
  cat download.tgz
}
npm() { echo "Unexpected package manager invocation" >&2; return 1; }
if install_release_npm || [[ -e "$release_npm_bin/package" ]]; then exit 1; fi
rm -r "$release_npm_bin"
digest=$(openssl dgst -sha512 -binary download.tgz | openssl base64 -A)
echo "release_npm_sha512=$digest" >> ${script}
${install!.run}
unset -f npm
export PATH="$(cat "$GITHUB_PATH"):$PATH"
verify() {
${verifyPath!.run}
}
verify
cp "$release_npm_bin/npm" "$PWD/npm"
chmod +x "$PWD/npm"
if TEST_NPM_VERSION=0.0.0 verify || TEST_NPM_STATUS=2 verify || PATH="$PWD:$PATH" verify; then exit 1; fi`,
      {},
      { cwd: root, timeout: releaseWorkflowTimeout },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain("Unexpected release npm archive digest");
  });

  test("queues reconciliation per head after the PR title check", () => {
    expect(releaseLabelsWorkflow.on).toEqual({
      workflow_run: { workflows: ["Validate PR Title"], types: ["completed"] },
    });
    const { categorize } = releaseLabelsWorkflow.jobs;
    expect(categorize?.permissions).toEqual({ "pull-requests": "write" });
    expect(categorize).toMatchObject({
      concurrency: {
        group:
          "node-release-labels-${{ github.event.workflow_run.head_repository.id }}-${{ github.event.workflow_run.head_branch }}",
        queue: "max",
      },
    });
  });

  test("binds label updates to the validated PR when several PRs share a head", async () => {
    const afterRun = "2026-01-01T00:00:02Z";
    const closed = { ...labelPr, state: "closed", closed_at: afterRun };
    const merged = { ...closed, merged_at: afterRun };
    const others = [
      { ...labelPr, head: { ...labelHead, repo: { id: 43 } } },
      { ...labelPr, head: { ...labelHead, ref: "other" } },
      { ...labelPr, head: { ...labelHead, sha: tagObject } },
      { ...closed, closed_at: labelPr.created_at },
      {
        ...merged,
        closed_at: labelPr.created_at,
        merged_at: labelPr.created_at,
      },
      { ...labelPr, created_at: afterRun },
    ];
    const reconcile = async (
      pulls: (typeof labelPr)[],
      associated?: number[],
    ) => {
      const result = await runReleaseLabels(
        "fix: current title",
        [],
        false,
        pulls,
        associated,
      );
      expect(result.status, result.stderr).toBe(0);
      return result.mutations;
    };
    expect(await reconcile(others)).toEqual([]);
    expect(await reconcile([...others, labelPr])).toEqual(["+bug"]);
    expect(await reconcile([...others, merged])).toEqual(["+bug"]);
    expect(await reconcile([closed])).toEqual([]);
    const release = { ...labelPr, number: 18, base: { ref: "release" } };
    const sharedHead = [release, labelPr];
    expect(await reconcile(sharedHead, [release.number])).toEqual([]);
    expect(await reconcile(sharedHead, [labelPr.number])).toEqual(["+bug"]);
    expect(await reconcile(sharedHead)).toEqual([]);
    expect(await reconcile([{ ...closed, number: 18 }, labelPr])).toEqual([]);
  });

  const titleStep = namedStep(
    titleWorkflow.jobs["validate-pr-title"]!.steps!,
    "Check conventional title",
  );

  function checkTitle(title: string) {
    const github = { event: { pull_request: { title } } };
    return Promise.all([
      runShell(titleStep.run!, bindValues(titleStep.env, { github })),
      runReleaseLabels(title),
    ]);
  }

  const bot = "github-actions[bot]";
  const skip = "skip-release-notes";

  test.each([
    "[codex] Add a scan feature",
    "Feat: uppercase",
    "feat(): empty scope",
    "feat(bad scope): whitespace",
    "feat:no space",
    "feat:  two spaces",
    "feat: trailing space ",
    "feat:",
    `fix: title\n${summaryBlock("Injected")}`,
    "fix: trailing LF\n",
    "fix: trailing CR\r",
  ])(
    "rejects %j in required CI and before applying release labels",
    async (title) => {
      const [gate, labels] = await checkTitle(title);
      expect(gate.status).toBe(1);
      expect(gate.stdout).toContain("::error::Pull request title must follow");
      expect(labels.status).toBe(1);
      expect(labels.stderr).toContain("Pull request title must follow");
      expect(labels.mutations).toEqual([]);
    },
  );

  test.each([
    ["feat(api): add option", ["+enhancement"]],
    ["fix: correct behavior", ["+bug"]],
    ["docs: clarify usage", ["+documentation"]],
    ["feat!: new interface", ["+breaking-change"]],
    ["deps(api)!: change protocol", ["+breaking-change"]],
    ["chore(release)!: require migration", ["+breaking-change"]],
    ["chore(deps): update dependencies", []],
    ["security: update audit", []],
    ["dependency-update2: refresh release tooling", []],
    ["release: prepare publication", ["+skip-release-notes"]],
    ["test: add coverage", ["+skip-release-notes"]],
  ] satisfies [string, string[]][])(
    "accepts %j in CI and applies its category",
    async (title, expected) => {
      const [gate, labels] = await checkTitle(title);
      expect(gate.status, gate.stderr).toBe(0);
      expect(labels.status, labels.stderr).toBe(0);
      expect(labels.mutations).toEqual(expected);
    },
  );

  test.each([
    [
      "fix: correction",
      [
        [skip, bot],
        [skip, "reviewer"],
        ["enhancement", bot],
      ],
      ["-enhancement", "+bug"],
    ],
    [
      "feat: new option",
      [
        [skip, bot],
        [skip, null],
      ],
      ["+enhancement"],
    ],
    [
      "docs: new guide",
      [
        [skip, "reviewer"],
        [skip, bot],
      ],
      ["-skip-release-notes", "+documentation"],
    ],
    ["chore: cleanup", [[skip, bot]], ["-skip-release-notes"]],
    ["feat: already labeled", [["enhancement", bot]], []],
    [
      "feat: manual category",
      [
        ["enhancement", bot],
        ["bug", "reviewer"],
      ],
      ["-enhancement"],
    ],
    [
      "fix: manual breaking change",
      [
        ["breaking-change", "reviewer"],
        ["documentation", bot],
      ],
      ["-documentation"],
    ],
  ] satisfies [string, LabelHistory, string[]][])(
    "reconciles %s using the latest actor of each existing label",
    async (title, history, expected) => {
      const result = await runReleaseLabels(title, history);
      expect(result.status, result.stderr).toBe(0);
      expect(result.mutations).toEqual(expected);
    },
  );

  test("applies skip-release-notes after concurrent label creation", async () => {
    const result = await runReleaseLabels("chore(release): 0.1.24", [], true);
    expect(result.status, result.stderr).toBe(0);
    expect(result.mutations).toEqual(["+skip-release-notes"]);
  });

  test("rejects unknown release commands with usage guidance", async () => {
    const result = await runCommand("node", [
      fileURLToPath(automationScript),
      "unknown",
    ]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Usage: release-automation.mjs");
  });
});
