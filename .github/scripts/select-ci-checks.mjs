import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { isMain } from "../../sdk/typescript/scripts/is-main.mjs";
import { checkoutBase } from "./verify-pr-source.mjs";

const documentation =
  /^(?:README\.md|CONTRIBUTING\.md|CODE_OF_CONDUCT\.md|docs\/.*\.md|github-action\/README\.md|docker\/README\.md)$/;
const ordinarySource =
  /^(?:sdk\/typescript\/src|plugins\/codex-security\/mcp-app\/(?:src|tests))\/.*\.ts$/;
const nativeTest =
  /^plugins\/codex-security\/mcp-app\/tests\/test_[^/]+_native\.ts$/;
const sdkTest = /^sdk\/typescript\/tests-ts\/.*\.m?ts$/;
const actionFiles =
  /^(?:action\.yml|github-action\/(?:README\.md|(?:runtime\/)?package(?:-lock)?\.json|dist\/(?:index|post)\.cjs|(?:src|scripts|tests)\/[^/]+\.(?:mjs|ts)))$/;
const evalFiles =
  /^evals\/(?:(?:dependency-reachability|package-application-mapping)\/.+|standard-time-budget\/(?:[^/]+\.mts|experiment\.json|README\.md)|triage-finding\/(?:package\.json|pnpm-lock\.yaml|README\.md|(?:assertions|scripts)\/[^/]+\.mts))$/;

const packageManifest = JSON.parse(
  readFileSync(
    new URL("../../sdk/typescript/package.json", import.meta.url),
    "utf8",
  ),
);
const packagedDocs = new Set(
  packageManifest.files
    .filter((file) => file.endsWith(".md"))
    .map((file) => `sdk/typescript/${file}`),
);
const isDocumentation = (path) =>
  documentation.test(path) || packagedDocs.has(path);
const isSource = (path) => ordinarySource.test(path) || sdkTest.test(path);

function scopeFor(paths, { event, baseChanged, modifiedOnly }) {
  if (event !== "pull_request" || baseChanged || !paths.length) return "full";
  if (modifiedOnly && paths.every((path) => nativeTest.test(path)))
    return "native-tests";
  if (paths.some((path) => nativeTest.test(path))) return "full";
  if (paths.every((path) => isDocumentation(path) || path === "RELEASING.md")) {
    // The Action profile already builds the package and installs it on Node 24.
    // Select the separate Action job from its own inputs below.
    return paths.some((path) => packagedDocs.has(path)) ? "action" : "docs";
  }
  if (paths.every((path) => actionFiles.test(path))) return "action";
  if (paths.every((path) => evalFiles.test(path))) return "evals";
  if (paths.every((path) => isSource(path) || isDocumentation(path)))
    return "source";
  return "full";
}

export function selectLockfileAudits(paths, { event, baseChanged }) {
  const all =
    event !== "pull_request" ||
    baseChanged ||
    paths.includes(".github/actions/audit-pnpm-lockfiles/action.yml");
  return [
    ["mcp", "plugins/codex-security/mcp-app/pnpm-lock.yaml"],
    ["evals", "evals/triage-finding/pnpm-lock.yaml"],
    ["mutation", "sdk/mutation/pnpm-lock.yaml"],
    [
      "tokenizer",
      "sdk/typescript/pnpm-lock.yaml",
      "sdk/typescript/src/server/embedding-tokenizer.ts",
      "sdk/typescript/scripts/build-embedding-tokenizer.mjs",
    ],
  ]
    .filter(
      ([, ...inputs]) => all || inputs.some((input) => paths.includes(input)),
    )
    .map(([target]) => target)
    .join(" ");
}

export function selectChecks(paths, options) {
  const scope = scopeFor(paths, options);
  const full = scope === "full";
  const nativeTestsOnly = scope === "native-tests";
  const allUbuntuVersions = full || nativeTestsOnly;
  const source = full || scope === "source";
  const sdkTestsOnly =
    scope === "source" && paths.every((path) => sdkTest.test(path));
  const sourceBeyondSdkTests = source && !sdkTestsOnly;
  const action =
    full ||
    paths.some(
      (path) =>
        actionFiles.test(path) || path === "sdk/typescript/src/git-remote.ts",
    );
  const compatibility = ["22.13.0", "24.0.0", "24", "26.0.0", "26"]
    .filter((version) => allUbuntuVersions || version !== "26")
    .map((version) => ({ os: "ubuntu-latest", node: version }));
  compatibility.push({ os: "macos-latest", node: "22.13.0" });
  if (!nativeTestsOnly) {
    compatibility.push({ os: "windows-latest", node: "22.13.0" });
    if (full) compatibility.push({ os: "windows-latest", node: "24" });
  }
  const build = source || nativeTestsOnly || scope === "action";
  const plugin = sourceBeyondSdkTests || nativeTestsOnly;
  return {
    required: {
      "static-checks": true,
      package: build,
      compatibility: build,
      test: source,
      "windows-test": source,
      "container-validate": sourceBeyondSdkTests,
      mcp: plugin,
      "plugin-host": plugin,
      "plugin-source": plugin,
      "workflow-quality": full || nativeTestsOnly,
      "action-ci": action,
      "eval-contracts":
        sourceBeyondSdkTests ||
        scope === "evals" ||
        paths.includes("sdk/typescript/tests-ts/codex-dependency-pins.test.ts"),
    },
    "compatibility-matrix": {
      include:
        scope === "action" || sdkTestsOnly
          ? [{ os: "ubuntu-latest", node: "24" }]
          : compatibility,
    },
  };
}

if (isMain(import.meta.url)) {
  const event = process.env.EVENT_NAME;
  const baseChanged = process.env.BASE_CHANGED === "true";
  if (event === "pull_request" && baseChanged) {
    const { changes, pull_request: pr } = JSON.parse(
      readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"),
    );
    // Ordinary edits already proved their live target before falling back to full checks.
    if (changes?.base) {
      const base = checkoutBase(pr, process.env.GITHUB_SHA);
      if (base !== pr.base.sha)
        throw new Error(
          `Stale test merge. Requested ${pr.base.ref} at ${pr.base.sha}, checked out base ${base} with head ${pr.head.sha}. Start a fresh pull request event after the merge ref updates.`,
        );
    }
  }
  const changes =
    event === "pull_request" && !baseChanged
      ? execFileSync(
          "git",
          ["diff", "--no-renames", "--name-status", "-z", "HEAD^1", "HEAD"],
          { encoding: "utf8" },
        )
          .split("\0")
          .filter(Boolean)
      : [];
  const paths = changes.filter((_, i) => i % 2);
  const modifiedOnly = changes.every((field, i) => i % 2 || field === "M");
  const options = { event, baseChanged, modifiedOnly };
  const outputs = Object.entries(selectChecks(paths, options)).map(
    ([key, value]) => `${key}=${JSON.stringify(value)}\n`,
  );
  outputs.push(`audit-lockfiles=${selectLockfileAudits(paths, options)}\n`);
  appendFileSync(process.env.GITHUB_OUTPUT, outputs.join(""));
}
