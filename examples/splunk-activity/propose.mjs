import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  readFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { devNull } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  outsideGit,
  requireVisibleIndex,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";

const cli = fileURLToPath(
  new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
);

// Pass only runtime settings and the credentials needed by cs. Git never
// receives API keys. Neither child inherits Splunk credentials or Git selectors.
function pickEnv(names) {
  return Object.fromEntries(
    names
      .filter((name) => process.env[name] !== undefined)
      .map((name) => [name, process.env[name]]),
  );
}

// Validation, patching and verification all launch from different checkouts.
// A relative executable can silently select a file supplied by the candidate.
export function checkExecutable() {
  const path = process.env.CODEX_CLI_PATH;
  if (path && !isAbsolute(path) && !/^~[/\\]/.test(path))
    throw new Error("Use an absolute CODEX_CLI_PATH for this investigation.");
}

// Provider diagnostics may contain secrets. Give actionable guidance without
// copying the raw CLI output or the model's report into the case.
function failureHint(code, diagnostic) {
  if (code === "SANDBOX_UNAVAILABLE")
    return " Retry on a host where the Codex workspace sandbox can start.";
  if (
    /authenticat|unauthorized|401|refresh.token|sign.in|login|api.key/i.test(
      diagnostic,
    )
  )
    return " Check the provider credentials or renew your login with cs login. For a headless host, try cs login --device-auth in the same environment.";
  if (code === "NO_PATCH_APPLIED")
    return " Check the finding and pinned source before retrying.";
  if (/module.not.found/i.test(diagnostic))
    return " Check that the local Codex Security CLI is built.";
  return "";
}

function checkout(cwd, repo, revision, env) {
  mkdirSync(cwd);
  const git = (args, input) =>
    execFileSync("git", args, {
      cwd,
      input,
      env,
      maxBuffer: 16 * 1024 * 1024,
    });
  git([
    "init",
    "--quiet",
    "--template=",
    "--object-format=" + (revision.length === 40 ? "sha1" : "sha256"),
  ]);
  git([
    "fetch",
    "--quiet",
    "--depth=1",
    "--no-tags",
    "--no-recurse-submodules",
    "--no-write-fetch-head",
    pathToFileURL(repo).href,
    revision,
  ]);
  git(["checkout", "--quiet", "--detach", revision]);
  if (git(["rev-parse", "HEAD"]).toString().trim() !== revision)
    throw new Error("Could not pin the proposal checkout.");
  return git;
}

function run(entrypoint, command, cwd, env, issue) {
  const result = spawnSync(
    process.execPath,
    [entrypoint, command, issue, "--verification-mode", "standard", "--json"],
    {
      cwd,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
      env: {
        ...env,
        ...pickEnv([
          "CODEX_HOME",
          "CODEX_CLI_PATH",
          "CODEX_SECURITY_STATE_DIR",
          "CODEX_API_KEY",
          "OPENAI_API_KEY",
          "OPENAI_BASE_URL",
          "NODE_USE_ENV_PROXY",
          "ALL_PROXY",
          "HTTPS_PROXY",
          "HTTP_PROXY",
          "NO_PROXY",
          "all_proxy",
          "https_proxy",
          "http_proxy",
          "no_proxy",
          "NODE_EXTRA_CA_CERTS",
          "SSL_CERT_FILE",
        ]),
      },
    },
  );
  if (result.error) throw result.error;
  let response;
  try {
    response = JSON.parse(result.stdout);
  } catch {
    throw new Error(
      `cs ${command} returned no valid JSON (exit ${result.signal ?? result.status}). No proposal saved.` +
        failureHint(null, result.stderr),
    );
  }
  if (
    result.status !== 0 ||
    response?.ok === false ||
    (command === "patch" && response?.applied !== true)
  ) {
    const code = response?.error?.code;
    const status = response?.results?.[0]?.status;
    const detail = ["still_vulnerable", "inconclusive"].includes(status)
      ? status
      : /^[A-Z0-9_]{1,64}$/.test(code)
        ? code
        : "incomplete";
    throw new Error(
      `cs ${command} failed${command === "patch" ? " or produced no patch" : ""} (${detail}). No proposal saved.` +
        failureHint(
          code,
          `${code} ${response?.error?.message} ${result.stderr}`,
        ),
    );
  }

  return response;
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// The caller opts in and supplies a code-only finding for a trusted repository.
// A separate checkout protects local edits. It is not a security sandbox.
export async function proposePatch(
  { dir, repo, revision, finding },
  entrypoint = cli,
) {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(revision) || !finding.trim())
    throw new Error("A full commit ID and a code finding are required.");
  checkExecutable();
  dir = realpathSync(dir);
  repo = realpathSync(repo);
  const env = {
    ...pickEnv([
      "PATH",
      "HOME",
      "USERPROFILE",
      "SYSTEMROOT",
      "TMPDIR",
      "TEMP",
      "TMP",
      "LANG",
    ]),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: devNull,
    GIT_ALLOW_PROTOCOL: "file",
  };
  outsideGit(dir);

  // Keep evidence outside the checkout and its parent directory. Fetch one
  // commit without other branches, history, ignored files or a configured remote.
  const scratch = mkdtempSync(join(dirname(dir), "cs-proposal-"));
  try {
    const cwd = join(scratch, "checkout");
    const git = checkout(cwd, repo, revision, env);
    const issue = join(scratch, "issue.md");
    writeFileSync(issue, finding, { flag: "wx", mode: 0o600 });
    const response = run(entrypoint, "patch", cwd, env, issue);

    // Include new and deleted files, and reject edits outside the CLI's result.
    git(["add", "--all"]);
    const diffArgs = [
      "diff",
      "--cached",
      "--no-ext-diff",
      "--no-textconv",
      "--no-renames",
      revision,
    ];
    const files = git([...diffArgs, "--name-only", "-z"])
      .toString()
      .split("\0")
      .filter(Boolean)
      .sort();
    if (
      !files.length ||
      !Array.isArray(response.files) ||
      JSON.stringify(files) !== JSON.stringify(response.files.sort())
    )
      throw new Error(
        "cs patch changes do not match the reported files. No proposal saved.",
      );
    const diff = git([...diffArgs, "--binary"]);
    const tree = git(["write-tree"]).toString().trim();

    // Verify the deliverable in a fresh checkout without any ignored files or
    // local changes left by the patcher. Both commands receive the same issue.
    const candidate = join(scratch, "candidate");
    const verifyGit = checkout(candidate, repo, revision, env);
    verifyGit(["apply", "--index", "-"], diff);
    function requireSameCandidate() {
      requireVisibleIndex(candidate);
      if (
        readFileSync(issue, "utf8") !== finding ||
        verifyGit(["rev-parse", "HEAD"]).toString().trim() !== revision ||
        verifyGit(["write-tree"]).toString().trim() !== tree ||
        verifyGit(["diff", "--name-only", "--no-ext-diff", "--no-textconv"])
          .length ||
        verifyGit(["ls-files", "--others", "-z"]).length
      )
        throw new Error("Candidate or finding changed. No proposal saved.");
    }
    requireSameCandidate();
    const verified = run(entrypoint, "verify-fix", candidate, env, issue);
    requireSameCandidate();
    const item = verified?.results?.[0];
    if (
      verified?.repository !== candidate ||
      !Array.isArray(verified.results) ||
      verified.results.length !== 1 ||
      item?.id !== "finding-1" ||
      item.status !== "fixed" ||
      typeof item.evidence !== "string" ||
      !item.evidence.trim()
    )
      throw new Error(
        "cs verify-fix did not establish a fix for this candidate. No proposal saved.",
      );
    const verification = {
      command: "cs verify-fix",
      mode: "standard",
      revision,
      tree,
      diffSha256: sha256(diff),
      findingSha256: sha256(finding),
      id: item.id,
      status: item.status,
      evidence: item.evidence,
    };
    const path = join(dir, "proposal.diff");
    writeFileSync(path, diff, { flag: "wx", mode: 0o600 });
    return { path, files, verification };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
