import { execFileSync, spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { devNull } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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
    return " Check OPENAI_API_KEY and CODEX_API_KEY or renew your login with cs login.";
  if (code === "NO_PATCH_APPLIED")
    return " Check the finding and pinned source before retrying.";
  if (/module.not.found/i.test(diagnostic))
    return " Check that the local Codex Security CLI is built.";
  return "";
}

// The caller opts in and supplies a code-only finding for a trusted repository.
// A separate checkout protects local edits. It is not a security sandbox.
export async function proposePatch(
  { dir, repo, revision, finding },
  entrypoint = cli,
) {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(revision) || !finding.trim())
    throw new Error("A full commit ID and a code finding are required.");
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
  if (
    spawnSync("git", ["rev-parse", "--git-dir"], { cwd: dir, env }).status === 0
  )
    throw new Error("Choose a case directory outside Git repositories.");

  // Keep evidence outside the checkout and its parent directory. Fetch one
  // commit without other branches, history, ignored files or a configured remote.
  const scratch = mkdtempSync(join(dirname(dir), "cs-proposal-"));
  try {
    const cwd = join(scratch, "checkout");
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
    const issue = join(scratch, "issue.md");
    writeFileSync(issue, finding, { flag: "wx", mode: 0o600 });
    const result = spawnSync(
      process.execPath,
      [entrypoint, "patch", issue, "--verification-mode", "static", "--json"],
      {
        cwd,
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024,
        env: {
          ...env,
          ...pickEnv([
            "CODEX_HOME",
            "CODEX_SECURITY_STATE_DIR",
            "CODEX_API_KEY",
            "OPENAI_API_KEY",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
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
        `cs patch returned no valid JSON (exit ${result.signal ?? result.status}). No proposal saved.` +
          failureHint(null, result.stderr),
      );
    }
    if (
      result.status !== 0 ||
      response?.ok === false ||
      response?.applied !== true
    ) {
      const code = response?.error?.code;
      const detail = /^[A-Z0-9_]{1,64}$/.test(code) ? code : "incomplete";
      throw new Error(
        `cs patch failed or produced no patch (${detail}). No proposal saved.` +
          failureHint(
            code,
            `${code} ${response?.error?.message} ${result.stderr}`,
          ),
      );
    }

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
    git(["read-tree", revision]);
    git(["apply", "--check", "--cached", "-"], diff);
    const path = join(dir, "proposal.diff");
    writeFileSync(path, diff, { flag: "wx", mode: 0o600 });
    return { path, files };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
