import { lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { constants } from "node:os";
import { basename, join } from "node:path";
import {
  githubResource,
  resolveReleaseTag,
  runCommand,
} from "../../../.github/actions/revalidate-release-tag/resolve-release-tag.cjs";
import {
  composeReleaseNotes,
  releaseHistory,
  resolveReleaseSummary,
  verifyGitHubRelease,
} from "./release-automation.mjs";

function output(result) {
  if (result.error) {
    console.error(result.error.message);
    throw { status: result.error.code === "ENOENT" ? 127 : 126 };
  }
  if (result.status !== 0) {
    throw { status: result.status ?? 128 + constants.signals[result.signal] };
  }
  return result.stdout;
}

function publishedHistory(run, base, reachableTags = []) {
  const githubReleaseTags = output(
    run("gh", [
      "api",
      "--paginate",
      `${base}/releases?per_page=100`,
      "--jq",
      ".[] | select(.draft == false and .prerelease == false) | .tag_name",
    ]),
  ).split(/\r?\n/u);
  const npmVersions = output(
    run("npm", [
      "view",
      "@openai/codex-security",
      "versions",
      "--json",
      "--prefer-online",
      "--registry=https://registry.npmjs.org/",
    ]),
  );
  return {
    registryVersions: JSON.parse(npmVersions),
    githubReleaseTags,
    reachableTags,
  };
}

const missingRelease = ({ status }) =>
  status === undefined || status === 404 || status === "404";

function latestStatus(run, base, tag, history) {
  const latest = githubResource(
    run,
    `${base}/releases/latest`,
    "Unable to resolve the current Latest GitHub Release.",
    missingRelease,
  );
  if (
    latest !== undefined &&
    (typeof latest.tag_name !== "string" || latest.tag_name.length === 0)
  )
    throw new Error("Unable to resolve the current Latest GitHub Release.");
  // A newer release can become Latest during pagination or notes generation.
  const githubReleaseTags = [...history.githubReleaseTags];
  if (latest) githubReleaseTags.push(latest.tag_name);
  const { makeLatest } = releaseHistory(tag, { ...history, githubReleaseTags });
  return { latest: latest?.tag_name, makeLatest };
}

export function promoteActionRelease(env, run = runCommand) {
  const { GITHUB_REPOSITORY: repository, RELEASE_VERSION: version } = env;
  const base = `repos/${repository}`;
  const tag = `action-v${version}`;
  // An Action job can be retried after a newer CLI has shipped.
  const history = publishedHistory(run, base);
  const { latest, makeLatest } = latestStatus(
    run,
    base,
    `npm-v${version}`,
    history,
  );
  if (!makeLatest || latest === tag) return;
  if (!history.registryVersions.includes(version)) {
    throw new Error(
      `Cannot promote ${tag} until npm lists @openai/codex-security@${version}.`,
    );
  }
  output(
    run(
      "gh",
      ["release", "edit", tag, "--repo", repository, "--latest=true"],
      "inherit",
      "inherit",
    ),
  );
}

/** @param {Function} run */
export function publishGitHubRelease(env, workspace, run = runCommand) {
  const {
    GITHUB_REPOSITORY: repository,
    RELEASE_TAG: tag,
    RELEASE_VERSION: version,
    RELEASE_SHA: sha,
    RELEASE_ARCHIVE: archive,
  } = env;
  const base = `repos/${repository}`;
  const parent = `${sha}^`;
  let reachableTags = [];
  if (run("git", ["rev-parse", parent], "ignore", "ignore").status === 0) {
    reachableTags = output(
      run("git", ["tag", "--merged", parent, "--list", "npm-v*"]),
    ).split("\n");
  }
  const history = publishedHistory(run, base, reachableTags);
  const { previousTag } = releaseHistory(tag, history);
  const release = (action, args, assets = []) => {
    const result = run(
      "gh",
      ["release", action, tag, ...assets, "--repo", repository, ...args],
      "inherit",
      "inherit",
    );
    output(result);
  };
  const verifyTag = () => {
    const live = resolveReleaseTag(run, base, tag);
    if (live !== sha) {
      console.error(
        "GitHub release tag must still point to the verified commit.",
      );
      throw { status: 1 };
    }
  };
  const existing = githubResource(
    run,
    `${base}/releases/tags/${tag}`,
    "Unable to resolve the existing GitHub Release.",
    missingRelease,
  );
  if (existing !== undefined) {
    const assetName = basename(archive);
    const destination = join(workspace, "downloaded-assets");
    mkdirSync(destination);
    release("download", ["--pattern", assetName, "--dir", destination]);
    const downloaded = join(destination, assetName);
    if (!lstatSync(downloaded, { throwIfNoEntry: false })?.isFile()) {
      console.error("Expected the exact existing GitHub release asset.");
      throw { status: 1 };
    }
    const verified = verifyGitHubRelease(
      existing,
      readFileSync(archive),
      tag,
      assetName,
      readFileSync(downloaded),
    );
    console.log(JSON.stringify(verified));
  }
  if (existing?.body != null && typeof existing.body !== "string")
    throw new Error("Existing release notes must be a string.");
  const existingNotes = (existing?.body ?? "").replace(/(?:\r?\n)+$/u, "");
  const notesArgs = [
    "api",
    "--method",
    "POST",
    `${base}/releases/generate-notes`,
    "-f",
    `tag_name=${tag}`,
    "-f",
    `target_commitish=${sha}`,
  ];
  const config = ".github/release.yml";
  const summary = ".github/release-notes.md";
  const files = output(
    run("git", [
      "ls-tree",
      "--full-tree",
      "--name-only",
      sha,
      "--",
      config,
      summary,
    ]),
  ).split("\n");
  const tagged = files.includes(summary)
    ? output(run("git", ["show", `${sha}:${summary}`]))
    : undefined;
  if (files.includes(config))
    notesArgs.push("-f", `configuration_file_path=${config}`);
  if (previousTag) notesArgs.push("-f", `previous_tag_name=${previousTag}`);
  const generatedResult = run("gh", notesArgs);
  const generated = JSON.parse(output(generatedResult));
  if (typeof generated.body !== "string")
    throw new Error("Generated GitHub release notes must be a string.");
  const generatedNotes = generated.body.replace(/(?:\r?\n)+$/u, "");
  if (generatedNotes.length === 0)
    throw new Error("Generated GitHub release notes must not be empty.");
  const notes = composeReleaseNotes(
    generatedNotes,
    resolveReleaseSummary(version, tagged, existingNotes),
  );
  const notesFile = join(workspace, "published-notes.md");
  writeFileSync(notesFile, notes);
  // Marketplace uses the repository's Latest release for its workflow snippet.
  const hasAction = env.HAS_ACTION === "true";
  const { latest, makeLatest } = hasAction
    ? { makeLatest: false }
    : latestStatus(run, base, tag, history);
  if (existing !== undefined) {
    const changeLatest = (latest === tag) !== makeLatest;
    const notesChanged = !Buffer.from(existingNotes).equals(Buffer.from(notes));
    if (notesChanged || changeLatest) {
      const args = hasAction ? [] : [`--latest=${makeLatest}`];
      if (notesChanged) args.push("--notes-file", notesFile);
      verifyTag();
      release("edit", args);
      if (notesChanged)
        console.log(
          "Updated existing GitHub Release with reviewed and generated notes.",
        );
      if (changeLatest)
        console.log("Updated existing GitHub Release Latest status.");
    } else console.log("The verified GitHub Release already exists.");
    return;
  }
  verifyTag();
  release(
    "create",
    [
      "--title",
      `Codex Security ${version}`,
      "--verify-tag",
      "--notes-file",
      notesFile,
      `--latest=${makeLatest}`,
    ],
    [archive],
  );
}
