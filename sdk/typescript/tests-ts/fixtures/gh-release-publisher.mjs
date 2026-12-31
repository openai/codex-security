// Preload for the real release workflow. Git and jq operate on local fixtures.
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

const {
  GITHUB_REPOSITORY: repo,
  RELEASE_SHA: sha,
  RELEASE_ARCHIVE: archive,
} = process.env;
const {
  expectedActionTag: tag = process.env.RELEASE_TAG,
  receipt,
  digest,
  existingStatus = 200,
  latestStatus = 200,
  latestTag = "npm-v0.1.3",
  existingNotes = "Generated",
  generatedNotes = "Generated",
  generateStatus = 0,
  moveTag,
  tagType = "commit",
  exit = 0,
  downloadedArchive,
  registryVersions = ["0.1.2", "0.1.3"],
} = JSON.parse(process.env.PUBLISH_INPUT);
const name = archive && basename(archive);
const tagged = "a".repeat(40);
let commit = sha;
let request;
const writes = [];
const save = () => writeFileSync(receipt, JSON.stringify({ request, writes }));
const release = (tag_name, fields = {}) => ({
  tag_name,
  draft: false,
  prerelease: false,
  ...fields,
});
const existing = release(tag, {
  body: existingNotes,
  assets: [{ name, digest }],
});
// Latest may have changed since the paginated list was read.
const history = [
  release("npm-v0.3.0", { draft: true }),
  release("npm-v0.2.0", { prerelease: true }),
  release("npm-v0.1.1"), // Tagged on a different commit.
];
const data = (body) => ({ status: 0, stdout: JSON.stringify(body) });
const failed = { status: 1, stdout: "" };
const spawn = childProcess.spawnSync;

childProcess.spawnSync = (command, args, options) => {
  const value = (flag) =>
    args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined;
  const http = (status, body) => {
    if (status === "network") return failed;
    const json =
      status === "malformed"
        ? "not-json"
        : JSON.stringify(status === 200 ? body : { message: "unavailable" });
    const header = args.includes("--include")
      ? "HTTP/2.0 " +
        (status === "malformed" ? 404 : status) +
        " Response\r\nContent-Type: application/json\r\n\r\n"
      : "";
    return { status: status === 200 ? 0 : 1, stdout: header + json };
  };
  const query = (body) =>
    spawn(
      "jq",
      [
        "-r",
        ...(process.platform === "win32" ? ["--binary"] : []),
        value("--jq"),
      ],
      { encoding: "utf8", input: JSON.stringify(body) },
    );
  if (command === "git") return spawn(command, args, options);
  if (
    command === "npm" &&
    args.slice(0, 3).join(" ") === "view @openai/codex-security versions" &&
    args.includes("--registry=https://registry.npmjs.org/") &&
    args.includes("--prefer-online") &&
    args.includes("--json")
  )
    return data(registryVersions);
  if (command === "gh" && process.env.GH_TOKEN !== "fixture-token")
    return failed;
  if (command === "gh" && args[0] === "api") {
    const base = "repos/" + repo + "/";
    switch (args.find((x) => x.startsWith(base))?.slice(base.length)) {
      case "releases?per_page=100":
        return query(
          args.includes("--paginate")
            ? [...history, release("npm-v0.1.0")]
            : history,
        );
      case "releases/tags/" + tag:
        return http(existingStatus, existing);
      case "releases/latest":
        if (moveTag === "latest") commit = "b".repeat(40);
        return http(latestStatus, { tag_name: latestTag });
      case "git/ref/tags/" + tag:
        return tagType === "missing"
          ? http(404)
          : http(200, {
              object: {
                type: tagType,
                sha: tagType === "tag" ? tagged : commit,
              },
            });
      case "git/tags/" + tagged:
        return http(200, { object: { type: "commit", sha: commit } });
      case "releases/generate-notes":
        if (moveTag === "generate") commit = "b".repeat(40);
        request = args.filter((_, i) => args[i - 1] === "-f");
        save();
        return generateStatus
          ? { status: generateStatus, stdout: "invalid" }
          : data({ body: generatedNotes });
    }
  }
  if (
    command === "gh" &&
    args[0] === "release" &&
    args[2] === tag &&
    value("--repo") === repo
  ) {
    const action = args[1];
    if (action === "download" && value("--pattern") === name) {
      writeFileSync(
        join(value("--dir"), name),
        downloadedArchive ?? readFileSync(archive),
      );
      return { status: 0 };
    }
    if (
      action === "edit" ||
      (action === "create" &&
        value("--title") === "Codex Security 0.1.2" &&
        args.includes("--verify-tag") &&
        args.includes(archive))
    ) {
      const path = value("--notes-file");
      writes.push({
        action,
        latest: args.find((x) => x.startsWith("--latest=")),
        path,
        notes: path && readFileSync(path, "utf8"),
      });
      save();
      if (options.stdio[1] === "inherit")
        process.stdout.write("release output\n");
      return exit === 143
        ? { status: null, signal: "SIGTERM" }
        : { status: exit };
    }
  }
  throw new Error("Unexpected command: " + [command, ...args].join(" "));
};
syncBuiltinESMExports();
