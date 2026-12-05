const { spawnSync } = require("node:child_process");

function runCommand(program, args, stderr = "inherit", stdout = "pipe") {
  return spawnSync(program, args, {
    encoding: "utf8",
    maxBuffer: Infinity,
    stdio: ["inherit", stdout, stderr],
  });
}

function githubResource(run, endpoint, failureMessage, stderr = "pipe") {
  const result = run("gh", ["api", "--include", endpoint], stderr);
  const fail = () => {
    if (result.stderr) process.stderr.write(result.stderr);
    throw new Error(failureMessage, { cause: result.error });
  };
  const raw = result.stdout ?? "";
  const separator = /\r?\n\r?\n/u.exec(raw);
  const status = /^HTTP\/\d+(?:\.\d+)? +(\d{3})(?: |$)/u.exec(
    raw.split(/\r?\n/u, 1)[0],
  );
  if (!separator || !status || result.error || result.status == null) fail();
  let body;
  try {
    body = JSON.parse(raw.slice(separator.index + separator[0].length));
  } catch {
    fail();
  }
  if (body === null || typeof body !== "object") fail();
  if (result.status === 0 && status[1].startsWith("2"))
    return { resource: body };
  if (result.status > 0 && status[1] === "404") return { missing: body };
  fail();
}

function isOid(value) {
  return typeof value === "string" && /^[0-9a-f]{40}$/u.test(value);
}

function resolveReleaseTag(run, base, tag, allowMissing = false) {
  const failure = `Unable to query release tag ${tag}.`;
  const { resource, missing } = githubResource(
    run,
    `${base}/git/ref/tags/${tag}`,
    failure,
    allowMissing ? "pipe" : "inherit",
  );
  if (missing) {
    if (missing.status === 404 || missing.status === "404") return;
    throw new Error(failure);
  }
  let object = resource.object;
  if (object?.type === "tag" && isOid(object.sha)) {
    const peeled = githubResource(
      run,
      `${base}/git/tags/${object.sha}`,
      failure,
      "inherit",
    );
    object = peeled.resource?.object;
  }
  if (object?.type !== "commit" || !isOid(object.sha)) {
    throw new Error(`Release tag ${tag} does not identify a valid commit.`);
  }
  return object.sha;
}

module.exports = { githubResource, resolveReleaseTag, runCommand };

if (require.main === module) {
  try {
    const sha = resolveReleaseTag(
      runCommand,
      `repos/${process.env.GITHUB_REPOSITORY}`,
      process.argv[2],
      process.argv[3] === "--allow-missing",
    );
    console.log(sha ?? "missing");
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
