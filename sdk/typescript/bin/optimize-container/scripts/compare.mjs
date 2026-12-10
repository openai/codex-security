import { AsyncLocalStorage } from "node:async_hooks";
import { realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, resolve } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

const dockerClient = new AsyncLocalStorage();

export async function withDocker(planPath, action) {
  const { gitProtectionRoots } = await import("../../../dist/targets.js");
  const { resolveTrustedExecutable } =
    await import("../../../dist/trusted-executable.js");
  const cwd = process.cwd();
  const roots = [cwd, ...(await gitProtectionRoots(cwd))];
  if (planPath) {
    roots.push(
      dirname(resolve(planPath)),
      dirname(realpathSync(planPath)),
      ...(await gitProtectionRoots(planPath)),
    );
  }
  // npm adds local package binaries even outside Git worktrees.
  const path = (process.env.PATH ?? "")
    .split(delimiter)
    .filter(
      (entry) =>
        isAbsolute(entry) &&
        !entry
          .split(/[\\/]/)
          .some((part) => part.toLowerCase() === "node_modules"),
    );
  const client = await resolveTrustedExecutable(
    "docker",
    { ...process.env, PATH: path.join(delimiter) },
    roots,
  );
  requireThat(client, "Docker is unavailable on a trusted PATH");
  client.executable = realpathSync(client.executable);
  const controller = new AbortController();
  client.signal = controller.signal;
  const interrupt = () =>
    controller.abort(new Error("Container comparison interrupted"));
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    const result = await dockerClient.run(client, action);
    client.signal.throwIfAborted();
    return result;
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
  }
}

async function readOutput(child, stream) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    bytes += chunk.length;
    if (bytes > 2 ** 20) {
      child.kill("SIGKILL");
      throw new Error("Docker output exceeded maxBuffer");
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function docker(...args) {
  const { executable, environment, signal } = dockerClient.getStore();
  const operation =
    args[0] === "volume" || args[0] === "image" ? args[1] : args[0];
  const removing = operation === "rm";
  if (!removing) signal.throwIfAborted();
  // Ctrl-C signals the whole foreground group. Let Docker return resource
  // IDs and finish removal even if the user interrupts again during cleanup.
  const finish = removing || operation === "create" || operation === "build";
  const child = spawn(executable, args, {
    env: environment,
    stdio: ["ignore", "pipe", "pipe"],
    detached: finish && process.platform !== "win32",
    signal: finish ? undefined : signal,
    timeout: 180_000,
    killSignal: "SIGKILL",
  });
  try {
    const [[code, termination], stdout, stderr] = await Promise.all([
      once(child, "close"),
      readOutput(child, child.stdout),
      readOutput(child, child.stderr),
    ]);
    if (code === 0) return stdout.trim();
    const reason = child.killed
      ? "timed out"
      : `failed (${code ?? termination})`;
    const detail = stderr.trimEnd();
    throw new Error(
      `Docker ${args[0]} ${reason}${detail ? ": " + detail : ""}`,
    );
  } catch (error) {
    if (!removing) signal.throwIfAborted();
    throw error;
  }
}

class CleanupError extends Error {}

export async function remove(resource, names, execute = docker) {
  const args =
    resource === "container"
      ? ["rm", "-fv", ...names]
      : [resource, "rm", ...names];
  try {
    await execute(...args);
  } catch (error) {
    throw new CleanupError(
      `Docker ${args.join(" ")} failed: ${error.message}`,
      {
        cause: error,
      },
    );
  }
}

// A container that could not be removed can also keep its volume in use.
// Keep the original failure alongside any subsequent cleanup errors.
export async function withCleanup(action, cleanup) {
  let failure;
  try {
    return await action();
  } catch (error) {
    failure = error;
    throw error;
  } finally {
    try {
      await cleanup();
    } catch (error) {
      if (failure)
        throw new CleanupError(`${failure.message}\n${error.message}`);
      throw error;
    }
  }
}

async function inspect(id) {
  const [image] = JSON.parse(await docker("image", "inspect", id));
  requireThat(
    image.Id === id &&
      image.Os === "linux" &&
      Number.isSafeInteger(image.Size) &&
      image.Size > 0,
    "Expected a measurable Linux image",
  );
  return image;
}

function inspectContainer(
  id,
  format = "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
) {
  return docker("container", "inspect", "-f", format, id);
}

// Explicit create/start separates resource ownership from workload success.
async function container(options, command, action) {
  const id = await docker("create", "--pull=never", ...options, ...command);
  return withCleanup(
    () => action(id),
    () => remove("container", [id]),
  );
}

function runOnce(options, command) {
  return container(options, command, async (id) => {
    const output = await docker("start", "-a", id);
    requireThat(
      (await inspectContainer(id)) === "exited 0 false",
      "Probe or shell did not exit successfully",
    );
    return output;
  });
}

export function parseProbe(raw) {
  let actual;
  try {
    actual = JSON.parse(raw);
  } catch {
    throw new Error("Probe did not return JSON");
  }
  requireThat(
    actual && typeof actual === "object" && !Array.isArray(actual),
    "Expected a JSON object",
  );
  // A probe is flat. Count separators outside strings because JSON.parse
  // silently replaces duplicate keys, including equivalent Unicode escapes.
  let members = 0;
  for (const [token] of raw.matchAll(/"(?:[^"\\]|\\.)*"|:/gu)) {
    if (token === ":") members++;
  }
  requireThat(
    members === Object.keys(actual).length,
    "Expected a flat probe object with unique check names",
  );
  return actual;
}

export function differences(expected, actual, checks) {
  requireThat(
    Object.keys(actual).every((key) => checks.includes(key)),
    "Unexpected check",
  );
  return checks.filter(
    (key) =>
      !Object.hasOwn(actual, key) ||
      !(
        actual[key] === true ||
        (typeof actual[key] === "string" && actual[key].trim())
      ) ||
      (expected && actual[key] !== expected[key]),
  );
}

function identityOf(image) {
  const match = /^([1-9]\d*)(?::([1-9]\d*))?$/.exec(image.Config.User);
  requireThat(match, "Set an explicit non-root numeric USER");
  return { uid: match[1], gid: match[2] };
}

function fieldsOf(status) {
  const fields = Object.fromEntries(
    status.split("\n").map((line) => line.split(/:\s+/)),
  );
  return {
    uids: fields.Uid?.split(/\s+/) ?? [],
    gids: fields.Gid?.split(/\s+/) ?? [],
    capEff: fields.CapEff,
    capBnd: fields.CapBnd,
    noNewPrivs: fields.NoNewPrivs ?? null,
    seccomp: fields.Seccomp ?? null,
  };
}

async function observe(probe, app) {
  // The application can be shellless. Read its namespace from a separate trusted
  // observer, without mounting /proc from the host or injecting tools into it.
  const status = await runOnce(
    [
      "--network=none",
      "--pid",
      `container:${app}`,
      "--user=65534:65534",
      "--entrypoint=/bin/sh",
    ],
    [
      probe,
      "-c",
      'while read -r key rest; do case "$key" in Uid:|Gid:|CapEff:|CapBnd:|NoNewPrivs:|Seccomp:) echo "$key $rest";; esac; done < /proc/1/status',
    ],
  );
  const fields = fieldsOf(status);
  requireThat(
    [fields.uids, fields.gids].every(
      (ids) => ids.length === 4 && ids.every((id) => /^\d+$/.test(id)),
    ),
    "Unable to observe PID 1",
  );
  requireThat(
    [fields.capEff, fields.capBnd].every((x) => /^[0-9a-f]{16}$/i.test(x)),
    "Unable to observe capability masks",
  );
  return fields;
}

export function checkShutdown(status) {
  requireThat(
    status === "exited 0 false" || status === "exited 143 false",
    "Service failed to stop cleanly: " + status,
  );
}

export function checkIdentity({ uids, gids }, { uid, gid = gids[0] }, label) {
  requireThat(
    uids.length === 4 && uids.every((value) => value === uid),
    label + " UID mismatch",
  );
  requireThat(
    /^[1-9]\d*$/.test(gid) &&
      gids.length === 4 &&
      gids.every((value) => value === gid),
    label + " GID mismatch or root group",
  );
  return { uid, gid };
}

async function runDeployment(plan, run, expected, identity) {
  const { id, phase } = run;
  await docker("start", id);
  const { ReadonlyRootfs, Privileged, CapAdd, CapDrop } = JSON.parse(
    await inspectContainer(id, "{{json .HostConfig}}"),
  );
  run.runtime = { ReadonlyRootfs, Privileged, CapAdd, CapDrop };
  run.before = await observe(plan.probe, id);
  const raw = await runOnce(
    ["--network", `container:${id}`],
    [plan.probe, phase],
  );
  const actual = parseProbe(raw);
  run.failed = differences(expected, actual, plan.checks);
  run.after = await observe(plan.probe, id);
  if (identity) {
    checkIdentity(run.before, identity, "Runtime");
    checkIdentity(run.after, identity, "Runtime");
  }
  requireThat(!run.failed.length, "Functional regression or failed check");
  requireThat(
    (await inspectContainer(id, "{{.State.Running}}")) === "true",
    "Service exited",
  );
  await docker("stop", "-t", "20", id);
  checkShutdown(await inspectContainer(id));
  return actual;
}

async function exercise(plan, result, reference, identity, upgrade = false) {
  const volumes = [];
  const options = ["--network=none", ...plan.env.flatMap((e) => ["--env", e])];
  const observations = {};
  return withCleanup(
    async () => {
      for (const path of plan.state) {
        const volume = await docker(
          "volume",
          "create",
          `codex-security-${randomUUID()}`,
        );
        volumes.push(volume);
        options.push("--mount", `type=volume,source=${volume},target=${path}`);
      }
      for (const phase of ["fresh", "replacement"]) {
        // Seed new volumes per candidate so one upgrade cannot affect the next.
        const seed = upgrade && phase === "fresh";
        const image = seed ? plan.source : result.id;
        observations[phase] = await container(
          options,
          [image, ...plan.args],
          (id) => {
            const run = { phase, id, image, upgrade };
            result.deployments.push(run);
            return runDeployment(
              plan,
              run,
              reference?.[phase],
              seed ? undefined : identity,
            );
          },
        );
      }
      return observations;
    },
    async () => {
      if (volumes.length) await remove("volume", volumes);
    },
  );
}

function checkVolumes(image, state) {
  requireThat(
    Object.keys(image.Config.Volumes ?? {}).every((v) => state.includes(v)),
    "Include every declared VOLUME in state",
  );
}

function describe({ Id, Size, Config }) {
  return { id: Id, bytes: Size, user: Config.User || "root", deployments: [] };
}

function validatePlan({ source, probe, checks, candidates, args, env, state }) {
  const strings = (list) =>
    Array.isArray(list) && list.every((x) => typeof x === "string");
  requireThat(
    strings(checks) &&
      checks.length &&
      new Set(checks).size === checks.length &&
      checks.every((x) => /^[\w-]{1,80}$/.test(x)),
    "Invalid check names",
  );
  requireThat(
    Array.isArray(candidates) &&
      candidates.length >= 1 &&
      candidates.length <= 5,
    "Provide one to five candidates",
  );
  for (const pair of candidates) {
    requireThat(
      pair &&
        typeof pair === "object" &&
        !Array.isArray(pair) &&
        Object.keys(pair).every((key) => key === "app" || key === "dev"),
      "Candidates accept only app and dev. Set shared runtime options on the plan.",
    );
  }
  requireThat(
    strings(args) && strings(env) && env.every((x) => /^[a-zA-Z_]\w*=/.test(x)),
    "Invalid runtime arguments or environment",
  );
  requireThat(
    strings(state) &&
      state.length <= 32 &&
      new Set(state).size === state.length &&
      state.every(
        (path) =>
          /^(\/[\w.-]+)+$/.test(path) &&
          !path.split("/").some((part) => part === "." || part === ".."),
      ),
    "Invalid volume path",
  );
  const images = candidates.flatMap(({ app, dev }) => [app, dev]);
  for (const id of [source, probe, ...images]) {
    requireThat(
      typeof id === "string" && /^sha256:[0-9a-f]{64}$/.test(id),
      "Expected a local image ID",
    );
  }
}

export function smallerPair(candidate, current) {
  return (
    !current ||
    candidate.bytes < current.bytes ||
    (candidate.bytes === current.bytes && candidate.devBytes < current.devBytes)
  );
}

export function compare(input) {
  const plan = { args: [], env: [], state: [], ...input };
  requireThat(
    Object.keys(plan).every((key) =>
      [
        "args",
        "env",
        "state",
        "checks",
        "source",
        "probe",
        "candidates",
      ].includes(key),
    ),
    "Unrecognized comparison option",
  );
  validatePlan(plan);
  return compareImages(plan);
}

async function compareImages(plan) {
  const source = await inspect(plan.source);
  checkVolumes(source, plan.state);
  await inspect(plan.probe);
  const report = {
    source: describe(source),
    probe: plan.probe,
    checks: plan.checks,
    state: plan.state,
    candidates: [],
    selected: null,
    vulnerabilities: "not scanned",
  };
  let reference;
  try {
    reference = await exercise(plan, report.source);
  } catch (error) {
    if (dockerClient.getStore().signal.aborted) throw error;
    report.source.error = error.message;
    return report;
  }
  for (const pair of plan.candidates) {
    const result = {};
    report.candidates.push(result);
    try {
      const app = await inspect(pair.app);
      Object.assign(result, describe(app));
      checkVolumes(app, plan.state);
      const user = identityOf(app);
      const dev = await inspect(pair.dev);
      requireThat(app.Config.User === dev.Config.User, "Dev user differs");
      result.dev = dev.Id;
      result.devBytes = dev.Size;
      const shell = await runOnce(
        ["--network=none", "--entrypoint=/bin/sh"],
        [
          dev.Id,
          "-c",
          'while read -r key rest; do case "$key" in Uid:|Gid:) echo "$key $rest";; esac; done < /proc/self/status',
        ],
      );
      // A numeric USER without a group uses the image's account database.
      const identity = checkIdentity(fieldsOf(shell), user, "Dev shell");
      result.devShell = true;
      await exercise(plan, result, reference, identity);
      if (plan.state.length && app.Id !== source.Id)
        await exercise(plan, result, reference, identity, true);
      result.savedBytes = source.Size - app.Size;
      if (smallerPair(result, report.selected)) report.selected = result;
    } catch (error) {
      if (dockerClient.getStore().signal.aborted) throw error;
      result.error = error.message;
      if (error instanceof CleanupError) {
        report.selected = null;
        return report;
      }
    }
  }
  return report;
}
