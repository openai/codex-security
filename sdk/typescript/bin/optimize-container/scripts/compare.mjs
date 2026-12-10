import { AsyncLocalStorage } from "node:async_hooks";
import { realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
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

const execute = promisify(execFile);

export async function docker(...args) {
  const { executable, environment, signal } = dockerClient.getStore();
  const operation =
    args[0] === "volume" || args[0] === "image" ? args[1] : args[0];
  const removing = operation === "rm";
  if (!removing) signal.throwIfAborted();
  // Finish in-flight creation so we can remove the returned resource.
  const creating = operation === "create" || operation === "build";
  try {
    const command = execute(executable, args, {
      env: environment,
      signal: removing || creating ? undefined : signal,
      encoding: "utf8",
      timeout: 180_000,
      killSignal: "SIGKILL",
      maxBuffer: 2 ** 20,
    });
    command.child.stdin?.end();
    const { stdout } = await command;
    return stdout.trim();
  } catch (error) {
    if (!removing) signal.throwIfAborted();
    const reason =
      error.killed && typeof error.code !== "string"
        ? "timed out"
        : `failed (${error.code ?? error.signal})`;
    const detail = error.stderr?.trimEnd();
    throw new Error(
      `Docker ${args[0]} ${reason}${detail ? ": " + detail : ""}`,
      { cause: error },
    );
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
  } catch {
    // Only cleanup commands with generated resource names reach this path.
    throw new CleanupError(`Docker ${args.join(" ")} failed or timed out`);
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

function once(options, command) {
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

function uidOf(image) {
  const match = /^([1-9]\d*)(?::[1-9]\d*)?$/.exec(image.Config.User);
  requireThat(match, "Set an explicit non-root numeric USER");
  return match[1];
}

async function observe(probe, app) {
  // The application can be shellless. Read its namespace from a separate trusted
  // observer, without mounting /proc from the host or injecting tools into it.
  const status = await once(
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
      'while read -r key rest; do case "$key" in Uid:|CapEff:|CapBnd:|NoNewPrivs:|Seccomp:) echo "$key $rest";; esac; done < /proc/1/status',
    ],
  );
  const fields = Object.fromEntries(
    status.split("\n").map((line) => line.split(/:\s+/)),
  );
  requireThat(
    /^\d+\s+\d+\s+\d+\s+\d+$/.test(fields.Uid),
    "Unable to observe PID 1",
  );
  requireThat(
    [fields.CapEff, fields.CapBnd].every((x) => /^[0-9a-f]{16}$/i.test(x)),
    "Unable to observe capability masks",
  );
  return {
    uids: fields.Uid.split(/\s+/),
    capEff: fields.CapEff,
    capBnd: fields.CapBnd,
    noNewPrivs: fields.NoNewPrivs ?? null,
    seccomp: fields.Seccomp ?? null,
  };
}

export function checkShutdown(status) {
  requireThat(
    status === "exited 0 false" || status === "exited 143 false",
    "Service failed to stop cleanly: " + status,
  );
}

export function checkShell(status, uid) {
  requireThat(
    status === [uid, uid, uid, uid].join(" "),
    "Dev shell UID mismatch",
  );
}

async function runDeployment(plan, run, expected, uid) {
  const { id, phase } = run;
  await docker("start", id);
  const { ReadonlyRootfs, Privileged, CapAdd, CapDrop } = JSON.parse(
    await inspectContainer(id, "{{json .HostConfig}}"),
  );
  run.runtime = { ReadonlyRootfs, Privileged, CapAdd, CapDrop };
  run.before = await observe(plan.probe, id);
  const raw = await once(["--network", `container:${id}`], [plan.probe, phase]);
  const actual = parseProbe(raw);
  run.failed = differences(expected, actual, plan.checks);
  run.after = await observe(plan.probe, id);
  if (uid) {
    requireThat(
      [...run.before.uids, ...run.after.uids].every((value) => value === uid),
      "Runtime UID mismatch",
    );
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

async function exercise(plan, result, reference, uid, upgrade = false) {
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
              seed ? undefined : uid,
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
      const uid = uidOf(app);
      const dev = await inspect(pair.dev);
      requireThat(app.Config.User === dev.Config.User, "Dev user differs");
      result.dev = dev.Id;
      result.devBytes = dev.Size;
      const shell = await once(
        ["--network=none", "--entrypoint=/bin/sh"],
        [
          dev.Id,
          "-c",
          'while read -r key r e s f; do if [ "$key" = Uid: ]; then echo "$r $e $s $f"; exit; fi; done < /proc/self/status',
        ],
      );
      checkShell(shell, uid);
      result.devShell = true;
      await exercise(plan, result, reference, uid);
      if (plan.state.length && app.Id !== source.Id)
        await exercise(plan, result, reference, uid, true);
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
