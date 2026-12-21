import { AsyncLocalStorage } from "node:async_hooks";
import { realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, resolve } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { pipeline } from "node:stream/promises";
import {
  assessSavings,
  layerCosts,
  measureLayers,
  preferredPair,
} from "./layers.mjs";
import { selectDeployment } from "./deployment.mjs";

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
      dirname(realpathSync.native(planPath)),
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
  return (await invokeDocker(args)).stdout.trim();
}

async function invokeDocker(args, input) {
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
    stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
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
      input === undefined ? undefined : pipeline([input], child.stdin),
    ]);
    if (code === 0) return { stdout, stderr };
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
  if (!names.length) return;
  const args =
    resource === "container"
      ? ["rm", "-fv", ...names]
      : [resource, "rm", ...names];
  try {
    await execute(...args);
  } catch (error) {
    const message = `Docker ${args.join(" ")} failed: ${error.message}`;
    throw new CleanupError(message, { cause: error });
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

function runOnce(options, command, input) {
  const interactive = input === undefined ? [] : ["-i"];
  return container([...interactive, ...options], command, async (id) => {
    const { stdout } = await invokeDocker(
      ["start", "-a", ...interactive, id],
      input,
    );
    requireThat(
      (await inspectContainer(id)) === "exited 0 false",
      "Probe or shell did not exit successfully",
    );
    return stdout.trim();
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

export function differences(expected, actual, checks, observations = []) {
  requireThat(
    Object.keys(actual).every(
      (key) => checks.includes(key) || observations.includes(key),
    ),
    "Unexpected check",
  );
  return [
    ...checks.filter((key) => actual[key] !== true),
    ...observations.filter(
      (key) =>
        typeof actual[key] !== "string" ||
        !actual[key].trim() ||
        (expected && actual[key] !== expected[key]),
    ),
  ];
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

function evaluate(plan, run, expected, raw) {
  const actual = parseProbe(raw);
  run.failed = differences(expected, actual, plan.checks, plan.observations);
  requireThat(!run.failed.length, "Functional regression or failed check");
  return actual;
}

async function runCommand(plan, run, expected, mounts) {
  // Keep the image's entrypoint and command intact, even for shellless apps.
  // Docker wait succeeds for nonzero exits. Check the actual exit and OOM state
  // independently of the trusted probe's output and artifact assertions.
  await docker("wait", run.id);
  const status = await inspectContainer(run.id);
  run.status = status;
  requireThat(
    status === `exited ${plan.exitCode} false`,
    `Expected command exit ${plan.exitCode} without OOM: ${status}`,
  );
  const { stdout, stderr } = await invokeDocker(["logs", run.id]);
  const raw = await runOnce(
    [
      "--network=none",
      // Keep app-controlled files away from the trusted probe's entrypoint.
      ...mounts.flatMap(({ volume, path }) => [
        "--mount",
        `type=volume,source=${volume},target=/run/optimizer-state${path},readonly,volume-nocopy`,
      ]),
    ],
    [plan.probe, run.phase],
    JSON.stringify({ stdout, stderr, exitCode: plan.exitCode }),
  );
  return evaluate(plan, run, expected, raw);
}

async function runDeployment(plan, run, expected, identity, mounts) {
  const { id, phase } = run;
  await docker("start", id);
  const { ReadonlyRootfs, Privileged, CapAdd, CapDrop } = JSON.parse(
    await inspectContainer(id, "{{json .HostConfig}}"),
  );
  run.runtime = { ReadonlyRootfs, Privileged, CapAdd, CapDrop };
  if (plan.mode === "command") return runCommand(plan, run, expected, mounts);
  run.before = await observe(plan.probe, id);
  const raw = await runOnce(
    ["--network", `container:${id}`],
    [plan.probe, phase],
  );
  run.after = await observe(plan.probe, id);
  if (identity) {
    checkIdentity(run.before, identity, "Runtime");
    checkIdentity(run.after, identity, "Runtime");
  }
  const actual = evaluate(plan, run, expected, raw);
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
  const mounts = [];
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
        mounts.push({ volume, path });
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
              mounts,
            );
          },
        );
      }
      return observations;
    },
    () => remove("volume", volumes),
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

function validatePlan({
  mode,
  exitCode,
  coInstalled,
  source,
  updatedSource,
  probe,
  checks,
  observations,
  candidates,
  args,
  env,
  state,
}) {
  requireThat(
    mode === "command" || mode === "service",
    "Invalid workload mode",
  );
  requireThat(
    mode === "command"
      ? Number.isInteger(exitCode) && exitCode >= 0 && exitCode <= 255
      : exitCode === undefined,
    "exitCode must be a command exit status from 0 to 255",
  );
  const strings = (list) =>
    Array.isArray(list) && list.every((x) => typeof x === "string");
  requireThat(
    strings(checks) &&
      checks.length &&
      strings(observations) &&
      new Set([...checks, ...observations]).size ===
        checks.length + observations.length &&
      [...checks, ...observations].every((x) => /^[\w-]{1,80}$/.test(x)),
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
        Object.keys(pair).every((key) =>
          ["app", "dev", "updatedApp"].includes(key),
        ),
      "Candidates accept only app and dev image IDs plus an optional updatedApp. Set shared runtime options on the plan.",
    );
    requireThat(
      (pair.updatedApp === undefined) === (updatedSource === undefined),
      "Provide updatedSource and an updatedApp for every candidate together",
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
  requireThat(
    !state.length ||
      (checks.includes("stateRead") && checks.includes("stateWrite")),
    "Stateful plans must include stateRead and stateWrite checks",
  );
  const images = candidates.flatMap(({ app, dev }) => [app, dev]);
  if (updatedSource !== undefined)
    images.push(updatedSource, ...candidates.map((pair) => pair.updatedApp));
  requireThat(
    strings(coInstalled),
    "Expected coInstalled to be an array of local image IDs",
  );
  for (const id of [source, probe, ...images, ...coInstalled]) {
    requireThat(
      typeof id === "string" && /^sha256:[0-9a-f]{64}$/.test(id),
      "Expected a local image ID",
    );
  }
}

function servicePlan(input) {
  const plan = {
    mode: "service",
    coInstalled: [],
    args: [],
    env: [],
    state: [],
    observations: [],
    validation: [],
    ...input,
  };
  if (plan.mode === "command" && plan.exitCode === undefined) plan.exitCode = 0;
  requireThat(
    Object.keys(plan).every((key) =>
      [
        "args",
        "env",
        "state",
        "checks",
        "observations",
        "mode",
        "coInstalled",
        "exitCode",
        "source",
        "updatedSource",
        "probe",
        "candidates",
        "validation",
      ].includes(key),
    ),
    "Unrecognized comparison option",
  );
  validatePlan(plan);
  requireThat(
    Array.isArray(plan.validation),
    "Expected validation to be an array of workloads",
  );
  plan.validation = plan.validation.map((extra) => {
    requireThat(
      extra &&
        typeof extra === "object" &&
        !Array.isArray(extra) &&
        Object.keys(extra).every((key) =>
          [
            "args",
            "env",
            "checks",
            "observations",
            "probe",
            "exitCode",
          ].includes(key),
        ),
      "Invalid validation workload options",
    );
    const workload = {
      ...plan,
      validation: [],
      probe: undefined,
      checks: undefined,
      observations: [],
      ...extra,
    };
    validatePlan(workload);
    return workload;
  });
  return plan;
}

export function compare(input) {
  if (input?.services === undefined)
    return compareImages(servicePlan(input), inspect);
  const { services, configurations, coInstalled = [] } = input;
  requireThat(
    Object.keys(input).every((key) =>
      ["services", "configurations", "coInstalled"].includes(key),
    ),
    "Unrecognized deployment option",
  );
  requireThat(
    Array.isArray(services) && services.length > 0,
    "Expected service plans",
  );
  const plans = services.map((service) => {
    requireThat(
      service && service.coInstalled === undefined,
      "Set coInstalled once on the deployment",
    );
    return servicePlan({ ...service, coInstalled });
  });
  requireThat(
    plans.every(
      (p) => Boolean(p.updatedSource) === Boolean(plans[0].updatedSource),
    ),
    "Provide rebuilds for all services or none",
  );
  requireThat(
    Array.isArray(configurations) &&
      configurations.length > 0 &&
      configurations.every(
        (row) =>
          Array.isArray(row) &&
          row.length === plans.length &&
          row.every(
            (index, i) =>
              index === null ||
              (Number.isInteger(index) &&
                index >= 0 &&
                index < plans[i].candidates.length),
          ),
      ),
    "Each configuration must have one zero-based candidate index or null per service",
  );
  return compareDeployment(plans, configurations);
}

async function compareDeployment(plans, configurations) {
  const byId = new Map();
  async function image(id) {
    if (!byId.has(id)) byId.set(id, await inspect(id));
    return byId.get(id);
  }
  const services = [];
  for (const plan of plans) {
    const service = await compareImages(plan, image);
    services.push(service);
    if (service.source.error || service.error) {
      return {
        services,
        configurations: [],
        selected: null,
        error: service.source.error ?? service.error,
      };
    }
  }
  const coInstalled = services[0].coInstalled;
  const measurements = await measureLayers(docker, byId.values());
  const selection = selectDeployment(
    services,
    configurations,
    coInstalled.map((id) => byId.get(id)),
    byId,
    measurements,
  );
  return {
    services,
    coInstalled,
    selectionPolicy: services[0].selectionPolicy,
    ...selection,
  };
}

function samePlatform(source, other) {
  requireThat(
    other.Architecture === source.Architecture &&
      other.Variant === source.Variant,
    "Image architecture or variant differs",
  );
}

function describeWorkload({ probe, checks, observations, exitCode }) {
  return { probe, checks, observations, exitCode };
}

// Each workload has its own source observations and fresh volumes. Never
// combine an app from one passing pair with a dev from a different pair.
async function runWorkloads(plan, result, references, identity) {
  const observed = [];
  if (plan.validation.length) result.validation = [];
  for (const [index, workload] of [plan, ...plan.validation].entries()) {
    const trial =
      index === 0
        ? result
        : { ...describeWorkload(workload), id: result.id, deployments: [] };
    if (index) {
      result.validation.push(trial);
      if (identity)
        Object.assign(trial, {
          dev: result.dev,
          devDeployments: [],
          compatible: false,
        });
    }
    try {
      const targets = identity
        ? [trial, { id: result.dev, deployments: trial.devDeployments }]
        : [trial];
      for (const target of targets) {
        const reference = references?.[index];
        const actual = await exercise(workload, target, reference, identity);
        if (!identity) observed.push(actual);
        if (identity && plan.state.length && target.id !== plan.source) {
          await exercise(workload, target, reference, identity, true);
        }
      }
      if (index && identity) trial.compatible = true;
    } catch (error) {
      if (index) trial.error = error.message;
      throw error;
    }
  }
  return observed;
}

async function compareImages(plan, image) {
  const source = await image(plan.source);
  checkVolumes(source, plan.state);
  const updatedSource = plan.updatedSource && (await image(plan.updatedSource));
  if (updatedSource) samePlatform(source, updatedSource);
  for (const workload of [plan, ...plan.validation])
    await image(workload.probe);
  const coInstalled = [];
  for (const id of new Set(plan.coInstalled)) coInstalled.push(await image(id));
  const report = {
    mode: plan.mode,
    ...describeWorkload(plan),
    source: { ...describe(source), update: updatedSource?.Id },
    updateMode: updatedSource ? "measured" : "estimated",
    state: plan.state,
    coInstalled: coInstalled.map((image) => image.Id),
    candidates: [],
    selectionPolicy:
      "Require smaller compatible production images and no increase in either app + dev storage or production with one update. Maximize the lower of the two savings.",
    selected: null,
    vulnerabilities: "not scanned",
  };
  let reference;
  try {
    reference = await runWorkloads(plan, report.source);
  } catch (error) {
    if (dockerClient.getStore().signal.aborted) throw error;
    report.source.error = error.message;
    return report;
  }
  for (const pair of plan.candidates) {
    const result = { compatible: false, devDeployments: [] };
    report.candidates.push(result);
    try {
      const app = await image(pair.app);
      Object.assign(result, describe(app));
      checkVolumes(app, plan.state);
      const user = identityOf(app);
      if (plan.mode === "command")
        requireThat(
          user.gid,
          "Command images must specify numeric USER uid:gid",
        );
      const dev = await image(pair.dev);
      checkVolumes(dev, plan.state);
      requireThat(app.Config.User === dev.Config.User, "Dev user differs");
      samePlatform(source, app);
      samePlatform(source, dev);
      const updatedApp = pair.updatedApp && (await image(pair.updatedApp));
      if (updatedApp) samePlatform(source, updatedApp);
      result.dev = dev.Id;
      result.devBytes = dev.Size;
      result.savedBytes = source.Size - app.Size;
      result.layerCosts = await layerCosts(
        docker,
        source,
        app,
        dev,
        coInstalled,
        updatedSource ? { updatedSource, updatedApp } : undefined,
      );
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
      await runWorkloads(plan, result, reference, identity);
      result.compatible = true;
      result.savings = assessSavings(source.Size, result);
      if (preferredPair(result, report.selected)) report.selected = result;
    } catch (error) {
      if (dockerClient.getStore().signal.aborted) throw error;
      result.error = error.message;
      if (error instanceof CleanupError) {
        report.error = error.message;
        report.selected = null;
        return report;
      }
    }
  }
  return report;
}
