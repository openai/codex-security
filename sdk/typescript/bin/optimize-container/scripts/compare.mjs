import { AsyncLocalStorage } from "node:async_hooks";
import { realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, posix, resolve } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { pipeline } from "node:stream/promises";
import { candidatePricing, createLayerMeter, parseHosts } from "./layers.mjs";
import { imageConfig } from "./archive.mjs";
import { addTransferCosts } from "./transfer.mjs";
import { priceComparison } from "./deployment.mjs";

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

const dockerClient = new AsyncLocalStorage();

export async function resolveDocker(planPaths) {
  const { gitProtectionRoots } = await import("../../../dist/targets.js");
  const { resolveTrustedExecutable } =
    await import("../../../dist/trusted-executable.js");
  const cwd = process.cwd();
  const roots = [cwd, ...(await gitProtectionRoots(cwd))];
  for (const planPath of planPaths) {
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
  return client;
}

export async function withDocker(planPath, action) {
  const client = await resolveDocker(planPath ? [planPath] : []);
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

class IncompleteTrial extends Error {}

async function invokeDocker(args, input, readStdout = readOutput) {
  const { executable, environment, signal } = dockerClient.getStore();
  const operation =
    args[0] === "volume" || args[0] === "image" ? args[1] : args[0];
  const removing = operation === "rm";
  if (!removing) signal.throwIfAborted();
  // Ctrl-C signals the whole foreground group. Let Docker return resource
  // IDs and finish removal even if the user interrupts again during cleanup.
  const finish = removing || operation === "create" || operation === "build";
  try {
    const child = spawn(executable, args, {
      env: environment,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      detached: finish && process.platform !== "win32",
      signal: finish ? undefined : signal,
      timeout: 180_000,
      killSignal: "SIGKILL",
    });
    const [[code, termination], stdout, stderr] = await Promise.all([
      once(child, "close"),
      readStdout(child, child.stdout),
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
    throw new IncompleteTrial(error.message, { cause: error });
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

function inspectJson(raw, kind) {
  try {
    return JSON.parse(raw);
  } catch (cause) {
    throw new IncompleteTrial(
      `Invalid Docker ${kind} inspect response: ${cause.message}`,
      { cause },
    );
  }
}

async function inspect(id) {
  const images = inspectJson(await docker("image", "inspect", id), "image");
  const image = images?.[0];
  if (
    !Array.isArray(images) ||
    images.length !== 1 ||
    image?.Id !== id ||
    !isObject(image.Config) ||
    (image.Config.User != null && typeof image.Config.User !== "string") ||
    (image.RootFS?.Layers != null && !strings(image.RootFS.Layers)) ||
    !image.Os ||
    typeof image.Os !== "string" ||
    image.Size < 0 ||
    !Number.isSafeInteger(image.Size)
  )
    throw new IncompleteTrial(
      "Docker image inspect did not identify and measure " + id,
    );
  requireThat(
    image.Os === "linux" && image.Size > 0,
    "Expected a measurable Linux image",
  );
  return image;
}

function containerField(id, format) {
  return docker("container", "inspect", "-f", format, id);
}

async function inspectContainer(id) {
  const status = await containerField(
    id,
    "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
  );
  if (!/^\w+ \d+ (true|false)$/.test(status))
    throw new IncompleteTrial("Invalid Docker container status: " + status);
  return status;
}

// Explicit create/start separates resource ownership from workload success.
async function container(options, command, action) {
  const id = await docker("create", "--pull=never", ...options, ...command);
  return withCleanup(
    () => action(id),
    () => remove("container", [id]),
  );
}

export function runOnce(options, command, input) {
  const interactive = input === undefined ? [] : ["-i"];
  return container([...interactive, ...options], command, async (id) => {
    const { stdout } = await invokeDocker(
      ["start", "-a", ...interactive, id],
      input,
    ).catch(async (error) => {
      // An attached start can return the helper's own exit code. Only a
      // completed check can reject a candidate. OOM leaves it untested.
      const status = await inspectContainer(id).catch(() => "");
      if (/^exited [1-9]\d* false$/.test(status))
        throw new Error(error.message, { cause: error });
      throw error;
    });
    const status = await inspectContainer(id);
    if (!/^exited \d+ false$/.test(status))
      throw new IncompleteTrial("Helper container did not complete: " + status);
    requireThat(
      status === "exited 0 false",
      "Container did not exit successfully",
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
  requireThat(isObject(actual), "Expected a JSON object");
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
  const config = inspectJson(
    await containerField(id, "{{json .HostConfig}}"),
    "container",
  );
  if (!isObject(config))
    throw new IncompleteTrial("Invalid Docker host configuration");
  const { ReadonlyRootfs, Privileged, CapAdd, CapDrop } = config;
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
  const running = await containerField(id, "{{.State.Running}}");
  if (running !== "true" && running !== "false")
    throw new IncompleteTrial("Invalid Docker running state: " + running);
  requireThat(running === "true", "Service exited");
  await docker("stop", "-t", "20", id);
  checkShutdown(await inspectContainer(id));
  return actual;
}

// If the service exits before the PID observer can attach, Docker reports a
// namespace error. Preserve the service's own failure before cleanup.
async function recordExit(run) {
  const status = await inspectContainer(run.id);
  if (!status.startsWith("exited ")) return;
  run.status = status;
  const { stdout, stderr } = await invokeDocker([
    "logs",
    "--tail",
    "10",
    run.id,
  ]);
  run.startupLogs = (stdout + stderr).trimEnd().slice(-4096);
}

async function exercise(plan, result, reference, identity, seedFrom) {
  const upgrade = Boolean(seedFrom);
  const mounts = [];
  const options = ["--network=none"];
  const observations = {};
  return withCleanup(
    async () => {
      for (const path of plan.state) {
        const volume = await docker(
          "volume",
          "create",
          `codex-security-${randomUUID()}`,
        );
        mounts.push({ volume, path });
        options.push("--mount", `type=volume,source=${volume},target=${path}`);
      }
      for (const phase of ["fresh", "replacement"]) {
        // Seed new volumes per candidate so one upgrade cannot affect the next.
        const seed = upgrade && phase === "fresh";
        const workload = seed ? seedFrom.plan : plan;
        const image = seed ? seedFrom.id : result.id;
        const env = workload.env.flatMap((e) => ["--env", e]);
        observations[phase] = await container(
          [...options, ...env],
          [image, ...workload.args],
          async (id) => {
            const run = { phase, id, image, upgrade };
            result.deployments.push(run);
            try {
              return await runDeployment(
                workload,
                run,
                seed ? seedFrom.reference.fresh : reference?.[phase],
                seed ? seedFrom.identity : identity,
                mounts,
              );
            } catch (error) {
              if (error instanceof CleanupError) throw error;
              const service = plan.mode === "service";
              if (service) await recordExit(run).catch(() => {});
              if (seed && image === plan.source)
                throw new IncompleteTrial(
                  "Original image seed failed: " + error.message,
                  { cause: error },
                );
              // An exited service during observation is itself a failed
              // check, even if Docker couldn't attach to its namespace.
              if (
                service &&
                run.runtime &&
                !run.after &&
                run.status &&
                error instanceof IncompleteTrial
              )
                throw new Error(error.message, { cause: error });
              throw error;
            }
          },
        );
      }
      return observations;
    },
    () =>
      remove(
        "volume",
        mounts.map(({ volume }) => volume),
      ),
  );
}

export function checkVolumes(image, state) {
  // Docker cleans each declared path before looking for an existing mount.
  requireThat(
    Object.keys(image.Config.Volumes ?? {}).every((path) =>
      state.includes(posix.normalize(path).replace(/\/$/, "")),
    ),
    "Include every declared VOLUME in state",
  );
}

function describe({ Id, Size, Config }) {
  return { id: Id, bytes: Size, user: Config.User || "root", deployments: [] };
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasOnly(value, options) {
  return (
    isObject(value) && Object.keys(value).every((key) => options.includes(key))
  );
}

const strings = (list) =>
  Array.isArray(list) && list.every((x) => typeof x === "string");

function checkImage(id) {
  requireThat(
    typeof id === "string" && /^sha256:[0-9a-f]{64}$/.test(id),
    "Expected a local image ID",
  );
}

const workloadFields = [
  "args",
  "env",
  "checks",
  "observations",
  "probe",
  "exitCode",
];

function validateWorkload({
  mode,
  exitCode,
  checks,
  observations,
  args,
  env,
  state,
  probe,
}) {
  requireThat(
    mode === "command"
      ? Number.isInteger(exitCode) && exitCode >= 0 && exitCode <= 255
      : exitCode === undefined,
    "exitCode must be a command exit status from 0 to 255",
  );
  requireThat(
    strings(checks) && checks.length && strings(observations),
    "Invalid check names",
  );
  const names = [...checks, ...observations];
  requireThat(
    new Set(names).size === names.length &&
      names.every((x) => /^[\w-]{1,80}$/.test(x)),
    "Invalid check names",
  );
  requireThat(
    strings(args) && strings(env) && env.every((x) => /^[a-zA-Z_]\w*=/.test(x)),
    "Invalid runtime arguments or environment",
  );
  requireThat(
    !state.length ||
      (checks.includes("stateRead") && checks.includes("stateWrite")),
    "Stateful plans must include stateRead and stateWrite checks",
  );
  checkImage(probe);
}

function servicePlan(input) {
  requireThat(
    hasOnly(input, [
      ...workloadFields,
      "state",
      "mode",
      "coInstalled",
      "source",
      "updatedSource",
      "candidates",
      "validation",
      "updateValidation",
      "hosts",
      "transfer",
    ]),
    "Unrecognized comparison option",
  );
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
  const { mode, state, coInstalled, candidates, updatedSource } = plan;
  requireThat(
    mode === "command" || mode === "service",
    "Invalid workload mode",
  );
  if (mode === "command" && plan.exitCode === undefined) plan.exitCode = 0;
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
    strings(coInstalled),
    "Expected coInstalled to be an array of local image IDs",
  );
  plan.hosts = parseHosts(plan.hosts);
  requireThat(
    plan.transfer === undefined || plan.transfer === "gzip",
    "Expected transfer to be gzip",
  );
  validateWorkload(plan);
  checkImage(plan.source);
  coInstalled.forEach(checkImage);
  if (updatedSource !== undefined) checkImage(updatedSource);
  requireThat(
    Array.isArray(candidates) &&
      candidates.length >= 1 &&
      candidates.length <= 5,
    "Provide one to five candidates",
  );
  for (const pair of candidates) {
    requireThat(
      hasOnly(pair, ["app", "dev", "updatedApp"]),
      "Candidates accept only app and dev image IDs plus an optional updatedApp. Set shared runtime options on the plan.",
    );
    requireThat(
      (pair.updatedApp === undefined) === (updatedSource === undefined),
      "Provide updatedSource and an updatedApp for every candidate together",
    );
    checkImage(pair.app);
    checkImage(pair.dev);
    if (updatedSource !== undefined) checkImage(pair.updatedApp);
  }
  requireThat(
    Array.isArray(plan.validation),
    "Expected validation to be an array of workloads",
  );
  function extraWorkload(extra) {
    requireThat(
      hasOnly(extra, workloadFields),
      "Invalid validation workload options",
    );
    const workload = {
      mode,
      state,
      source: plan.source,
      args: plan.args,
      env: plan.env,
      exitCode: plan.exitCode,
      observations: [],
      ...extra,
    };
    validateWorkload(workload);
    return workload;
  }
  plan.validation = plan.validation.map(extraWorkload);
  requireThat(
    !updatedSource || plan.updateValidation !== undefined,
    "Measured rebuilds require updateValidation with a probe for the intended release",
  );
  if (plan.updateValidation !== undefined) {
    requireThat(
      updatedSource !== undefined,
      "updateValidation requires updatedSource and updatedApp",
    );
    plan.updateValidation = extraWorkload(plan.updateValidation);
  }
  return plan;
}

export function compare(input) {
  if (input?.services === undefined)
    return compareDeployment([servicePlan(input)]);
  const { services, configurations, coInstalled = [], hosts, transfer } = input;
  requireThat(
    hasOnly(input, [
      "services",
      "configurations",
      "coInstalled",
      "hosts",
      "transfer",
    ]),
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
    requireThat(
      service.hosts === undefined && service.transfer === undefined,
      "Set hosts and transfer once on the deployment",
    );
    return servicePlan({ ...service, coInstalled, hosts, transfer });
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
  const measureLayers = createLayerMeter(docker, (image) =>
    imageConfig(invokeDocker, image),
  );
  const byId = new Map();
  async function image(id) {
    if (!byId.has(id)) byId.set(id, await inspect(id));
    return byId.get(id);
  }
  const services = [];
  const prices = new Map();
  for (const plan of plans) {
    const service = await compareImages(plan, image, prices);
    services.push(service);
    if (service.source.error || service.error) break;
  }
  const last = services.at(-1);
  const error = last.source.error ?? last.error;
  const selection = await priceComparison(
    measureLayers,
    prices,
    services,
    byId,
    error ? undefined : configurations,
  );
  if (error && configurations)
    return {
      services,
      configurations: [],
      selected: null,
      error,
      cleanupFailed: last.cleanupFailed,
    };
  const report = configurations
    ? {
        services,
        coInstalled: services[0].coInstalled,
        selectionPolicy: services[0].selectionPolicy,
        hosts: plans[0].hosts,
        ...selection,
      }
    : last;
  if (plans[0].transfer && !error)
    await addTransferCosts(report, byId, invokeDocker);
  return report;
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

// Scope reuse to one service and one workload. Cache complete successful
// trials only. A dev, app or upgrade never substitutes for a different role.
async function runWorkloads(plan, result, references, identity, passed) {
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
      if (!identity) {
        observed.push(await exercise(workload, trial));
        continue;
      }
      const reference = references[index];
      for (const [role, field] of [
        ["id", "deployments"],
        ["dev", "devDeployments"],
      ]) {
        const id = trial[role];
        const key = [index, role, id, identity.uid, identity.gid].join("/");
        if (passed.has(key)) {
          trial[field] = passed.get(key);
          (trial.reused ??= []).push(field);
          continue;
        }
        const target = { id, deployments: trial[field] };
        await exercise(workload, target, reference, identity);
        if (plan.state.length && id !== plan.source) {
          await exercise(workload, target, reference, identity, {
            id: plan.source,
            plan: workload,
            reference,
          });
        }
        passed.set(key, target.deployments);
      }
      if (index) trial.compatible = true;
    } catch (error) {
      if (index) trial.error = error.message;
      throw error;
    }
  }
  return observed;
}

// Only select a release after checking the actual rebuilt artifacts. The
// original and app each upgrade their own v1 volume. The seed runs the v1
// probe, including its args, and only the replacement runs the new probe.
async function verifyUpdate(
  plan,
  result,
  updated,
  reference,
  expected,
  identity,
  passed,
) {
  const workload = plan.updateValidation;
  const trial = {
    ...describeWorkload(workload),
    id: updated.Id,
    deployments: [],
    verified: false,
  };
  result.updateValidation = trial;
  const key = [result.id, updated.Id, identity?.uid, identity?.gid].join("/");
  try {
    requireThat(
      result.id !== updated.Id,
      "Cannot verify an unchanged rebuild ID",
    );
    checkVolumes(updated, plan.state);
    if (identity) {
      requireThat(
        updated.Config.User === result.user,
        "Rebuilt app user differs",
      );
      if (passed.has(key)) {
        trial.deployments = passed.get(key);
        trial.reused = ["deployments"];
        trial.verified = true;
        return;
      }
    }
    const clean = await exercise(workload, trial, expected?.clean, identity);
    let upgrade;
    if (plan.state.length) {
      upgrade = await exercise(workload, trial, expected?.upgrade, identity, {
        id: result.id,
        plan,
        reference,
        identity,
      });
    }
    trial.verified = true;
    if (identity) passed.set(key, trial.deployments);
    return { clean, upgrade };
  } catch (error) {
    trial.error = error.message;
    throw error;
  }
}

async function compareImages(plan, image, prices) {
  const source = await image(plan.source);
  checkVolumes(source, plan.state);
  const coInstalled = [];
  for (const id of new Set(plan.coInstalled)) coInstalled.push(await image(id));
  const report = {
    mode: plan.mode,
    ...describeWorkload(plan),
    source: { ...describe(source), update: plan.updatedSource },
    updateMode: plan.updatedSource ? "measured" : "estimated",
    state: plan.state,
    coInstalled: coInstalled.map((image) => image.Id),
    candidates: [],
    hosts: plan.hosts,
    selectionPolicy: plan.hosts
      ? "Require a smaller compatible app and no fleet regression. Maximize fleet savings after one production update."
      : "Require a smaller compatible app and no regression in either scenario. Within 1024 bytes of the best minimum saving, prefer production savings after one update.",
    selected: null,
    vulnerabilities: "not scanned",
  };
  let reference, updateReference, updatedSource;
  const passed = new Map();
  const verifiedUpdates = new Map();
  try {
    // A missing rebuild or probe invalidates this release's reference.
    // Report it so independent releases can still run.
    if (plan.updatedSource) {
      updatedSource = await image(plan.updatedSource);
      samePlatform(source, updatedSource);
    }
    const workloads = [plan, ...plan.validation, plan.updateValidation];
    for (const id of new Set(workloads.map((w) => w?.probe)))
      if (id) await inspect(id);
    reference = await runWorkloads(plan, report.source);
    if (updatedSource)
      updateReference = await verifyUpdate(
        plan,
        report.source,
        updatedSource,
        reference[0],
      );
  } catch (error) {
    if (dockerClient.getStore().signal.aborted) throw error;
    report.source.error = error.message;
    if (error instanceof CleanupError) report.cleanupFailed = true;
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
      prices.set(
        result,
        candidatePricing(
          source,
          app,
          dev,
          coInstalled,
          updatedSource ? { updatedSource, updatedApp } : undefined,
          plan.hosts,
        ),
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
      await runWorkloads(plan, result, reference, identity, passed);
      if (updatedApp)
        await verifyUpdate(
          plan,
          result,
          updatedApp,
          reference[0],
          updateReference,
          identity,
          verifiedUpdates,
        );
      result.compatible = true;
    } catch (error) {
      if (dockerClient.getStore().signal.aborted) throw error;
      result.error = error.message;
      if (error instanceof IncompleteTrial) result.incomplete = true;
      if (error instanceof CleanupError) {
        report.error = error.message;
        report.cleanupFailed = true;
        return report;
      }
    }
  }
  return report;
}
