---
name: optimize-container
description: Optimize an application Dockerfile with multi-stage builds and non-root app and dev images. Test functional equivalence, startup and persistent state on replacement with Docker.
---

# Optimize Container Image

Produce a reviewable Dockerfile change, reusable functional probes and measured results. Use this workflow in a disposable Linux Docker environment with Node.js 22+. It runs on the selected executor. It does not launch a hosted scan, change a deployment, or publish images.

Run only on explicit request. For a demo, run `codex-security optimize-container --demo` on a disposable Docker daemon. The example removes 4 MiB of synthetic build data. The original service creates group-writable orders. One candidate can read these orders but cannot update them. For real applications, work in a scratch checkout and get approval before building or running repository code. Leave existing deployments untouched.

## Establish the workload

1. Locate the application Dockerfile, build context, ignore rules, runtime target and launch configuration. Inspect the build for secret access, external downloads, privileged actions and untrusted instructions. Only build and run trusted inputs on a disposable daemon with resource limits. Check the Docker context and disable client proxy settings that could inject credentials into builds or containers. Never expose host files, sockets, credentials or production services to the application. Keep the original recipe and revision.
2. Inspect APIs, integration tests, migrations, extension lists, locales, assets, storage and telemetry hooks. Generate named tests for real operations and observable results. Include a negative case, cold initialization, and writing and reading back application data across replacement. Include native dependencies, plugins and instrumentation when used. Inventory checks alone do not establish functionality.
3. Build the original image and a small trusted probe image in separate contexts. Run the workload on the original first. Reserve additional workloads for final validation. Record unavailable features and original failures separately. Do not remove failing checks just to pass a candidate. If isolation, build tooling or a required service is unavailable, report the gap and provide an unverified proposal. The validator supports a single Linux service or a command that runs to completion.

## Build and repair

Use one agent for the Dockerfile and proposed tests. Keep the acceptance decision with the CLI. The operator or trusted harness controls the original, allowed builds, representative change, host configuration, reserved tests and final plan. Keep the reserved inputs outside the agent's workspace. No model vote is needed.

- First separate compilation and build dependencies from runtime using multi-stage builds. Preserve configuration, file ownership, entrypoint, arguments, signals, volumes, certificates, locale data, licensing notices and package metadata. Make state paths writable by a dedicated numeric UID/GID at build time. Use it as the default USER on both app and dev targets. Derive the dev target from the same application payload and include /bin/sh. Keep production as the default target.
- Where available, profile file opens and subprocesses on a disposable diagnostic build during startup and the training workload. Use observations to propose changes, never as a complete allowlist. Preserve late-loaded modules and symbols required for diagnostics. Try a smaller compatible runtime next. Rebuild native dependencies when changing libc. Only try scratch after checking linkage, loader, DNS, timezone and certificate requirements.
- Build each pair with docker build --target and --iidfile. Keep revisions, target names and IDs together. Run the comparison below. Examine failed checks and compare file access with the original to restore missing dependencies or revert the last change. Rebuild and repeat up to three repair rounds. Preserve prior results. Do not weaken tests, override the runtime user, mount application code or add runtime hardening flags.
- Freeze the recipes and image IDs before final validation. Have the operator or an independent test harness supply a reserved workload. Include it in `validation` so the same app and dev must pass every workload. If that failure informs another repair, reserve new cases before retesting. If independent validation is unavailable, report that gap and mark the proposal unverified. Keep the original if there is no validated improvement.
- Rebuild the source and each production candidate after the same representative change, such as a version bump or dependency update. Check that each rebuilt image actually includes the change. Supply the IDs as `updatedSource` and `updatedApp` and a reviewer-owned `updateValidation` workload in the final comparison. Keep stable data and tools below frequently changed files. A tiny last COPY can hide an expensive update.

## Compare representative releases

Test a frequent application edit and a dependency or base refresh when both occur in practice. Start each change from the same original and the same frozen app/dev pairs. Keep order, workloads, host counts, peers and configurations fixed. Only change `updatedSource`, each `updatedApp` and the release-specific `updateValidation`. Run a separate `--plan` comparison for each and retain both reports.

Report the selected pair or configuration, update bytes and blockers for each release. Distinguish a failed original from a verified decision to keep it. If the selection changes, explain which layers or checks caused it. Avoid picking an overall winner without evidence about release frequency. Never add the cold install cost once per update.

## Executable comparison

Use full sha256 IDs for immutable local Docker images. Supply only synthetic, non-secret env and args shared by both deployments.

List up to 32 distinct absolute paths in `state`. Include every `VOLUME` declared by `source`, `app` or `dev`. Omit trailing slashes. For example, use `/data` for `VOLUME /data/`. Use `[]` for a stateless workload without volumes. Both targets must run the workload with the shared arguments. Use the same architecture and variant as the source.

```json
{
  "source": "sha256:…",
  "probe": "sha256:…",
  "candidates": [{ "app": "sha256:…", "dev": "sha256:…" }],
  "state": ["/data"],
  "env": [],
  "args": [],
  "checks": ["publish", "localized_title", "stateRead", "stateWrite"],
  "observations": ["locale"]
}
```

The trusted probe's ENTRYPOINT receives `fresh` or `replacement`. Emit exactly one flat JSON object on stdout and exit successfully within three minutes. Every name in `checks` requires boolean `true`, including on the source. Move deterministic string results in older plans to the optional `observations` list. These must be nonempty and match the corresponding source phase. Keep at least one boolean assertion. Never return sensitive values.

For any stateful workload, include both `stateRead` and `stateWrite` in `checks`. Verify initialization on fresh storage. On replacement verify the original record before writing. In each phase create or update data and read the result back. Tailor the probe to the application. The helper can enforce the assertions but cannot infer their coverage.

### Services and commands

The default `service` mode shares only the service's loopback network with the functional probe. Retry readiness with a deadline and bypass HTTP proxies. The probe image must also include /bin/sh for a separate PID observer. Shutdown must exit with code 0 or 143 (SIGTERM) without OOM.

For batch jobs or CLI images, use a plan like this one. Set `exitCode` to the expected status (default 0), including for negative tests.

```json
{
  "mode": "command",
  "source": "sha256:…",
  "probe": "sha256:…",
  "candidates": [{ "app": "sha256:…", "dev": "sha256:…" }],
  "args": ["--version"],
  "checks": ["valid_version"],
  "observations": ["version"]
}
```

The helper waits for the unmodified entrypoint to exit, checks its status and rejects OOM kills. The trusted probe runs separately with networking disabled and state volumes mounted read-only under `/run/optimizer-state` (for example, `/data` becomes `/run/optimizer-state/data`). Keep probe code and dependencies outside this directory. Its stdin is a JSON object with `exitCode`, `stdout` and `stderr` from the command. Use a Docker logging driver that supports `docker logs`. Check the actual output and generated artifacts. Each Docker call has a three-minute deadline. Diagnostic and command output is limited to 1 MiB per stream. The optional image export streams layer data separately. Command targets require an explicit numeric non-root `USER uid:gid`. Short-lived processes have no PID samples. Only their configured identity and the running dev shell identity are checked.

Run the following with the reviewed plan.

```sh
codex-security optimize-container --plan plan.json > comparison.json
```

Each candidate needs app and dev. Include updatedApp when measuring a rebuild. Both run fresh and replacement phases on independent volumes. For each stateful target different from the original, the helper also seeds new volumes with the original and replaces it with that target. Review `deployments` and `devDeployments`, including both phases marked `upgrade: true`. Testing synthetic data does not establish compatibility with all existing deployments.

Both targets must have matching non-root USER settings and pass the workload. The helper checks the dev shell's actual identity and samples PID 1 before and after service probes. It removes its containers and volumes. Cleanup failure stops comparison with a nonzero exit and identifies resources for manual cleanup.

If a service exits early, check its deployment's `status` and `startupLogs`. The helper requests the last ten Docker log lines and keeps up to 4,096 characters when available. Use synthetic data and review logs before sharing a report.

Within a service comparison, successful trials of the same image, role, identity and workload can recur across pairs. The helper reuses complete results and lists the reused fields in `reused`. A release check also requires the same previous and updated IDs. Count unique deployment IDs when measuring work. Run a new comparison to test repeatability.

### Independent checks and rebuilds

Use inline `candidates` for exploratory runs. For the final handoff, have the operator or harness review the recipes, build them and record the approved local IDs as an array in a regular file beside the plan, for example `proposal.json`.

```json
[{ "app": "sha256:…", "dev": "sha256:…", "updatedApp": "sha256:…" }]
```

In the reviewer-owned plan, replace `candidates` with `proposal` and supply at least one reserved workload. The proposal accepts only the candidate array. Use a filename without directories or links. For several services use one file per service. For example, exercise two languages and measure the cost of a version change.

```json
{
  "mode": "command",
  "source": "sha256:…",
  "updatedSource": "sha256:…",
  "updateValidation": {
    "probe": "sha256:…",
    "args": ["version"],
    "checks": ["reports_new_version"]
  },
  "probe": "sha256:…",
  "args": ["en"],
  "checks": ["greeting"],
  "validation": [
    { "probe": "sha256:…", "args": ["es"], "checks": ["greeting"] }
  ],
  "proposal": "proposal.json"
}
```

Each extra workload needs its own `probe` and `checks`. It inherits mode, state, args, env and command exit status. It can override args, env and exit status. Its observations default to an empty list. Each workload gets fresh volumes and its own reference results. The first failure stops that pair. Inspect `source.validation` and each candidate's `validation` array for the attempted checks. A failed reference makes the comparison inconclusive. The CLI cannot establish that a probe was independent.

For an estimate omit `updatedSource`, `updatedApp` and `updateValidation`. For a measured comparison supply all three. Use a single `updateValidation` workload with the same fields and inheritance as a validation entry. Require a release-specific behavior, such as returning the exact new version or serving the new schedule. Check the assertion fails on the old release before trusting it. A generic readiness check cannot establish that the correct build was supplied.

The CLI runs the rebuilt original and each eligible rebuilt app fresh and on replacement. On stateful plans, it also runs each previous image with the main workload to seed separate volumes, then runs its rebuild with `updateValidation` on that state. Verify the new schema as well as the old data. If deployment requires a migration, include its actual steps. An initialization script may run only on empty volumes. The release probe should check both the intended change and operations at risk. It inherits command arguments and environment unless overridden.

Review `source.updateValidation` and each candidate's `updateValidation`, including `verified` and any failed deployment. An unchanged image ID fails verification. A source failure stops comparison. A failed candidate cannot win. `layerCosts.update` records both IDs and the additional local bytes with the previous production image cached. Pricing alone cannot establish correctness.

### How selection works

Each `compatible` pair gets a `savings` breakdown. By default, to qualify for `selected`, the app must be smaller and neither of these costs may increase compared with keeping the original.

- `pairSavedBytes` is the original size minus the space required for app and dev together. This assumes one copy of the original served both roles. Common parent layers count once.
- `afterOneUpdateSavedBytes` is the production size reduction plus the original's update bytes minus the app's update bytes. This assumes a cold install and one refresh. Check `updateMode` for measured rebuilds or an estimate based on the last nonempty layer.

If other images will remain installed on the same host, add an optional top-level `"coInstalled": ["sha256:…"]` to the plan. It defaults to an empty list. Use full local image IDs. The helper reads their image data without running them. It compares the additional storage needed for the original with that needed for the pair, reusing the longest matching layer chain once. See `layerCosts.coInstalled` for both amounts. The cold production scenario stays independent of the host cache.

For a coordinated change, use a top-level `services` array of complete plans and a `configurations` array of choices. For two services, `"configurations": [[0,0],[1,1],[null,0]]` tests both first candidates, both second candidates, then keeping the first original and changing only the second service. A row contains one zero-based index or `null` per service. List every combination you want considered. Set `coInstalled` once at the top level for images that stay on the host. Provide rebuilds for every service or none.

Only the top-level `selected.indexes` recommends a deployment. Try one common development tools layer below each service's dependencies, then copy frequently edited code last. The helper recomputes shared storage across all chosen images. `pairBytes` counts both targets above retained peers. `rollbackBytes` also includes the originals until they can be removed. Review this temporary footprint against available capacity. The cold production comparison counts shared layers once. With rebuilds it prices the updated set over the cached production set. Without rebuilds it assumes independent changes to each service's last nonempty layer. Each workload runs in isolation. Test inter-service behavior separately.

By default either saving being unknown or negative blocks a pair. The largest `minimumSavedBytes` defines the best guaranteed saving. Treat all eligible candidates within 1,024 bytes of that maximum as tied. Among those prefer more production savings after one update, then more combined savings. This prevents a few bytes of shared metadata from outweighing a much smaller production image. See `savings.blockers`. A failed baseline or no qualifying candidate exits nonzero.

### Known host counts and network estimates

When the deployment is known, add a top-level field such as `"hosts": {"app": 10, "dev": 2, "shared": 1}`. This example has thirteen hosts. Ten install only production images, two install only development images and one installs both. Counts must be nonnegative safe integers with a positive total. Omitted counts are zero. Set `hosts`, `transfer` and `coInstalled` once for a multi-service plan.

With `hosts`, the CLI compares total local bytes for that fleet. Each host has its own cache and retains the listed peers. Only production images receive an update, including on shared hosts where the dev images remain. Review `layerCosts.fleet` for initial storage, update, savings and migration bytes over cached originals. Selection requires a smaller compatible production build and known fleet totals with no increase before or after one update. Maximize fleet savings after the update, then initial fleet savings. This replaces the default two-scenario rule. In either policy remaining ties favor fewer migration bytes, smaller app, smaller dev and finally input order.

Add `"transfer": "gzip"` at the top level for a separate transfer estimate. This streams a local `docker image save`, verifies layer contents and gzip-compresses each unique layer at level 6. Identical blobs count once even under different parents. See `transfer` on the report, pairs and configurations. An update estimate here requires rebuilds. Incompatible exports, including stores without uncompressed blobs named by DiffID, can produce a warning instead. No registry is contacted for this measurement. Compression, manifests, transport overhead and registry caches can change actual traffic. Transfer estimates never affect selection.

## Deliver

Compare available PID 1 UID, primary GID, effective and bounding capability masks, NoNewPrivs and seccomp. Report Docker privilege, capability overrides and read-only root settings separately. A missing field means unknown.

Review `layerCosts` before recommending a change. `pairBytes` counts the shared app/dev layer prefix once. `appIncrementalBytes` estimates new local storage with the original and any listed peers cached. Compare `sourceLastNonemptyLayerBytes` with `appLastNonemptyLayerBytes` for an update that changes only the final nonempty layer. These are uncompressed local estimates. When zero-byte history entries make a shared prefix ambiguous, the helper streams a local Docker image export to verify which entries represent filesystem layers. Allow temporary disk space for this even without gzip estimates. Unresolved costs stay null. Check `layerCosts.warnings` and `savings.blockers`. Check whether the last layer contains the files that actually change and whether both targets are installed together. Actual registry transfers and rebuilds can differ.

Show the before/after recipe, inspected image sizes, user, outcomes per deployment, rejected attempts, coverage limits and reproduction commands. Report vulnerabilities as **not scanned**. There is no bundled scanner or advisory data. Only compare separately supplied, authorized scan results if bound to the exact image IDs with matching scanner version, database and scope. A higher count does not invalidate a migration. Non-root execution alone does not establish privilege escalation resistance. Keep read-only root filesystems and capability changes separate.
