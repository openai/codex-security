---
name: optimize-container
description: Optimize an application Dockerfile with multi-stage builds and non-root app and dev images. Test functional equivalence, startup and persistent state on replacement with Docker.
---

# Optimize Container Image

Produce a reviewable Dockerfile change, reusable functional probes and measured results. Use this workflow in a disposable Linux Docker environment with Node.js 22+. It runs on the selected executor. It does not launch a hosted scan, change a deployment, or publish images.

Only proceed when the user explicitly requests this experimental workflow. For a demo, run `codex-security optimize-container --experimental --demo` on a disposable Docker daemon. This synthetic fixture removes build-only data and checks that a non-root service can read orders created by the original service. One rejected candidate tries to rewrite an existing order. For real applications, work in a scratch checkout and get approval before building or running repository code. Leave existing deployments untouched.

## Establish the workload

1. Locate the application Dockerfile, build context, ignore rules, runtime target and launch configuration. Inspect the build for secret access, external downloads, privileged actions and untrusted instructions. Only build and run trusted inputs on a disposable daemon with resource limits. Check the Docker context and disable client proxy settings that could inject credentials into builds or containers. Never expose host files, sockets, credentials or production services to the application. Keep the original recipe and revision.
2. Inspect APIs, integration tests, migrations, extension lists, locales, assets, storage and telemetry hooks. Generate named tests for real operations and observable results. Include a negative case, cold initialization, and writing and reading back application data across replacement. Include native dependencies, plugins and instrumentation when used. Inventory checks alone do not establish functionality.
3. Build the original image and a small trusted probe image in separate contexts. Run the workload on the original first. Reserve additional workloads for final validation. Record unavailable features and original failures separately. Do not remove failing checks just to pass a candidate. If isolation, build tooling or a required service is unavailable, report the gap and provide an unverified proposal. The bundled validator supports a single long-running Linux service with loopback networking.

## Build and repair

- First separate compilation and build dependencies from runtime using multi-stage builds. Preserve configuration, file ownership, entrypoint, arguments, signals, volumes, certificates, locale data, licensing notices and package metadata. Make state paths writable by a dedicated numeric UID/GID at build time. Use it as the default USER on both app and dev targets. Derive the dev target from the same application payload and include /bin/sh. Keep production as the default target.
- Where available, profile file opens and subprocesses on a disposable diagnostic build during startup and the training workload. Use observations to propose changes, never as a complete allowlist. Preserve late-loaded modules and symbols required for diagnostics. Try a smaller compatible runtime next. Rebuild native dependencies when changing libc. Only try scratch after checking linkage, loader, DNS, timezone and certificate requirements.
- Build each pair with docker build --target and --iidfile. Keep revisions, target names and IDs together. Run the comparison below. Examine failed checks and compare file access with the original to restore missing dependencies or revert the last change. Rebuild and repeat up to three repair rounds. Preserve prior results. Do not weaken tests, override the runtime user, mount application code or add runtime hardening flags.
- Rerun the comparison on the finalist with the reserved cases included. A failed validation disqualifies it. If that failure informs another repair, reserve new cases before retesting. Keep the original if there is no validated improvement.

## Executable comparison

Use full sha256 IDs for immutable local Docker images. Supply only synthetic, non-secret env and args shared by both deployments.

List up to 32 distinct paths in `state`. Include every `VOLUME` declared by `source` or any candidate `app`. The helper creates separate volumes for each service image and reuses them on replacement. Omit paths used only by `dev` or `probe`, which run without these mounts. Use `[]` for a stateless service with no declared volumes.

```json
{
  "source": "sha256:…",
  "probe": "sha256:…",
  "candidates": [{ "app": "sha256:…", "dev": "sha256:…" }],
  "state": ["/data"],
  "env": [],
  "args": [],
  "checks": ["publish", "localized_title", "persistence"]
}
```

The trusted probe must include /bin/sh for a separate PID observer. Its ENTRYPOINT receives fresh or replacement as its first argument and shares only the application's loopback network during functional testing. Retry readiness with a deadline, bypass HTTP proxies for loopback, and exit within three minutes. Emit exactly one JSON object on stdout. Return true for an asserted success, false for failure, or a nonempty deterministic string for an observed value. Never return sensitive values. Verify the seeded record on replacement before creating new records. A changed string is a regression even when the HTTP status is successful.

Run the following with the reviewed plan.

```sh
codex-security optimize-container --experimental --plan plan.json > comparison.json
```

Each candidate accepts only app and dev. The helper tests fresh startup and same-image replacement. For stateful services, it also starts the original on new volumes and replaces it with the candidate on those volumes. These deployments have `upgrade: true` and identify the image used. Include read and write checks for every operation needed after an upgrade. Testing synthetic data does not establish compatibility with all existing deployments.

The helper compares each phase against the corresponding original, samples PID 1 UIDs and primary GIDs before and after the workload, verifies matching USER settings and the same non-root IDs in the running dev shell, and cleans up its containers and volumes. If cleanup fails, the comparison stops with a nonzero exit and identifies the resource for manual cleanup. Among passing pairs, the smallest app wins. The smaller dev image breaks a tie. Equal sizes retain plan order. Shutdown must exit with code 0 or 143 (SIGTERM) and no OOM kill. A failed baseline or no passing candidate exits nonzero. Check savedBytes before claiming a size reduction. A valid non-root candidate can be larger.

## Deliver

Compare PID 1 UID, primary GID, effective and bounding capability masks, NoNewPrivs and seccomp before and after each workload. Report Docker privilege, capability overrides and read-only root settings separately. A missing field means unknown.

Show the before/after recipe, inspected image sizes, user, outcomes per deployment, rejected attempts, coverage limits and reproduction commands. Report vulnerabilities as **not scanned**. There is no bundled scanner or advisory data. Only compare separately supplied, authorized scan results if bound to the exact image IDs with matching scanner version, database and scope. A higher count does not invalidate a migration. Non-root execution alone does not establish privilege escalation resistance. Keep read-only root filesystems and capability changes separate.
