# MCP tests

[Install the SDK and MCP app dependencies](https://github.com/openai/codex-security/blob/main/sdk/typescript/TESTING.md#install-dependencies). Run these commands from the repository root.

Rebuild the bundled plugin and run the MCP tests:

```sh
pnpm --dir sdk/typescript run test:mcp
```

Rerun the MCP tests against that build, or type-check the MCP sources and tooling:

```sh
pnpm --dir plugins/codex-security/mcp-app run test:mcp
pnpm --dir plugins/codex-security/mcp-app run typecheck
```

The runner streams TAP to the terminal, including failing tests and assertions. It also writes `plugins/codex-security/mcp-app/reports/junit.xml` when the output path is available. A report-writing warning does not change the test exit status.

Node runs up to two test files at a time in separate processes, with tests inside each file running sequentially. Add tests as `tests/test_*.ts` and keep shared helpers outside that pattern. To investigate a failure with serial execution, run this from `plugins/codex-security/mcp-app`:

```sh
node --experimental-strip-types --test --test-concurrency=1 "tests/test_*.ts"
```

Use the existing injected clocks for retry policy tests. Keep real timers, subprocesses, SQLite files, and isolated temporary directories in the lifecycle, locking, permissions, and stdio tests. Do not share writable fixtures between test files or rebuild the bundled plugin while another test is reading it.

## Check Deep Scan worker permissions on Linux

This [source test](tests/test_deep_scan_worker_sandbox.ts) runs before login, without a scan or a model request. It uses disposable files, a fresh Codex home, and the Codex version pinned in the [MCP lockfile](pnpm-lock.yaml). It cannot check a separately installed release. CLI `scan --dry-run` and SDK `preflight()` do not run this test.

Use a disposable Linux environment with no real credentials. Run as the intended scan user with [Node.js](../../../sdk/typescript/README.md#install) and the [pinned pnpm version](../../../package.json). Bubblewrap must be able to create user and network namespaces under the existing host policy. On Ubuntu 24.04, run the [namespace check](../../../docs/bedrock.md#check-the-sandbox-on-an-ubuntu-ci-runner). If AppArmor or another host restriction blocks it, stop. Leave host policy unchanged.

From the repository root, install dependencies, then run the test offline.

```sh
pnpm --dir plugins/codex-security/mcp-app install --frozen-lockfile
node --experimental-strip-types --test plugins/codex-security/mcp-app/tests/test_deep_scan_worker_sandbox.ts
```

The test captures the configuration and environment of a new worker and a worker resuming a synthetic thread ID. It stops both launches before the model turn and runs a bounded native `command/exec` under each set of settings. It does not resume a saved scan.

**Require an explicit pass.** A skip, sandbox startup error or failed control leaves enforcement unverified even if the test runner exits successfully.

- The control command must write to the workspace and reach all three loopback listeners (TCP, UDP and an HTTP proxy).
- Both worker commands must read synthetic source, fail to write to the source or workspace, fail to read private state and reach none of the listeners.

Both worker launches must inherit `HTTP_PROXY` and `HTTPS_PROXY`. The test passes the captured `HTTPS_PROXY` address to the command explicitly so it can attempt `CONNECT` even if Codex filters the command's environment. The proxy acknowledges only the synthetic target and rejects background requests from the app server. It never resolves or forwards a request. If a worker command connects to the proxy, the test fails even if the HTTP exchange fails.

The test checks the configured profile and observes what the command can do. Codex's `command/exec` response does not yet [identify the profile it applied](https://github.com/openai/codex/issues/69619). A pass cannot establish isolation from an external gateway or certify a later scan. During a scan, workers can make their own model requests, so allowing only the parent process through a gateway can block inference. [Issue #2575](https://github.com/openai/codex-security/issues/2575) tracks the request for a supported check before login.

## SQLite runtime selection

The plugin launcher prefers a Node.js runtime with built-in SQLite. For `snapshot-sqlite` it also checks for native backup support. On Linux it tries the remaining managed runtimes before the allowed system paths when a managed runtime lacks SQLite. Set `CODEX_MCP_NODE_PATH` to an absolute Node.js executable path to select a runtime explicitly. Commands such as `resolve-security-md` and workbench help work without SQLite.

## SQLite snapshots

On Node.js 22.x, use a UTF-8 destination path for `snapshot-sqlite`. The SQLite backup API in Node.js 24.x and 26.x also accepts raw POSIX filename bytes.

## Saved history

Run `node --experimental-strip-types --test tests/test_saved_history_native.ts` from this directory. The tests use temporary journals, synthetic linked checkouts and an in-process policy decision.

The bundled helper `readSavedHistory(currentAccess, request)` reads indexed results from a closed journal under the active `CODEX_HOME`. A trusted caller must supply an independent, current decision for this profile, including a revision, expiry and a check of workspace policy and user consent for each scan. The host’s `authorize(scan)` must return `undefined` for denied or unverifiable scans. For an approved scan, return `{ generation }` with the independently verified current checkout generation. Use `null` only for an unversioned directory. Revisions must change when the decision changes. A target ID, directory match or linked checkout does not confer access. Never construct the decision from a tool request or from the journal itself.

This helper supplies no consent provider or tool registration. A missing decision, active journal, incompatible database or stale detail handle makes the read unavailable. It does not recover artifacts, load source files or migrate older journals.
