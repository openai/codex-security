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

## SQLite runtime selection

The plugin launcher prefers a Node.js runtime with built-in SQLite. For `snapshot-sqlite` it also checks for native backup support. On Linux it tries the remaining managed runtimes before the allowed system paths when a managed runtime lacks SQLite. Set `CODEX_MCP_NODE_PATH` to an absolute Node.js executable path to select a runtime explicitly. Commands such as `resolve-security-md` and workbench help work without SQLite.

## SQLite snapshots

`snapshot-sqlite <source> <destination>` uses the built-in `sqlite.backup()` API to create a snapshot or refresh it in place. All [Node.js versions supported by the SDK](https://github.com/openai/codex-security/blob/main/sdk/typescript/README.md#install) provide this API. If the standalone plugin selects an older runtime without `sqlite.backup()`, set `CODEX_MCP_NODE_PATH` to the absolute path of a supported Node.js executable.

On Node.js 22.x, use a UTF-8 destination path. Node.js 24.x and 26.x also accept raw POSIX filename bytes.
