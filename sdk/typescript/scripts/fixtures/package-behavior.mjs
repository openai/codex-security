import assert from "node:assert/strict";
import { once } from "node:events";
import {
  cp,
  mkdir,
  readFile,
  realpath,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { pathToFileURL } from "node:url";
import { packageEnvironment } from "./package-environment.mjs";

const [installedRoot, consumer] = process.argv.slice(2);
const { sdk } = await import(pathToFileURL(join(consumer, "consumer.js")));
const { runWorkbench } = await import(
  pathToFileURL(join(installedRoot, "dist/runtime.js"))
);
const { main } = await import(
  pathToFileURL(join(installedRoot, "dist/cli.js"))
);
const bundled = join(installedRoot, "_bundled_plugin");
const repository = join(consumer, "behavior-repository");
const home = join(consumer, "behavior-home");
await mkdir(repository, { mode: 0o700 });
await mkdir(home, { mode: 0o700 });
await writeFile(join(repository, "example.py"), "print('synthetic fixture')\n");

const read = async (path) => JSON.parse(await readFile(path, "utf8"));
const save = (path, value) => writeFile(path, JSON.stringify(value));
const { version } = await read(join(bundled, ".codex-plugin/plugin.json"));
const followUp = "Summarize the completed scan.";

async function writeDraft(env, legacy) {
  const output = env.CODEX_SECURITY_SCAN_DIR;
  const example = legacy ? "legacy-completed-scan" : "completed-scan";
  await cp(join(bundled, "examples", example), output, { recursive: true });

  const path = join(output, "scan-manifest.json");
  const manifest = await read(path);
  const scan = manifest.scan;
  delete scan.artifacts;
  scan.id = env.CODEX_SECURITY_SCAN_ID;
  scan.producer.version = version;
  scan.target = {
    kind: env.CODEX_SECURITY_TARGET_KIND,
    targetId: env.CODEX_SECURITY_TARGET_ID,
    displayName: env.CODEX_SECURITY_TARGET_DISPLAY_NAME,
    snapshotDigest: env.CODEX_SECURITY_TARGET_SNAPSHOT_DIGEST,
  };

  const findingsPath = join(output, "findings.json");
  const findings = await read(findingsPath);
  findings.scanId = scan.id;
  const [finding] = findings.findings;
  delete finding.findingId;
  delete finding.occurrenceId;
  delete finding.fingerprints;
  await save(findingsPath, findings);

  if (legacy) {
    scan.scope.context = "Synthetic archive review.";
    scan.threatModel = {
      summary: "Archive input",
      assumptions: ["Archive entry names are untrusted."],
    };
    const coveragePath = join(output, "coverage.json");
    const coverage = await read(coveragePath);
    coverage.scanId = scan.id;
    coverage.openQuestions = ["What deployment controls apply?"];
    const [surface] = coverage.surfaces;
    surface.riskArea = "filesystem";
    surface.notes = "Archive handling was reviewed.";
    delete surface.receiptRefs;
    await save(coveragePath, coverage);
  }
  await save(path, manifest);
}

function fixture(pluginPath) {
  const turns = [];
  async function* events(env, prompt, signal) {
    const turn = { env, drained: false };
    turns.push(turn);
    try {
      yield { type: "thread.started", thread_id: "behavior-thread" };
      if (turns.length === 1) {
        await writeDraft(env, Boolean(pluginPath));
      } else if (pluginPath) {
        assert.equal(prompt, followUp);
        const { scan } = await read(
          join(env.CODEX_SECURITY_SCAN_DIR, "scan-manifest.json"),
        );
        assert.equal(scan.status, "completed");
        assert.ok(scan.artifacts.length);
        await readFile(join(env.CODEX_SECURITY_SCAN_DIR, "report.md"));
      } else {
        if (!signal.aborted) await once(signal, "abort");
        signal.throwIfAborted();
      }
      yield { type: "turn.completed", usage: null };
    } finally {
      turn.drained = true;
    }
  }
  const client = new sdk.CodexSecurity(
    { pythonPath: process.env.PYTHON, pluginPath },
    {
      environment: {
        ...packageEnvironment(home),
        CODEX_SECURITY_STATE_DIR: join(
          consumer,
          pluginPath ? "legacy-state" : "behavior-state",
        ),
        OPENAI_API_KEY: "synthetic-key",
      },
      runWorkbench(options, args, ...rest) {
        if (args[0] === "get-scan" && args.includes("--after-cursor"))
          combinedPoll = true;
        return runWorkbench(options, args, ...rest);
      },
      probeCodexSandbox: async () => {},
      createCodex: ({ env }) => ({
        startThread: () => ({
          id: null,
          runStreamed: async (prompt, { signal }) => ({
            events: events(env, prompt, signal),
          }),
        }),
      }),
    },
  );
  return { client, turns };
}

async function persistedStatus({ env, drained }) {
  assert.ok(drained, "scan must drain the model stream");
  const { scan } = await runWorkbench(
    {
      python: env.PYTHON,
      pluginRoot: bundled,
      environment: env,
    },
    ["get-scan", "--scan-id", env.CODEX_SECURITY_SCAN_ID],
  );
  assert.equal(scan.continuationThreadId, "behavior-thread");
  return scan.progress.status;
}

let combinedPoll = false;
const { client, turns } = fixture();
let completed;
try {
  const updates = [];
  completed = await client.run(repository, {
    onProgress() {},
    onFindingUpdate: ({ findingId, kind }) => updates.push([findingId, kind]),
    outputDir: join(consumer, "complete"),
  });
  assert.equal(await persistedStatus(turns[0]), "complete");
  assert.equal(completed.threadId, "behavior-thread");
  assert.equal(completed.manifest.scan.status, "completed");
  assert.equal(completed.findings.findings.length, 1);
  assert.ok(combinedPoll, "installed client polls both streams together");
  assert.deepEqual(updates, [
    [completed.findings.findings[0].findingId, "finalized"],
  ]);
  const env = turns[0].env;
  const workspace = dirname(env.CODEX_SECURITY_CONFIG_PATH);
  assert.ok((await stat(workspace)).isDirectory());

  const controller = new AbortController();
  await assert.rejects(
    client.run(repository, {
      outputDir: join(consumer, "cancel"),
      signal: controller.signal,
      onScanStarted: () => controller.abort(),
    }),
    sdk.ScanInterruptedError,
  );
  assert.equal(await persistedStatus(turns[1]), "canceled");

  let closing;
  await assert.rejects(
    client.run(repository, {
      outputDir: join(consumer, "close"),
      onScanStarted: () => {
        closing = client.close();
      },
    }),
    /CodexSecurity is closed/u,
  );
  await closing;
  assert.equal(await persistedStatus(turns[2]), "canceled");
  await assert.rejects(client.run(repository), /CodexSecurity is closed/u);
  await assert.rejects(stat(workspace), { code: "ENOENT" });
  assert.ok((await stat(env.CODEX_HOME)).isDirectory());
  await readFile(join(completed.scanDir, "report.md"));
} finally {
  await client.close();
}

// Older selected plugins have CLI helpers and lack the SDK admission export.
const selected = join(consumer, "selected-plugin");
await cp(bundled, selected, { recursive: true });
const helper = join(selected, "mcp/helpers.mjs");
const source = await readFile(helper, "utf8");
await writeFile(
  helper,
  source.replace("export default runtimeModule.exports;", ""),
);
assert.equal((await import(pathToFileURL(helper))).default, undefined);
const legacy = fixture(selected);
try {
  const result = await legacy.client.run(repository, {
    outputDir: join(consumer, "legacy"),
    postScanPrompt: followUp,
  });
  const [scanTurn, summaryTurn] = legacy.turns;
  assert.equal(
    await realpath(scanTurn.env.CODEX_SECURITY_PLUGIN_ROOT),
    await realpath(selected),
  );
  assert.equal(legacy.turns.length, 2);
  assert.equal(await persistedStatus(summaryTurn), "complete");
  await assert.rejects(stat(join(result.scanDir, "coverage.json")), {
    code: "ENOENT",
  });
  assert.deepEqual(result.review, { excludedPaths: [], deferredCount: 0 });
  const { scan } = result.manifest;
  assert.equal(scan.coverageRef, undefined);
  assert.equal(scan.reviewState, undefined);
  assert.equal(scan.scope.context, "Synthetic archive review.");
  assert.deepEqual(scan.threatModel.assumptions, [
    "Archive entry names are untrusted.",
  ]);
  assert.equal(result.findings.findings.length, 1);
  const [location] = result.findings.findings[0].locations;
  assert.equal(location.path, "src/extract.py");
  assert.equal(location.role, "sink");
} finally {
  await legacy.client.close();
}

const validUrl = "https://linear.app/example/issue/SEC-401";
const created = [
  {
    issueIdentifier: "\u001b[31mSEC-400\u001b[0m\n\u009fsafe",
    url: "javascript:alert(1)",
  },
  { issueIdentifier: "SEC-401", url: validUrl },
  {
    issueIdentifier: "SEC-402",
    url: "https://user:private@linear.app/example/issue/SEC-402",
  },
  { issueIdentifier: "SEC-403", url: validUrl + "?token=private" },
];
const output = new PassThrough();
const errors = new PassThrough();
const listeners = () =>
  ["SIGINT", "SIGTERM"].map((name) => process.listenerCount(name));
const before = listeners();
const code = await main(
  [
    "publish",
    "scan",
    completed.scanDir,
    "--to",
    "linear",
    "--linear-team",
    "example-team",
  ],
  output,
  errors,
  {
    environment: {},
    currentDirectory: () => consumer,
    addSignalListener: process.on.bind(process),
    removeSignalListener: process.off.bind(process),
    publishScan: async () => ({ created, failed: [] }),
  },
);
assert.equal(errors.read(), null);
assert.equal(code, 0);
const text = output.read().toString();
const issueRows = text.split("\n").filter((line) => line.startsWith("  SEC-"));
assert.deepEqual(issueRows, [
  "  SEC-400 safe",
  `  SEC-401  ${validUrl}`,
  "  SEC-402",
  "  SEC-403",
]);
assert.doesNotMatch(text, /[\u001b\u009f]|javascript:|private/u);
assert.deepEqual(listeners(), before);
console.log(
  "Validated installed lifecycle, selected plugin compatibility, and terminal output.",
);
