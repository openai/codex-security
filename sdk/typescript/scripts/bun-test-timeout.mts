import { parseArgs } from "node:util";

// Keep arities aligned with the pinned Bun's TEST_PARAMS.
// https://github.com/oven-sh/bun/blob/bun-v1.4.5/src/runtime/cli/Arguments.rs
export function bunTestTimeout(testArguments: readonly string[]) {
  // Optional Bun flags don't consume a following flag. Only -c needs an
  // option entry so attached config paths aren't parsed as flag clusters.
  // Supply a dummy value after a bare config flag. If the flag was itself
  // another option's value, the extra positional is harmless.
  const args = testArguments.flatMap((arg) =>
    arg === "--config" || /^-(?!-).*c$/s.test(arg) ? [arg, ""] : [arg],
  );
  const parsed = parseArgs({
    args,
    allowPositionals: true,
    strict: false,
    options: {
      config: { type: "string", short: "c" },
      timeout: { type: "string" },
      "test-name-pattern": { type: "string", short: "t" },
      grep: { type: "string" },
      "rerun-each": { type: "string" },
      retry: { type: "string" },
      seed: { type: "string" },
      "coverage-reporter": { type: "string" },
      "coverage-dir": { type: "string" },
      reporter: { type: "string" },
      "reporter-outfile": { type: "string" },
      "max-concurrency": { type: "string" },
      "path-ignore-patterns": { type: "string" },
      "parallel-delay": { type: "string" },
      shard: { type: "string" },
      timings: { type: "string" },
      "watch-kill-signal": { type: "string" },
      preload: { type: "string", short: "r" },
      require: { type: "string" },
      import: { type: "string" },
      "cpu-prof-name": { type: "string" },
      "cpu-prof-dir": { type: "string" },
      "cpu-prof-interval": { type: "string" },
      "heap-prof-name": { type: "string" },
      "heap-prof-dir": { type: "string" },
      "heap-prof-interval": { type: "string" },
      install: { type: "string" },
      eval: { type: "string", short: "e" },
      print: { type: "string", short: "p" },
      port: { type: "string" },
      origin: { type: "string" },
      conditions: { type: "string" },
      "fetch-preconnect": { type: "string" },
      "max-http-header-size": { type: "string" },
      "dns-result-order": { type: "string" },
      title: { type: "string" },
      "unhandled-rejections": { type: "string" },
      "redirect-warnings": { type: "string" },
      "disable-warning": { type: "string" },
      "trace-event-categories": { type: "string" },
      "trace-event-file-pattern": { type: "string" },
      "stack-trace-limit": { type: "string" },
      "console-depth": { type: "string" },
      "user-agent": { type: "string" },
      "cron-title": { type: "string" },
      "cron-period": { type: "string" },
      "main-fields": { type: "string" },
      "extension-order": { type: "string" },
      "tsconfig-override": { type: "string" },
      define: { type: "string", short: "d" },
      drop: { type: "string" },
      feature: { type: "string" },
      loader: { type: "string", short: "l" },
      "jsx-factory": { type: "string" },
      "jsx-fragment": { type: "string" },
      "jsx-import-source": { type: "string" },
      "jsx-runtime": { type: "string" },
      "env-file": { type: "string" },
      cwd: { type: "string" },
    },
  });
  return parsed.values.timeout as string | undefined;
}
