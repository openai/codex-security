import { tap, type TestEvent } from "node:test/reporters";

// Check the live stream. A stale JUnit artifact must never satisfy this gate.
async function* checked(source: AsyncIterable<TestEvent>) {
  let passed = 0;
  let skipped = false;
  let complete = false;
  for await (const event of source) {
    yield event;
    if (event.type !== "test:summary") continue;
    // A file without tests generates a synthetic pass in the global summary.
    // Only per-file summaries contain counts from the actual tests.
    if (event.data.file) passed += event.data.counts.passed;
    else {
      complete = true;
      skipped = event.data.counts.skipped + event.data.counts.todo > 0;
    }
  }
  if (!complete) throw new Error("Incomplete native platform test report");
  if (skipped) throw new Error("Native platform tests must run without skips");
  if (!passed) throw new Error("No native platform tests ran");
}

export default async function* report(source: AsyncIterable<TestEvent>) {
  yield* tap(checked(source));
}
