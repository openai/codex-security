// A Node preload standing in for the connected "codex exec" process.
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

function writePid(filename) {
  fs.writeFileSync(filename + ".tmp", String(process.pid));
  fs.renameSync(filename + ".tmp", filename);
}

function ignoreSignals() {
  process.on("SIGINT", () => {});
  process.on("SIGTERM", () => {});
}

function recordPossibleMutation(prompt) {
  const data = JSON.parse(
    prompt
      .split("BEGIN UNTRUSTED PUBLICATION DATA\n")[1]
      .split("\nEND UNTRUSTED PUBLICATION DATA")[0],
  );
  const finding = JSON.parse(fs.readFileSync(data.publicationFile, "utf8"))
    .batches[0][0];
  fs.appendFileSync(
    data.handoffFile,
    JSON.stringify({
      scanId: data.scanId,
      ...finding,
      error: "Publication may have completed.",
      possibleMutation: true,
    }) + "\n",
  );
}

function publish() {
  const prompt = fs.readFileSync(0, "utf8");
  const waiter = new Int32Array(new SharedArrayBuffer(4));
  if (process.env.CODEX_PUBLICATION_RECORD) recordPossibleMutation(prompt);
  if (process.env.CODEX_PUBLICATION_IGNORE_TERMINATION) ignoreSignals();
  writePid(process.env.CODEX_PUBLICATION_PARENT_PID);
  const child = process.env.CODEX_PUBLICATION_DESCENDANT_PID;
  if (child) {
    spawn(process.execPath, [__filename, "descendant"], {
      env: {
        SystemRoot: process.env.SystemRoot,
        CODEX_PUBLICATION_DESCENDANT_PID: child,
      },
      stdio: "ignore",
    });
    for (let attempts = 0; !fs.existsSync(child); attempts++) {
      if (attempts === 1000) throw new Error("Descendant didn't start");
      Atomics.wait(waiter, 0, 0, 10);
    }
  }
  const event = process.env.CODEX_PUBLICATION_EVENT;
  if (event) fs.writeSync(1, event + "\n");
  // Block before Node attempts to load an entry point named "exec".
  for (;;) Atomics.wait(waiter, 0, 0, 1000);
}

if (require.main === module && process.argv[2] === "descendant") {
  ignoreSignals();
  writePid(process.env.CODEX_PUBLICATION_DESCENDANT_PID);
  setInterval(() => {}, 1000);
} else if (path.basename(process.argv[1] ?? "") === "exec") {
  publish();
}
