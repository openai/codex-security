// Preload only into the CLI subprocess, so the test driver keeps a real clock.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

if (process.env.TEST_WORKBENCH_NOW) {
  const instant = Date.parse(process.env.TEST_WORKBENCH_NOW);
  globalThis.Date = class extends Date {
    constructor(...args) {
      super(...(args.length ? args : [instant]));
    }
    static now() {
      return instant;
    }
  };
}

if (
  process.env.TEST_WORKBENCH_RECEIPT_IO_FAILURE ||
  process.env.TEST_INTERRUPT_FINALIZATION
) {
  const rename = fs.renameSync;
  fs.renameSync = (source, destination) => {
    if (
      process.env.TEST_WORKBENCH_RECEIPT_IO_FAILURE &&
      String(destination).endsWith(".accepted.json")
    ) {
      throw Object.assign(new Error("Synthetic receipt I/O failure"), {
        code: "ENOSPC",
      });
    }
    if (
      process.env.TEST_INTERRUPT_FINALIZATION &&
      /(?:report\.md|findings\.json)$/.test(String(destination))
    ) {
      throw new Error("Synthetic publication interruption.");
    }
    return rename(source, destination);
  };
  syncBuiltinESMExports();
}
