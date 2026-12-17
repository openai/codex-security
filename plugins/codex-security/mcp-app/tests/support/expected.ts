import { readFileSync } from "node:fs";

// These fixtures capture the released workbench results for the synthetic
// inputs in each test. Keep the expected values independent of the renderer.
export function expectedResult(name: string) {
  return JSON.parse(
    readFileSync(
      new URL(`../fixtures/expected/${name}.json`, import.meta.url),
      "utf8",
    ),
  );
}
