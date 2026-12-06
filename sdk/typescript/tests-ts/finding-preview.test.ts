import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { execNodePython } from "./support/python-probe.js";

const python = useTestPython();
const fixture = fileURLToPath(
  new URL("./fixtures/source_scopes.py", import.meta.url),
);
// Source-scope scenarios exercise many native Git commands on Windows.
const timeout = process.platform === "win32" ? 180_000 : 30_000;
const scenarios = {
  boundaries: "reads only the immutable source objects selected for the scan",
  aliases:
    "keeps captured filesystem aliases usable after their source paths disappear",
  descendant_aliases:
    "requires distinct filesystem witnesses for colliding descendants",
  replacements: "reads saved objects after replacement refs change",
  replacement_filters:
    "avoids working-tree filters when registering a committed-ref scan",
  replacement_snapshot:
    "omits source authority when replacement refs changed the scanned tree",
  working_tree_excerpt:
    "omits stale committed excerpts for working-tree diff scans",
  indexed_scopes: "indexes Git names once for large explicit scope lists",
  display_locations:
    "selects source excerpts from the displayed finding locations",
  selected_redirects: "rejects source scope through a selected directory link",
  unsafe_locations: "rejects unsafe finding locations before invoking Git",
  alias_evidence:
    "rejects links and reparse points as filesystem alias evidence",
  worktrees:
    "keeps subdirectory and linked-worktree targets bound to their selected tree",
  migration: "preserves legacy scans and separately owned migration history",
};
const writers = ["workspace", "prompt", "headless", "deep", "cli"].map(
  (writer) =>
    [
      `writer_${writer}`,
      `records source authority through the ${writer} scan-start path`,
    ] as const,
);

for (const [scenario, name] of [...Object.entries(scenarios), ...writers]) {
  test(
    name,
    () => {
      execNodePython(
        python()!,
        [fixture, join(PLUGIN_ROOT, "scripts"), scenario],
        process.env,
      );
    },
    timeout,
  );
}
