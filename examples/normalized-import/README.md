# Import Trivy and Guardian findings offline

This example imports a saved Trivy report and a recorded Guardian tool response
without vendor credentials. Build the SDK and plugin first, then run the commands
from the repository root. Set `TMPDIR` to a directory outside any Git worktree.

```sh
demo=$(mktemp -d "${TMPDIR:-/tmp}/stored-findings.XXXXXXXX")
git init -q "$demo/checkout"
git -C "$demo/checkout" remote add origin https://github.com/example/project
export CODEX_SECURITY_STATE_DIR="$demo/state" DEMO_REPOSITORY="$demo/checkout"
cd sdk/typescript

node bin/codex-security.mjs publish findings ../../examples/normalized-import/trivy-report.json \
  --to local --repository "$DEMO_REPOSITORY" --provider trivy \
  --source-key example/project/main --trivy-scan-root . --yes --format json

node --input-type=module <<'JS'
import { readFile } from "node:fs/promises";
import {
  collectSelectedSemgrepGuardianFindings, normalizeSemgrepFindings,
  listLocalExternalImports, prepareNormalizedLocalImport,
} from "@openai/codex-security";

const repository = process.env.DEMO_REPOSITORY;
const json = async name => JSON.parse(await readFile("../../examples/normalized-import/" + name, "utf8"));
const selected = await json("guardian-selection.json");
const capture = await collectSelectedSemgrepGuardianFindings(selected, {
  callTool: () => json("guardian-response.json"),
});
const local = await prepareNormalizedLocalImport(
  normalizeSemgrepFindings(capture, {}, "local"),
  { repository, provider: "semgrep", sourceKey: selected.sourceKey },
);
console.log(local.preview);
await local.import();
console.table(await listLocalExternalImports({ repository }));
JS
```

The import history should contain two entries. The Guardian request selects
string ID `9007199254740993` from a response with two findings. For a live MCP
connection, supply the collector's `callTool` implementation instead of the
recorded response.

Open the same checkout in Codex with the same workbench state and ask:
“Preview the high-severity findings from these two imports for publication to my
Cloud repository.” Codex shows the stored source groups and exclusions for
review. See the [workbench walkthrough](../../docs/scanner-imports/workbench.md)
or [SDK import guide](../../sdk/typescript/docs/sdk.md#import-external-findings).
