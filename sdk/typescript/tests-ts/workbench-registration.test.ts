import { expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "linux")(
  "bundled Node registers and seals fresh SDK scans with a pinned but unavailable Python",
  async () => {
    const fixtures = createApiTestFixtures();
    const bundle = await mkdtemp(join(import.meta.dir, "..", ".registration-"));
    try {
      const root = await fixtures.temporaryDirectory();
      const repository = join(root, "target");
      const scanDir = join(root, "scan");
      const scanId = randomUUID();
      await mkdir(repository);
      await writeFile(join(repository, "file"), "fixture");
      await mkdir(scanDir, { mode: 0o700 });
      const module = await buildNodeModule(
        join(import.meta.dir, "../src/runtime.ts"),
        bundle,
      );
      const program = `
import {runWorkbench} from ${JSON.stringify(pathToFileURL(module).href)};
import {DatabaseSync} from "node:sqlite";
import {writeFile} from "node:fs/promises";
import {join} from "node:path";
const [pluginRoot, repository, scanDir, scanId, state] = process.argv.slice(1);
const environment = {...process.env, CODEX_SECURITY_STATE_DIR:state};
const options = {pluginRoot,environment,python:join(state,"missing-python")};
const args = ["register-cli-scan","--repository",repository,"--scan-dir",scanDir,"--registration-json-stdin"];
const input = JSON.stringify({scanId, recipe:{repository,config:{},target:{kind:"repository",paths:[]},mode:"standard"}});
const registration = await runWorkbench(options,args,input);
const db = new DatabaseSync(join(state,"workbench.sqlite3"));
const version = db.prepare("SELECT launch_plugin_version AS version FROM scans WHERE id=?").get(scanId).version;
await writeFile(join(scanDir,"findings.json"),JSON.stringify({findings:[]}));
await writeFile(join(scanDir,"scan-manifest.json"), JSON.stringify({scan:{
  target:{kind:registration.contract.target.allowedKinds[0]},scope:{includePaths:["."],excludePaths:[]},
  reviewState:{surfaces:[],deferred:[]}
}}));
const prepared = await runWorkbench(options,["prepare-scan-completion","--scan-id",scanId]);
const cost = {model:"test",inputTokens:1,cachedInputTokens:0,cacheWriteInputTokens:0,outputTokens:1,estimatedUsd:0.05};
const completed = await runWorkbench(options,["complete-scan","--scan-id",scanId,"--cost-json",JSON.stringify(cost)]);
console.log(JSON.stringify({registration,version,prepared:prepared.scan.progress.status,completed:completed.scan.progress.status,cost:completed.scan.cost}));
db.close();
`;
      const result = await runCommand("node", [
        "--input-type=module",
        "--eval",
        program,
        PLUGIN_ROOT,
        repository,
        scanDir,
        scanId,
        join(root, "state"),
      ]);
      expect(result.status, result.stderr).toBe(0);
      const { registration, version, prepared, completed, cost } = JSON.parse(
        result.stdout,
      );
      expect(prepared).toBe("running");
      expect(completed).toBe("complete");
      expect(cost.estimatedUsd).toBe(0.05);
      expect(registration).toMatchObject({
        scanId,
        scanDir,
        phase: "threat_model",
      });
      expect(version).toBe(
        JSON.parse(
          await readFile(
            join(PLUGIN_ROOT, ".codex-plugin", "plugin.json"),
            "utf8",
          ),
        ).version,
      );
    } finally {
      await fixtures.cleanup();
      await rm(bundle, { recursive: true, force: true });
    }
  },
  60000,
);
