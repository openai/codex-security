import { expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runWorkbench } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

test.each(["requiresCompatibility", "requiresPython"])(
  "rejects unhandled %s requests from a workbench helper",
  async (flag) => {
    const fixtures = createApiTestFixtures();
    try {
      const pluginRoot = await fixtures.temporaryDirectory();
      const directory = join(pluginRoot, "mcp");
      await mkdir(directory);
      await writeFile(
        join(directory, "helpers.mjs"),
        "console.log(JSON.stringify({" + flag + ":true}));",
      );
      await expect(
        runWorkbench(
          {
            pluginRoot,
            environment: {
              CODEX_SECURITY_STATE_DIR: join(pluginRoot, "state"),
            },
          },
          ["finding-workflow"],
          JSON.stringify({ action: "begin" }),
        ),
      ).rejects.toThrow("does not support this operation");
    } finally {
      await fixtures.cleanup();
    }
  },
);

test.skipIf(process.platform !== "linux")(
  "bundled Node registers, resumes, writes, seals and archives SDK scans without an interpreter",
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
import assert from "node:assert/strict";
import {mkdir,writeFile} from "node:fs/promises";
import {writeFileSync,readFileSync} from "node:fs";
import {randomUUID} from "node:crypto";
import {join} from "node:path";
const [pluginRoot, repository, scanDir, scanId, state] = process.argv.slice(1);
const environment = {...process.env, CODEX_SECURITY_STATE_DIR:state};
const options = {pluginRoot,environment};
const args = ["register-cli-scan","--repository",repository,"--scan-dir",scanDir,"--registration-json-stdin"];
const workflowId="registration";
const workflow=action=>runWorkbench(options,["finding-workflow"],JSON.stringify({id:workflowId,action,stage:"scan"}));
await workflow("begin");
const input = JSON.stringify({scanId, workflowId, recipe:{repository,providerProfile:{name:"saved-profile"},config:{},target:{kind:"repository",paths:[]},mode:"standard"}});
const registration = await runWorkbench(options,args,input);
if ((await workflow("get")).workflow.scanId!==scanId) throw Error("Missing workflow registration");
// Cleanup must retain a profile referenced by an existing registration.
const {scans} = await runWorkbench(options,["list-scans","--scan-root",scanDir]);
assert.equal(scans[0].scanId,scanId);
const {recipe} = await runWorkbench(options,["get-scan-recipe","--scan-id",scans[0].scanId]);
assert.equal(recipe.providerProfile.name,"saved-profile");
const selected=await runWorkbench(options,["finding-workflow"],JSON.stringify({id:workflowId,action:"get"}));
assert.equal(selected.workflow.scanId,scanId);
await assert.rejects(runWorkbench(options,["get-deep-scan","--scan-id",scanId,"--thread-id","foreign"]), /owning Codex thread/);
const db = new DatabaseSync(join(state,"workbench.sqlite3"));
const version = db.prepare("SELECT launch_plugin_version AS version FROM scans WHERE id=?").get(scanId).version;
db.prepare("UPDATE scans SET continuation_thread_id='owner' WHERE id=?").run(scanId);
const resume=await runWorkbench(options,["get-cli-scan-resume","--scan-id",scanId]);
const stage = join(scanDir,"drafts");
await mkdir(stage, {recursive:true});
const draftPath = join(stage,"abc.json"), checkpointPath = join(stage,"def.checkpoint.json");
const reviewState = {surfaces:[],explicitExclusions:[],deferred:[]};
await writeFile(checkpointPath,JSON.stringify({scanId,complete:true,findings:[],reviewState}));
await writeFile(draftPath,JSON.stringify({
  manifest:{scan:{target:{kind:registration.contract.target.allowedKinds[0]},scope:{includePaths:["."],excludePaths:[]}}},
  findings:{findings:[]},reviewState:{...reviewState,inventoryStrategy:"repository"}
}));
const draft = await runWorkbench(options,["write-scan-draft","--scan-id",scanId,"--draft-path",draftPath,"--checkpoint-path",checkpointPath]);
if (draft.status !== "draft_written") throw new Error("Checkpoint publication failed.");
const prepared = await runWorkbench(options,["prepare-scan-completion","--scan-id",scanId]);
const cost = {model:"test",inputTokens:1,cachedInputTokens:0,cacheWriteInputTokens:0,outputTokens:1,estimatedUsd:0.05};
const completed = await runWorkbench(options,["complete-scan","--scan-id",scanId,"--cost-json",JSON.stringify(cost)]);
const checked=await runWorkbench(options,["get-scan","--scan-id",scanId,"--check-target"]);
if (checked.scan.scanId!==scanId)throw new Error("checked another target");
writeFileSync(join(scanDir,"output"),"retained");
const archiveArgs=[...args,"--archive-existing","--parent-scan-id",scanId];
const nextInput=JSON.stringify({...JSON.parse(input),workflowId:undefined,scanId:randomUUID()});
try {
  await runWorkbench({...options,signal:AbortSignal.abort()},archiveArgs,nextInput);
  throw new Error("cancellation was ignored");
} catch (error) {
  if (error.name !== "AbortError") throw error;
}
if(readFileSync(join(scanDir,"output"),"utf8")!=="retained")throw new Error("output changed");
const archived=await runWorkbench({...options, signal:new AbortController().signal},archiveArgs,nextInput);
const retained=readFileSync(join(archived.archivedScanDir,"output"),"utf8");
const restored=await runWorkbench(options,["restore-cli-scan-archive","--scan-dir",scanDir,"--archived-scan-dir",archived.archivedScanDir,"--previous-scan-id",scanId]);
console.log(JSON.stringify({registration,version,resume,retained,restored,prepared:prepared.scan.progress.status,completed:completed.scan.progress.status,cost:completed.scan.cost}));
db.close();
`;
      const result = await runCommand(
        "node",
        [
          "--input-type=module",
          "--eval",
          program,
          PLUGIN_ROOT,
          repository,
          scanDir,
          scanId,
          join(root, "state"),
        ],
        { timeout: 90000 },
      );
      expect(result.status, result.stderr).toBe(0);
      const {
        registration,
        version,
        prepared,
        completed,
        cost,
        resume,
        retained,
        restored,
      } = JSON.parse(result.stdout);
      expect(prepared).toBe("running");
      expect(completed).toBe("complete");
      expect(cost.estimatedUsd).toBe(0.05);
      expect(resume).toMatchObject({ scanId, scanDir, threadId: "owner" });
      expect(retained).toBe("retained");
      expect(restored.disposition).toBe("already-recorded");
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
  100000,
);
