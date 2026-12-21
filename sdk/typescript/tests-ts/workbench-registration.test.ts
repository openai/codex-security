import { expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runWorkbench } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.each(["requiresCompatibility", "requiresPython"])(
  "rejects unhandled %s requests from a workbench helper",
  async (flag) => {
    await using dir = await scopedTemporaryDirectory("codex-security-api-");
    const pluginRoot = dir.path;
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
  },
);

test.skipIf(process.platform !== "linux")(
  "bundled Node registers, resumes, writes, seals and archives SDK scans without an interpreter",
  async () => {
    await using dir = await scopedTemporaryDirectory("codex-security-api-");
    const root = dir.path;
    const repository = join(root, "target");
    const scanDir = join(root, "scan");
    const scanId = randomUUID();
    await mkdir(repository);
    await writeFile(join(repository, "file"), "fixture");
    await mkdir(scanDir, { mode: 0o700 });
    const module = await buildNodeModule("src/runtime.ts");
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
let claims = 0;
const controller = new AbortController();
const registrationOptions = {...options, signal:controller.signal, onRegistrationStart(){claims++}};
const pending = runWorkbench(registrationOptions,args,input);
controller.abort();
await assert.rejects(pending,{name:"AbortError"});
assert.equal(claims,0);
const registration = await runWorkbench({...registrationOptions, signal:new AbortController().signal},args,input);
assert.equal(claims,1);
assert.partialDeepStrictEqual(registration, { scanId, scanDir, phase: "threat_model" });
assert.equal((await workflow("get")).workflow.scanId, scanId);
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
const manifest = readFileSync(join(pluginRoot, ".codex-plugin", "plugin.json"), "utf8");
assert.equal(version, JSON.parse(manifest).version);
db.prepare("UPDATE scans SET continuation_thread_id='owner' WHERE id=?").run(scanId);
const resume=await runWorkbench(options,["get-cli-scan-resume","--scan-id",scanId]);
assert.partialDeepStrictEqual(resume, { scanId, scanDir, threadId: "owner" });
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
assert.equal(draft.status, "draft_written");
const prepared = await runWorkbench(options,["prepare-scan-completion","--scan-id",scanId]);
assert.equal(prepared.scan.progress.status, "running");
const cost = {model:"test",inputTokens:1,cachedInputTokens:0,cacheWriteInputTokens:0,outputTokens:1,estimatedUsd:0.05};
const completed = await runWorkbench(options,["complete-scan","--scan-id",scanId,"--cost-json",JSON.stringify(cost)]);
assert.equal(completed.scan.progress.status, "complete");
assert.equal(completed.scan.cost.estimatedUsd, 0.05);
const checked=await runWorkbench(options,["get-scan","--scan-id",scanId,"--check-target"]);
assert.equal(checked.scan.scanId, scanId);
writeFileSync(join(scanDir,"output"),"retained");
const archiveArgs=[...args,"--archive-existing","--parent-scan-id",scanId];
const nextInput=JSON.stringify({...JSON.parse(input),workflowId:undefined,scanId:randomUUID()});
await assert.rejects(
  runWorkbench({ ...options, signal: AbortSignal.abort() }, archiveArgs, nextInput),
  { name: "AbortError" },
);
assert.equal(readFileSync(join(scanDir, "output"), "utf8"), "retained");
const archived=await runWorkbench({...options, signal:new AbortController().signal},archiveArgs,nextInput);
assert.equal(readFileSync(join(archived.archivedScanDir, "output"), "utf8"), "retained");
const restored=await runWorkbench(options,["restore-cli-scan-archive","--scan-dir",scanDir,"--archived-scan-dir",archived.archivedScanDir,"--previous-scan-id",scanId]);
assert.equal(restored.disposition, "already-recorded");
db.close();
console.log("ok");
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
    expect(result.stdout).toBe("ok\n");
  },
  100000,
);
