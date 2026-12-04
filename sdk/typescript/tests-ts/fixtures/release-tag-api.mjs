import childProcess from "node:child_process";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const responses = JSON.parse(process.env.MOCK_TAG_RESPONSES);
childProcess.spawnSync = (program, args, options) => {
  const request = [program, ...args].join(" ");
  if (process.env.MOCK_GH_LOG)
    appendFileSync(process.env.MOCK_GH_LOG, request + "\n");
  if (!Object.hasOwn(responses, request))
    throw new Error(`Unexpected command: ${request}`);
  const reply = responses[request];
  if (options.stdio[2] === "inherit" && reply.stderr) {
    process.stderr.write(reply.stderr);
    return { ...reply, stderr: null };
  }
  return reply;
};
syncBuiltinESMExports();
