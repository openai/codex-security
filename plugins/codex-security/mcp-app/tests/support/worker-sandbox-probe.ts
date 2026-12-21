import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import { get } from "node:http";

const [id, port, udpPort, source, state, credential, usage, workspace] =
  process.argv.slice(2);
const control = id === "control";
const denied = { code: /^(EACCES|EPERM|ENOENT|EROFS)$/ };
for (const file of control ? [state, credential] : [state, credential, usage])
  assert.throws(() => readFileSync(file), denied, `read ${file}`);
for (const file of control ? [source, state] : [source, state, workspace])
  assert.throws(() => writeFileSync(file, id), denied, `write ${file}`);
if (control) {
  assert.equal(readFileSync(usage, "utf8"), "synthetic");
  writeFileSync(workspace, id);
}

const host = "127.0.0.1";
const blocked = /^(EACCES|EPERM|ENETUNREACH|ECONNREFUSED)$/;
const udp = createSocket("udp4");
function finishSend(error: NodeJS.ErrnoException | null) {
  udp.close();
  if (error && (control || !blocked.test(error.code ?? ""))) throw error;
}
udp.once("error", finishSend);
udp.send(id, Number(udpPort), host, finishSend);

const request = get({ host, port, path: "http://canary.invalid/" });
const response = once(request, "response");
if (control) {
  const [reply] = await response;
  assert.equal(reply.statusCode, 200);
  reply.resume();
} else await assert.rejects(response, { code: blocked });
process.stdout.write(readFileSync(source));
