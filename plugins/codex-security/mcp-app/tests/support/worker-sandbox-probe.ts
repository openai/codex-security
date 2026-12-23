import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import { get, request } from "node:http";

const [id, port, udpPort, proxy, source, state, credential, usage, workspace] =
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

const response = once(get({ host, port }), "response");
if (control) {
  const [reply] = await response;
  assert.equal(reply.statusCode, 200);
  reply.resume();
} else await assert.rejects(response, { code: blocked });

// Try the proxy explicitly even if Codex filters proxy environment variables.
const tunnel = request(proxy, {
  agent: false,
  method: "CONNECT",
  path: "canary.invalid:443",
});
if (!control)
  tunnel.once("socket", (socket) =>
    socket.once("connect", () => assert.fail("worker connected to the proxy")),
  );
const connected = once(tunnel, "connect");
tunnel.end();
if (control) {
  const [reply, socket] = await connected;
  socket.destroy();
  assert.equal(reply.statusCode, 200);
} else await assert.rejects(connected, { code: blocked });
process.stdout.write(readFileSync(source));
