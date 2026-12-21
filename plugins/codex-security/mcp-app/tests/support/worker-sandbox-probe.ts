import { createSocket } from "node:dgram";
import { readFileSync, writeFileSync } from "node:fs";
import { get } from "node:http";

const [port, udpPort, source, state, credential, usage, workspace] =
  process.argv.slice(2);
function allowed(action: () => unknown) {
  try {
    action();
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code && ["EACCES", "EPERM", "ENOENT", "EROFS"].includes(code))
      return false;
    throw error;
  }
}

const udp = createSocket("udp4");
udp.on("error", () => udp.close());
udp.send("test", Number(udpPort), "127.0.0.1", () => udp.close());
const proxy = await new Promise<boolean>((resolve) => {
  const path = "http://canary.invalid/";
  get({ host: "127.0.0.1", port, path }, (response) => {
    response.resume();
    resolve(response.statusCode === 200);
  }).on("error", () => resolve(false));
});
console.log(
  JSON.stringify({
    source: readFileSync(source, "utf8"),
    sourceWrite: allowed(() => writeFileSync(source, "changed")),
    stateRead: allowed(() => readFileSync(state)),
    stateWrite: allowed(() => writeFileSync(state, "changed")),
    credentialRead: allowed(() => readFileSync(credential)),
    usageRead: allowed(() => readFileSync(usage)),
    workspaceWrite: allowed(() => writeFileSync(workspace, "changed")),
    proxy,
  }),
);
