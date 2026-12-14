import { once } from "node:events";
import { Writable } from "node:stream";
import { runHostProtocol } from "../../src/host-protocol.js";

const output = new Writable({
  autoDestroy: false,
  write(_chunk, _encoding, callback) {
    callback();
  },
});
if (process.argv[2] === "already-closed") {
  const closed = once(output, "close");
  output.destroy();
  await closed;
}
const code = await runHostProtocol(process.stdin, output, {
  label: "Scan",
  requestMethod: "execution.run",
  async run(_params, _execute, signal) {
    const stopped = once(signal, "abort");
    output.end();
    await stopped;
    return { status: "incomplete" };
  },
});
process.exit(code);
