import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";

/**
 * @param {string} executable
 * @param {string[]} args
 * @param {object} run
 * @param {(message: any, send: (frame:object)=>void)=>unknown} respond
 * @param {{env?:NodeJS.ProcessEnv,cwd?:string}} options
 */
export async function runHostCli(executable, args, run, respond, options = {}) {
  const child = spawn(executable, args, { ...options, stdio: "pipe" });
  const closed = once(child, "close");
  const lines = createInterface({ input: child.stdout });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => {
    stderr += chunk;
  });
  child.stdin.on("error", () => {});
  const send = (frame) =>
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...frame }) + "\n");
  const messages = [];
  try {
    send(run);
    for await (const line of lines) {
      const message = JSON.parse(line);
      messages.push(message);
      await respond(message, send);
    }
    const [code] = await closed;
    return { messages, code, stderr };
  } finally {
    lines.close();
    child.stdin.end();
    if (child.exitCode === null) child.kill();
    await closed;
  }
}
