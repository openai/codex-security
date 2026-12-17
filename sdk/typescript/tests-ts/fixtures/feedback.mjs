import { createInterface } from "node:readline";
import { readFile, stat, writeFile } from "node:fs/promises";
import { send } from "./app-server-messages.mjs";

const requests = [];
process.stderr.write(process.env.FEEDBACK_STDERR);
for await (const line of createInterface({ input: process.stdin })) {
  const request = JSON.parse(line);
  requests.push(request);
  if (request.method === "initialize") {
    // Ignore unsolicited replies before the upload is in flight.
    send({ id: 2, result: { threadId: "unsolicited" } });
    send({ id: request.id, result: {} });
  } else if (request.method === "feedback/upload") {
    const attachments = await Promise.all(
      request.params.extraLogFiles.map(async (path) => ({
        path,
        mode: (await stat(path)).mode & 0o777,
        logs: JSON.parse(await readFile(path, "utf8")),
      })),
    );
    await writeFile(
      process.env.FEEDBACK_REQUEST_FILE,
      JSON.stringify({ requests, attachments }),
    );
    // A server request can reuse an outstanding client request's ID.
    send({ method: "uploading", id: request.id, params: {} });
    send({ id: 1, error: { message: "stale initialize reply" } });
    if (process.env.FEEDBACK_REPLY === "exit") process.exit(1);
    if (process.env.FEEDBACK_REPLY) console.log(process.env.FEEDBACK_REPLY);
  }
}
