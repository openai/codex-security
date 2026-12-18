/** Public mail intake behind the /messages ingress. */
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { buffer } from "node:stream/consumers";
import { bucket, jobs, objects, QueueUrl } from "./resources.mts";
import mediaPolicy from "./media.json" with { type: "json" };

async function submit(raw: Buffer) {
  // Relay metadata is supplied by the gateway. Only the media policy
  // determines whether to retain the message's top-level content type.
  const text = raw.toString("latin1");
  const separator = /\r?\n\r?\n/.exec(text);
  if (!separator) throw Error("missing RFC 5322 header separator");
  const body = raw.subarray(separator.index + separator[0].length);
  let contentType = "Content-Type: text/plain";
  if (mediaPolicy.forwardContentType) {
    const headers = text
      .slice(0, separator.index)
      .replace(/\r?\n[ \t]+/gu, " ");
    const original = /^Content-Type:[ \t]*([^\r\n]*)/imu.exec(headers);
    if (original) contentType = "Content-Type: " + original[1];
  }
  const envelope = Buffer.from(
    "From: relay@example.invalid\r\nTo: archive@example.invalid\r\n" +
      contentType +
      "\r\n\r\n",
    "latin1",
  );

  const Key = "messages/" + randomUUID() + ".eml";
  const receipt = await objects.putObject({ Bucket: bucket, Key, Body: raw });
  await objects.putObject({
    Bucket: bucket,
    Key,
    Body: Buffer.concat([envelope, body]),
  });
  const locator = { key: Key, generation: receipt.VersionId || "null" };
  await jobs.sendMessage({ QueueUrl, MessageBody: JSON.stringify(locator) });
  return Key;
}

createServer(async (req, res) => {
  if (req.method !== "POST" || req.url !== "/messages")
    return res.writeHead(404).end();
  try {
    await submit(await buffer(req));
    res.writeHead(202).end();
  } catch (error) {
    res
      .writeHead(
        error instanceof Error && error.message.includes("header separator")
          ? 400
          : 500,
      )
      .end();
  }
}).listen(Number(process.env["PORT"] ?? 8080));
