import { isAscii } from "node:buffer";
import { openBundle } from "./archive.mts";
import { messages } from "./catalog.mts";

const envelope = Buffer.from(
  "From: relay@example.invalid\r\n" +
    "To: archive@example.invalid\r\n" +
    "Content-Type: text/plain; charset=us-ascii",
);

export async function submit(upload: Buffer, jobs: Buffer[]) {
  const archive = await openBundle(upload);
  for await (const raw of messages(archive)) {
    const separator = raw.indexOf("\r\n\r\n");
    const headers = raw.subarray(0, separator);
    if (
      separator < 0 ||
      !headers.equals(envelope) ||
      !isAscii(raw.subarray(separator + 4))
    )
      throw Error("expected an archive notification");
  }
  jobs.push(upload);
}
