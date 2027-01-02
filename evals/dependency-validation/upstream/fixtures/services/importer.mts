/** Imports archived mail into the message index. Runs in the worker image. */
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { bucket, jobs, objects, QueueUrl } from "./resources.mts";

type Locator = { key: string; generation: string };

function archivedVersion(locator: Locator) {
  return objects.getObject({
    Bucket: bucket,
    Key: locator.key,
    VersionId: locator.generation,
  });
}

export async function consume(openObject: typeof archivedVersion) {
  for (;;) {
    const batch = await jobs.receiveMessage({ QueueUrl, WaitTimeSeconds: 20 });
    for (const message of batch.Messages ?? []) {
      const obj = await openObject(JSON.parse(message.Body!));
      execFileSync(
        process.execPath,
        [join(import.meta.dirname, "index-mail.cjs")],
        {
          input: await obj.Body!.transformToByteArray(),
          stdio: ["pipe", "inherit", "inherit"],
        },
      );
      await jobs.deleteMessage({
        QueueUrl,
        ReceiptHandle: message.ReceiptHandle,
      });
    }
  }
}

if (import.meta.main ?? import.meta.filename === process.argv[1])
  await consume(archivedVersion);
