import { buffer } from "node:stream/consumers";
import { fromBufferPromise, type Entry } from "yauzl";

export async function openBundle(bytes: Buffer) {
  const file = await fromBufferPromise(bytes);
  const members: Entry[] = [];
  const index = new Map<string, Entry>();
  for await (const member of file.eachEntry()) {
    members.push(member);
    index.set(member.fileName, member);
  }
  return {
    members,
    async read(key: Entry | string) {
      const entry = typeof key === "string" ? index.get(key)! : key;
      return buffer(await file.openReadStreamPromise(entry));
    },
  };
}
export type Bundle = Awaited<ReturnType<typeof openBundle>>;
