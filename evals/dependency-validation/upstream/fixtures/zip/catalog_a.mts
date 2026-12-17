import type { Bundle } from "./archive.mts";

export async function* messages(archive: Bundle) {
  for (const member of archive.members) {
    if (!member.fileName.endsWith(".eml"))
      throw Error("expected a mail bundle");
    yield archive.read(member.fileName);
  }
}
