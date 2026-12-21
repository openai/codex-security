import { createHash } from "node:crypto";

function matches(hash: string, type: string, bytes: Buffer) {
  return (
    createHash(hash.length === 40 ? "sha1" : "sha256")
      .update(type + " " + bytes.length + "\0")
      .update(bytes)
      .digest("hex") === hash
  );
}

export function rootTree(commit: string, body: Buffer) {
  const line = body.toString("latin1", 0, body.indexOf(10));
  if (
    !matches(commit, "commit", body) ||
    !/^tree [0-9a-f]+$/.test(line) ||
    line.length !== commit.length + 5
  )
    throw Error("Commit content does not match " + commit);
  return line.slice(5);
}

// ls-tree -r -t emits each subtree before its children. Reconstruct each
// tree's raw bytes to check its ID, even if the object store is corrupt.
// Yield only leaf entries. Consume to exhaustion before using the result.
export function* leaves(bytes: Buffer, tree: string) {
  type Frame = { hash: string; prefix: Buffer; parts: Buffer[] };
  const stack: Frame[] = [{ hash: tree, prefix: Buffer.alloc(0), parts: [] }];
  function close() {
    const { hash, parts } = stack.pop()!;
    if (!matches(hash, "tree", Buffer.concat(parts)))
      throw Error("Tree content does not match " + hash);
  }
  for (let pos = 0; pos < bytes.length;) {
    const end = bytes.indexOf(0, pos),
      tab = bytes.indexOf(9, pos);
    if (tab < pos || end < tab) throw Error("Malformed Git tree listing.");
    const [mode, kind, hash] = bytes.toString("ascii", pos, tab).split(" ");
    if (!hash || hash.length !== tree.length || !/^[0-9a-f]+$/.test(hash))
      throw Error("Malformed Git tree entry.");
    const raw = bytes.subarray(tab + 1, end),
      slash = raw.lastIndexOf(47) + 1,
      prefix = raw.subarray(0, slash);
    pos = end + 1;
    while (stack.length && !prefix.equals(stack.at(-1)!.prefix)) close();
    if (!stack.length) throw Error("Missing parent tree.");
    stack
      .at(-1)!
      .parts.push(
        Buffer.from(mode.replace(/^0+/, "") + " "),
        raw.subarray(slash),
        bytes.subarray(end, end + 1),
        Buffer.from(hash, "hex"),
      );
    if (kind === "tree")
      stack.push({
        hash,
        prefix: Buffer.concat([raw, Buffer.from("/")]),
        parts: [],
      });
    else yield { mode, kind, hash, raw };
  }
  while (stack.length) close();
}
