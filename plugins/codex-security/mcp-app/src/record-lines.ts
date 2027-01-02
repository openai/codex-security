/** Byte-exact LF records, including their delimiter or the uncommitted suffix. */
export async function* rawLines(chunks: AsyncIterable<Buffer>) {
  const pending: Buffer[] = [];
  for await (const chunk of chunks) {
    let start = 0;
    while (start < chunk.length) {
      const end = chunk.indexOf(10, start);
      if (end === -1) {
        pending.push(chunk.subarray(start));
        break;
      }
      const piece: Buffer = chunk.subarray(start, end + 1);
      start = end + 1;
      if (!pending.length) yield piece;
      else {
        pending.push(piece);
        yield Buffer.concat(pending);
        pending.length = 0;
      }
    }
  }
  if (pending.length) yield Buffer.concat(pending);
}
