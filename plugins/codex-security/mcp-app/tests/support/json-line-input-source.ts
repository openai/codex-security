export function jsonLineInputSource(body: string) {
  return `process.getBuiltinModule("node:readline").createInterface({
    input: process.stdin, crlfDelay: Infinity,
  }).on("line", (line) => {
    if (!line.trim()) return;
    const message = JSON.parse(line);
${body}
  });`;
}
