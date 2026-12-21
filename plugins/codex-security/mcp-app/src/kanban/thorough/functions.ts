import { parse, type ParserPlugin } from "@babel/parser";
import { execFile } from "node:child_process";
import { extname, join } from "node:path";
import type { TrustedExecutable } from "../../trusted-executable.ts";
import type { Entry } from "./contracts.ts";

const js = new Set([
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
]);
const callable = new Set([
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
  "ObjectMethod",
  "ClassMethod",
  "ClassPrivateMethod",
]);
// A legal 8 MiB JS file can contain millions of AST nodes (one per
// semicolon), exhausting the MCP host heap. Preserve file-level review.
const astBytes = 256 * 1024;
const newlineCount = (s: string) => {
  let n = 0;
  for (const c of s) if (c === "\n") n++;
  return n;
};
export function parseFunctions(entry: Entry, text: string) {
  const ext = extname(entry.path).toLowerCase();
  if (!text) return;
  if (ext === ".json") {
    try {
      JSON.parse(text);
      return;
    } catch {
      /* Unknown syntax. */
    }
  }
  entry.unknownFunctions = "No function parser for this file.";
  if (
    entry.size > astBytes &&
    (js.has(ext) || ext === ".py" || ext === ".pyw")
  ) {
    entry.unknownFunctions = "Source exceeds the 256 KiB AST budget.";
    return;
  }
  if (!js.has(ext)) return;
  try {
    const plugins: ParserPlugin[] = ["decorators-legacy"];
    if (ext.includes("t"))
      plugins.push([
        "typescript",
        { dts: /\.d\.(?:ts|mts|cts)$/iu.test(entry.path) },
      ]);
    if (![".ts", ".mts", ".cts"].includes(ext)) plugins.push("jsx");
    const ast = parse(text, {
      sourceType: "unambiguous",
      plugins,
      attachComment: false,
    });
    // Use blob byte offsets for identity, including anonymous functions and
    // multiple lambdas on one line. Use Git/LF lines for all source citations.
    const nodes: { start: number; end: number; name: string }[] = [];
    const stack: unknown[] = [ast.program];
    while (stack.length) {
      const node = stack.pop() as {
        type?: string;
        start: number;
        end: number;
        id?: { name?: string };
        key?: { name?: string };
      } | null;
      if (!node?.type) continue;
      if (callable.has(node.type))
        nodes.push({
          start: node.start,
          end: node.end,
          name: node.id?.name ?? node.key?.name ?? node.type,
        });
      for (const v of Object.values(node)) {
        if (Array.isArray(v)) for (const child of v) stack.push(child);
        else if (v && typeof v === "object") stack.push(v);
      }
    }
    const offsets = new Map<number, { byte: number; line: number }>();
    let prev = 0,
      byte = 0,
      line = 1;
    for (const i of nodes
      .flatMap((n) => [n.start, n.end])
      .sort((a, b) => a - b)) {
      const part = text.slice(prev, i);
      byte += Buffer.byteLength(part);
      line += newlineCount(part);
      offsets.set(i, { byte, line });
      prev = i;
    }
    entry.functions = nodes
      .sort((a, b) => a.start - b.start)
      .map((n) => {
        const p = offsets.get(n.start)!,
          q = offsets.get(n.end)!;
        return {
          id: p.byte + ":" + q.byte,
          name: n.name,
          start: p.line,
          end: q.line,
        };
      });
    delete entry.unknownFunctions;
  } catch {
    entry.unknownFunctions =
      "ECMAScript parser could not establish a complete syntax tree.";
  }
}

// Optional host Python. Isolated mode, no site/user packages, no imports from
// the snapshot, no evaluation or execution of repository Python.
const python = String.raw`
import ast, io, json, sys, tokenize
results = []
for path in json.load(sys.stdin.buffer):
    try:
        with open(path, 'rb') as f:
            data = f.read()
        if b'\r' in data.replace(b'\r\n', b''):
            raise ValueError("non-LF line numbers")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        if encoding.lower() not in ("utf-8", "utf-8-sig", "ascii"):
            raise ValueError("unsupported encoding")
        tree = ast.parse(data.decode("utf-8-sig"))
        lines = [0]
        for line in data.split(b'\n'):
            lines.append(lines[-1] + len(line) + 1)
        if data.startswith(b'\xef\xbb\xbf'):
            lines[0] += 3
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                start = lines[node.lineno - 1] + node.col_offset
                end = lines[node.end_lineno - 1] + node.end_col_offset
                functions.append(dict(id="%s:%s"%(start,end), name=getattr(node,"name","lambda"), start=node.lineno, end=node.end_lineno))
        results.append(functions)
    except (SyntaxError, ValueError, LookupError, OverflowError, RecursionError):
        results.append(None)
print(json.dumps(results))
`;

export async function parsePython(
  root: string,
  resolvePython: () => Promise<TrustedExecutable | null>,
  entries: Entry[],
  signal?: AbortSignal,
) {
  const files = entries.filter(
    (e) =>
      !e.unsupported &&
      e.size <= astBytes &&
      e.lines &&
      /\.pyw?$/i.test(e.path),
  );
  if (!files.length) return;
  const tool = await resolvePython();
  for (const e of files)
    e.unknownFunctions = "Python AST parser unavailable or syntax unsupported.";
  if (!tool) return;
  for (let i = 0; i < files.length; i += 256) {
    signal?.throwIfAborted();
    const batch = files.slice(i, i + 256);
    const raw = await new Promise<string | null>((resolve) => {
      const child = execFile(
        tool.executable,
        ["-I", "-S", "-X", "utf8", "-c", python],
        {
          cwd: root,
          env: tool.environment,
          signal,
          maxBuffer: Infinity,
          windowsHide: true,
        },
        (err, out) => resolve(err ? null : out),
      );
      child.stdin?.on("error", () => {}); // Early child exit is reported by execFile.
      child.stdin?.end(
        JSON.stringify(batch.map((e) => join(root, "source", e.path))),
      );
    });
    signal?.throwIfAborted();
    if (!raw) continue;
    const result = JSON.parse(raw) as (Entry["functions"] | null)[];
    batch.forEach((e, j) => {
      if (result[j]) {
        e.functions = result[j];
        delete e.unknownFunctions;
      }
    });
  }
}
