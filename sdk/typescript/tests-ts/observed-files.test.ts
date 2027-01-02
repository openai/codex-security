import { describe, expect, test } from "bun:test";
import { createObservedFileCollector } from "../src/observed-files.js";

const scan = {
  targetPath: "/repo",
  startedAt: "2026-10-22T12:00:00Z",
  completedAt: "2026-10-22T12:10:00Z",
};
const during = "2026-10-22T12:01:00Z";
function event(
  payload: Record<string, unknown>,
  threadId = "parent",
  timestamp = during,
) {
  return { threadId, event: { type: "response_item", timestamp, payload } };
}
function cwd(threadId = "parent", directory = "/repo") {
  return {
    threadId,
    event: { type: "session_meta", payload: { id: threadId, cwd: directory } },
  };
}
function read(
  command: string,
  output = "export const value = 1;\n",
  options: {
    id?: string;
    thread?: string;
    timestamp?: string;
    workdir?: string;
    exitCode?: number;
    name?: "exec_command" | "shell_command";
  } = {},
) {
  const id = options.id ?? command;
  const name = options.name ?? "exec_command";
  const args = {
    [name === "exec_command" ? "cmd" : "command"]: command,
    ...(options.workdir === undefined ? {} : { workdir: options.workdir }),
  };
  return [
    event(
      {
        type: "function_call",
        call_id: id,
        name,
        arguments: JSON.stringify(args),
      },
      options.thread,
      options.timestamp,
    ),
    event(
      {
        type: "function_call_output",
        call_id: id,
        output:
          name === "shell_command"
            ? `Exit code: ${options.exitCode ?? 0}\nWall time: 0.1 seconds\nOutput:\n${output}`
            : `Chunk ID: fixture\nWall time: 0.1000 seconds\nProcess exited with code ${options.exitCode ?? 0}\nOutput:\n${output}`,
      },
      options.thread,
      options.timestamp,
    ),
  ];
}
function collect(
  source: Parameters<typeof createObservedFileCollector>[0],
  events: Record<string, unknown>[],
) {
  const collector = createObservedFileCollector(source);
  events.forEach(collector.observe);
  return collector.files();
}

function paths(events: Record<string, unknown>[]) {
  return collect(scan, [cwd(), ...events]).map(({ path }) => path);
}

describe("files observed in saved tool outputs", () => {
  test("deduplicates parent, worker and resumed reads and keeps supporting call identity", () => {
    expect(
      collect(scan, [
        cwd(),
        cwd("worker", "/repo/src"),
        ...read("cat src/a.ts", undefined, { id: "first" }),
        ...read("head -n 10 ./a.ts", undefined, {
          id: "first",
          thread: "worker",
        }),
        ...read("cat /repo/src/a.ts", undefined, { id: "resumed" }),
        ...read("cat b.ts", undefined, { id: "second", thread: "worker" }),
      ]),
    ).toEqual([
      { path: "src/a.ts", threadId: "parent", callId: "first" },
      { path: "src/b.ts", threadId: "worker", callId: "second" },
    ]);
  });
  test.each([
    "cat -- 'src/a file.ts'",
    "head -n 20 'src/a file.ts'",
    "tail -20 'src/a file.ts'",
    "nl -ba 'src/a file.ts'",
    "sed -n '1,20p' 'src/a file.ts'",
    "sed -n -e '1,20p' 'src/a file.ts'",
    "Get-Content -LiteralPath 'src/a file.ts' -TotalCount 20",
  ])("recognizes a single literal source read: %s", (command) => {
    expect(paths(read(command))).toEqual(["src/a file.ts"]);
  });
  test("uses retained search excerpts instead of the command's search scope", () => {
    expect(
      paths(
        read(
          "rg -n 'token' src",
          "src/a.ts:2:const token = 1;\nsrc/a.ts:9:token();\nsrc/b.ts:3:token();\n",
        ),
      ),
    ).toEqual(["src/a.ts", "src/b.ts"]);
    expect(
      paths(read("grep -H 'token' src/a.ts", "src/a.ts:const token = 1;\n")),
    ).toEqual(["src/a.ts"]);
  });
  test("requires an unambiguous filename in a search excerpt", () => {
    expect(
      paths([
        ...read("rg marker config.yml", "config.yml/path: marker\n"),
        ...read("grep marker config.yml", "config.yml/other: marker\n"),
        ...read("rg -n marker config.yml", "1:2:marker\n"),
        ...read("rg marker actual.yml # note", "service: marker\n"),
        ...read("rg -I marker .", "missing.ts: marker\n"),
        ...read("rg -nI marker .", "1:marker\n"),
        ...read("rg -C1 marker .", "actual.ts-2-context: marker\n"),
        ...read("grep -H marker src", "src/docs:guide.ts:marker\n"),
        ...read("rg marker src/", "src/valid.ts:marker\n"),
        ...read("rg -n marker src", "src/a\nother.ts:1:marker\n"),
        ...read("rg -n marker .", "./src/a\nroot.ts:1:marker\n"),
        ...read("rg -nH marker docs:guide.ts", "docs:guide.ts:1:marker\n"),
        ...read("rg -nH marker src", "src/a.ts:1:ambiguous:2:marker\n"),
      ]),
    ).toEqual(["src/valid.ts", "docs:guide.ts"]);
  });

  test("does not mistake an rg encoding argument for a search pattern", () => {
    expect(
      paths([
        ...read("rg -E utf-8 marker actual.yml", "service: marker\n"),
        ...read("rg -iE utf-8 marker actual.yml", "another: marker\n"),
        ...read("grep -EH marker actual.yml", "actual.yml:marker\n"),
      ]),
    ).toEqual(["actual.yml"]);
  });

  test("skips binary-match summaries and retains actual search excerpts", () => {
    expect(
      paths([
        ...read(
          "rg -H TOKEN src/data.bin src/code.ts",
          'src/data.bin: binary file matches (found "\\0" byte around offset 6)\nsrc/code.ts:TOKEN binary file matches the pattern\n',
        ),
        ...read(
          "grep -H TOKEN src/data.bin",
          "grep: src/data.bin: binary file matches\n",
        ),
        ...read(
          "grep -H TOKEN src/demo:data.bin",
          "Binary file src/demo:data.bin matches\n",
        ),
      ]),
    ).toEqual(["src/code.ts"]);
  });

  test("omits paths whose identity depends on directory links or shell parsing", () => {
    expect(
      paths([
        ...read("cat link/../outside.ts"),
        ...read("cat outside.ts", undefined, { workdir: "/repo/link/.." }),
        ...read("cat src/file\\name.ts"),
        ...read("cat src/known.ts"),
      ]),
    ).toEqual(["src/known.ts"]);
  });

  test("keeps file contents that mention token truncation", () => {
    expect(
      paths(
        read(
          "cat report.txt",
          "The fixture logs 12 tokens truncated per line.\n",
        ),
      ),
    ).toEqual(["report.txt"]);
  });

  test("excludes unresolved home expansion while retaining literal tilde paths", () => {
    expect(
      paths([
        ...read("cat ~/outside.ts"),
        ...read("cat ~other/outside.ts"),
        ...read("cat '~'/'literal.ts'"),
        ...read('cat "~/another.ts"'),
        ...read("cat src/~local.ts"),
      ]),
    ).toEqual(["~/literal.ts", "~/another.ts", "src/~local.ts"]);
  });
  test("excludes filenames, counts, scripts, compounds, failed reads and empty output", () => {
    expect(
      paths([
        ...read("rg --files", "src/a.ts\n"),
        ...read("rg -l token src", "src/a.ts\n"),
        ...read("rg -c token src", "src/a.ts:5\n"),
        ...read("grep -nc token src/a.ts", "src/a.ts:5\n"),
        ...read("rg token src/a.ts", "accidental-path: source text\n"),
        ...read("rg --heading token src", "src/a.ts\n1:token\n"),
        ...read("rg --json token src", '{"type":"match"}\n'),
        ...read("ls src", "a.ts\n"),
        ...read("python -c 'print(open(\"src/a.ts\").read())'"),
        ...read("cat src/a.ts src/b.ts"),
        ...read("cat src/*.ts"),
        ...read("cat src/a.ts; cat src/b.ts"),
        ...read("cat src/a.ts | head -10"),
        ...read("sed -n '1ihello' src/a.ts"),
        ...read("cat src/a.ts", "cat: src/a.ts: No such file or directory\n", {
          exitCode: 1,
        }),
        ...read("cat src/empty.ts", ""),
        ...read(
          "cat src/truncated.ts",
          "Warning: truncated output (original token count: 100)\n…100 tokens truncated…\n",
        ),
      ]),
    ).toEqual([]);
  });
  test("bounds calls and outputs to scan execution and pairs calls within each thread", () => {
    const crossed = read("cat crossed.ts", undefined, { id: "crossed" });
    crossed[0]!.event.timestamp = "2026-10-22T11:59:59Z";
    expect(
      paths([
        ...read("cat before.ts", undefined, {
          timestamp: "2026-10-22T11:59:00Z",
        }),
        ...read("cat after.ts", undefined, {
          timestamp: "2026-10-22T12:11:00Z",
        }),
        ...crossed,
        read("cat unknown.ts")[0]!,
        read("cat unknown.ts", undefined, { thread: "worker" })[1]!,
        ...read("cat during.ts"),
      ]),
    ).toEqual(["during.ts"]);
  });
  test("keeps only observations within sub-millisecond scan boundaries", () => {
    const boundary = (microseconds: string) =>
      `2026-10-22T12:00:00.${microseconds}Z`;
    const files = collect(
      {
        ...scan,
        startedAt: boundary("000002"),
        completedAt: boundary("000004"),
      },
      [
        cwd(),
        ...read("cat before.ts", undefined, {
          timestamp: boundary("000001"),
        }),
        ...read("cat start.ts", undefined, { timestamp: boundary("000002") }),
        ...read("cat end.ts", undefined, { timestamp: boundary("000004") }),
        ...read("cat after.ts", undefined, { timestamp: boundary("000005") }),
      ],
    );
    expect(files.map(({ path }) => path)).toEqual(["start.ts", "end.ts"]);
  });
  test("honors turn and command directories and excludes paths outside the repository", () => {
    expect(
      paths([
        {
          threadId: "parent",
          event: { type: "turn_context", payload: { cwd: "/repo/src" } },
        },
        ...read("cat local.ts"),
        ...read("cat selected.ts", undefined, { workdir: "/repo/test" }),
        ...read("cat ../../outside.ts"),
        ...read("cat /repo-other/outside.ts"),
      ]),
    ).toEqual(["src/local.ts", "test/selected.ts"]);
    expect(collect(scan, read("cat unknown-cwd.ts"))).toEqual([]);
  });
  test("normalizes and deduplicates Windows reads and filename-prefixed search results", () => {
    expect(
      collect({ ...scan, targetPath: "C:\\repo" }, [
        cwd("parent", "C:\\repo\\src"),
        ...read("Get-Content -Path '.\\a file.ts'"),
        ...read("Get-Content -Path 'c:\\REPO\\src\\A FILE.ts'"),
        ...read("Get-Content -Path 'D:\\outside.ts'"),
        ...read("rg -n token .", "C:\\repo\\src\\b.ts:2:token();\n"),
      ]).map(({ path }) => path),
    ).toEqual(["src/a file.ts", "src/b.ts"]);
  });
  test("uses only model-facing output and supports shell and content-item envelopes", () => {
    const items = read("cat items.ts");
    items[1]!.event.payload["output"] = [
      { type: "input_text", text: items[1]!.event.payload["output"] },
    ];
    const raw = read("cat raw.ts");
    raw[1]!.event.type = "event_msg";
    expect(
      paths([
        ...read("cat shell.ts", undefined, { name: "shell_command" }),
        ...items,
        ...raw,
        event({
          type: "custom_tool_call",
          name: "exec",
          call_id: "code",
          input: 'await tools.exec_command({cmd:"cat hidden.ts"})',
        }),
        event({
          type: "custom_tool_call_output",
          call_id: "code",
          output: "done",
        }),
        ...read(
          "rg -nH token src",
          "Warning: truncated output (original token count: 100)\nsrc/kept.ts:1:token();\n…100 tokens truncated…\n",
        ),
      ]),
    ).toEqual(["shell.ts", "items.ts", "src/kept.ts"]);
  });
});
