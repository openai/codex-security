import { describe, expect, mock, test } from "bun:test";
import { shellEnvironmentReference } from "../src/codex-prompt.js";
import {
  scanActivitiesFromEvent,
  scanActivityFromEvent,
  scanActivityFromSessionEvent,
  sameWindowsActivityDirectory,
  windowsActivityVerifier,
} from "../src/scan-activity.js";

const repo = "/repo";
const windows = process.platform === "win32";
type Payload = Record<string, unknown>;

function live(
  item: Payload,
  repository = repo,
  type = "item.started",
  verify?: Parameters<typeof scanActivityFromEvent>[2],
) {
  return scanActivityFromEvent(
    { type, item: { id: "live", ...item } },
    repository,
    verify,
  );
}

function command(cmd: string, shell?: string, repository = repo) {
  return live({ type: "command_execution", command: cmd, shell }, repository);
}

function session(payload: Payload, repository = repo) {
  return scanActivityFromSessionEvent(
    {
      type: "response_item",
      payload: { id: "saved", ...payload },
    },
    repository,
  );
}

function call(name: string, args: Payload, repository = repo) {
  return session(
    {
      type: "function_call",
      name,
      call_id: "worker",
      arguments: JSON.stringify(args),
    },
    repository,
  );
}

function message(payload: Payload) {
  return scanActivityFromSessionEvent({ type: "event_msg", payload }, repo);
}

function customExec(input: string) {
  return session({ type: "custom_tool_call", name: "exec", input });
}

describe("source-host Windows activity", () => {
  const read = (
    root: string,
    paths: string[],
    verify: Parameters<typeof live>[3],
  ) =>
    live(
      { type: "mcp_tool_call", tool: "read_file", arguments: { paths } },
      root,
      "item.started",
      verify,
    )?.paths;

  test("accepts only the observed UNC spelling after the server name", () => {
    const repo = "//Files/Docs/Repo";
    const selected = "//files/Docs/repo";
    const verify = windowsActivityVerifier(selected, repo);
    expect(windowsActivityVerifier("//files/Docs/Repo", repo)).toBeUndefined();
    expect(windowsActivityVerifier("//other/Docs/repo", repo)).toBeUndefined();
    const paths = [
      "//FILES/Docs/repo/ReadMe.MD",
      "//files/docs/repo/other.ts",
      "//files/Docs/REPO/other.ts",
      "//files/Docs/repo/../other.ts",
    ];
    expect(read(repo, paths, verify)).toEqual(["ReadMe.MD"]);
  });

  test("checks only drive-directory case aliases and keeps verified suffix spelling", () => {
    const repository = "C:/Work/Repo";
    const verify = mock(
      (_repository: string, alias: string) => alias === "c:/WORK/REPO",
    );
    const paths = [
      "c:/WORK/REPO/Src/App.ts",
      "c:/Work/repo/Other.ts",
      "c:/Work/Repo/Src/Exact.ts",
      "c:/Work/Repo-other/Foreign.ts",
      "D:/WORK/REPO/Foreign.ts",
    ];
    expect(read(repository, paths, verify)).toEqual([
      "Src/App.ts",
      "Src/Exact.ts",
    ]);
    expect(
      read(
        "//Server/Share",
        ["//server/share/File.ts"],
        sameWindowsActivityDirectory,
      ),
    ).toEqual([]);
    expect(verify.mock.calls).toEqual([
      [repository, "c:/WORK/REPO"],
      [repository, "c:/Work/repo"],
    ]);

    const cmd = 'type "c:/WORK/REPO//Src/App.ts"';
    const item = { type: "command_execution", command: cmd };
    const saved = {
      type: "response_item",
      payload: {
        type: "local_shell_call",
        call_id: "worker",
        action: { type: "exec", command: ["type", paths[0]] },
      },
    };
    expect(live(item, repository, "item.started", verify)?.paths).toEqual([
      "Src/App.ts",
    ]);
    expect(
      scanActivityFromSessionEvent(saved, repository, verify)?.paths,
    ).toEqual(["Src/App.ts"]);
    expect(scanActivityFromSessionEvent(saved, repository)?.paths).toEqual([]);
  });
});

describe("scan activity", () => {
  test.each([
    [
      '/bin/sh -c "cat \\"/repo/src/O\'Brien.ts\\""',
      undefined,
      ["src/O'Brien.ts"],
    ],
    [
      '/bin/sh -c \'cat "$CODEX_SECURITY_REPOSITORY/src/O\'"\'Brien.ts\\""',
      undefined,
      ["src/O'Brien.ts"],
    ],
    ['cat "/repo/src/O\'Brien.ts"', undefined, ["src/O'Brien.ts"]],
    [`cat '/repo/src/O'"'"'Brien.ts'`, "sh", ["src/O'Brien.ts"]],
    ["cat /repo/src/O\\'Brien.ts", "sh", ["src/O'Brien.ts"]],
    [`cat '/repo/src/say "hello".ts'`, "sh", ['src/say "hello".ts']],
    ['cat "/repo/ leading.ts "', "/bin/bash", [" leading.ts "]],
    [
      'cat "$CODEX_SECURITY_REPOSITORY/src/O\'Brien.ts"',
      "/bin/zsh",
      ["src/O'Brien.ts"],
    ],
    ["sh -c \"cat '\\$CODEX_SECURITY_REPOSITORY/src/file.ts'\"", undefined, []],
    ["cat /repo/a # /repo/no", "dash", ["a"]],
    ["(# skip /repo/no\ncat /repo/yes)", "sh", ["yes"]],
    ["cat /repo/a \\\n# skip /repo/no", "sh", ["a"]],
    ["cat /repo/a\u00a0#b\\ c", "sh", ["a\u00a0#b c"]],
    ["sh -c 'cat /repo/a\\\n#b;# skip /repo/no'", undefined, ["a#b"]],
    ["ls '/repo/src/'", "sh", ["src"]],
    ['cat "/repo/src/result:42:7"', "sh", ["src/result:42:7"]],
    [
      "/bin/sh -c \"cat '/repo/logs\\\\annual.txt'\"",
      undefined,
      ["logs\\annual.txt"],
    ],
    ["cat /repo/src/result:42:7", "sh", ["src/result"]],
    ['cat "/repo/src/result:42:7"', undefined, ["src/result"]],
    ['cat "/repo/src/result:42:7"', "/usr/bin/pwsh", ["src/result"]],
  ] as const)(
    "attributes quoted filenames using the recorded shell: %s (%p)",
    (cmd, shell, paths) =>
      expect(command(cmd, shell)?.paths).toEqual([...paths]),
  );

  test.each([
    [
      "cat $CODEX_SECURITY_REPOSITORY/src/my\\ file.ts",
      "/repo",
      ["src/my file.ts"],
    ],
    [
      "cat /code/project\\ files/\\ leading\\ file.ts\\ ",
      "/code/project files",
      [" leading file.ts "],
    ],
    [
      "cat \"/repo/two words\\ with.txt\" '/repo/quoted path.ts' /repo/my\\\tfile.ts",
      "/repo",
      ["two words\\ with.txt", "quoted path.ts", "my\tfile.ts"],
    ],
    [
      "cat /repo/my\\ file.ts\\\\sibling /repo/safe.ts",
      "/repo",
      ["my file.ts\\sibling", "safe.ts"],
    ],
    [
      "cat '/work\\tree/logs\\annual.txt' '/work\\tree/logs/annual.txt' '/work/tree/other.txt'",
      "/work\\tree",
      ["logs\\annual.txt", "logs/annual.txt"],
    ],
  ] as const)(
    "decodes literal paths in recorded POSIX commands: %s",
    (cmd, repository, paths) =>
      expect(command(cmd, "/bin/bash", repository)?.paths).toEqual([...paths]),
  );

  test("live and saved commands ignore POSIX comments", () => {
    const cmd = "cat /repo/my\\ file /repo/a#b # /repo/no\ncat '/repo/#notes'";
    const args = { cmd, shell: "/bin/zsh" };
    const expected = {
      status: "running" as const,
      paths: ["my file", "a#b", "#notes"],
      description: cmd.replace("\n", " "),
    };
    expect(
      live({ type: "mcp_tool_call", tool: "exec", arguments: args }),
    ).toMatchObject({
      ...expected,
      kind: "tool",
    });
    expect(call("exec_command", args)).toEqual({
      ...expected,
      kind: "command",
      id: "worker",
    });
  });

  test("structured paths preserve literal backslashes within POSIX file and repository names", () => {
    const repository = "/work\\tree";
    const args = {
      paths: [
        repository + "/logs\\annual.txt",
        repository + "/logs/annual.txt",
        "/work/tree/other.txt",
      ],
    };
    const expected = {
      kind: "tool",
      description: "read_file",
      paths: ["logs\\annual.txt", "logs/annual.txt"],
    };
    expect(
      live(
        { type: "mcp_tool_call", tool: "read_file", arguments: args },
        repository,
      ),
    ).toMatchObject(expected);
    expect(call("read_file", args, repository)).toMatchObject(expected);
  });

  test.each([undefined, "/usr/bin/pwsh", "unknown"])(
    "keeps ordinary token boundaries for %p",
    (shell) => {
      expect(
        command("Get-ChildItem /repo/src\\ -File /repo/one.ts", shell)?.paths,
      ).toEqual(["src", "one.ts"]);
    },
  );

  test.each([
    [
      [
        "grep",
        "-F",
        "foo\\",
        "/repo/my file.ts",
        "/repo/one\\two.ts",
        "$CODEX_SECURITY_REPOSITORY/other.ts",
      ],
      "/repo",
      ["my file.ts", "one\\two.ts"],
    ],
    [["/bin/zsh", "-oNoRcs", "/repo/my file.zsh"], "/repo", ["my file.zsh"]],
    [["bash", "-c", "-", "-f", "/repo/file"], "/repo", ["file"]],
    [["zsh", "-cb", "-f", "/repo/file"], "/repo", ["file"]],
    [["sh", "-C", "/repo/run.sh"], "/repo", ["run.sh"]],
    [
      ["sh", "/repo/run.sh", "-c", "/repo/options.conf"],
      "/repo",
      ["run.sh", "options.conf"],
    ],
    [["pwsh", "-ep", "Bypass", "-c", "/repo/run.ps1 -Verbose"], "/repo", []],
    [
      ["pwsh", "-f", "/repo/run.ps1", "-c", "/repo/config.json"],
      "/repo",
      ["run.ps1", "config.json"],
    ],
    [
      ["pwsh", "-Command", "/repo/script.ps1", "/repo/script text"],
      "/repo",
      [],
    ],
    [
      ["pwsh", "-File", "C:\\repo\\run.ps1", "-Command", "c:\\repo\\settings"],
      "C:\\repo",
      ["run.ps1", "settings"],
    ],
    [
      ["cat", "//server/Share/Repo/my file.ts"],
      "//Server/Share/Repo",
      ["my file.ts"],
    ],
  ] as const)(
    "uses the recorded argv boundaries for %p",
    (command, repository, paths) => {
      expect(
        session(
          {
            type: "local_shell_call",
            call_id: "argv",
            action: { type: "exec", command },
          },
          repository,
        ),
      ).toMatchObject({ description: command.join(" "), paths: [...paths] });
    },
  );

  test("preserves command identity and repository reads as its status changes", () => {
    const script =
      'rg --files "$CODEX_SECURITY_REPOSITORY/server.py" /repo/auth.ts "$CODEX_SECURITY_PLUGIN_ROOT/SKILL.md"';
    const item = { type: "command_execution", command: script };
    const expected = {
      id: "live",
      kind: "command" as const,
      description: script,
      paths: ["server.py", "auth.ts"],
    };
    expect(live(item)).toEqual({ ...expected, status: "running" });
    expect(live(item, repo, "item.completed")).toEqual({
      ...expected,
      status: "completed",
    });
    expect(live({ ...item, status: "failed" }, repo, "item.completed")).toEqual(
      { ...expected, status: "failed" },
    );
  });

  test.each([
    "/bin/dash -ec",
    "/bin/bash -Euc",
    "bash -E -uc",
    "bash -c -e",
    "bash --rcfile bashrc +e -Ec",
    "sh -coo errexit noclobber",
    "zsh --emulate zsh -1c +e",
    "bash -euo pipefail -c",
    "bash -cO extglob",
    "zsh -cEoNO_RCS",
    "zsh -oNoRcs -c",
    "sh -e -c",
    "sh -Cec --",
  ])("distinguishes the script from literal arguments for %s", (launcher) => {
    const script = "cat /repo/my\\ file.ts";
    expect(command(`${launcher} '${script}'`)).toMatchObject({
      description: script,
      paths: ["my file.ts"],
    });
    const cmd = [...launcher.split(" "), "/repo/a /repo/b", "/repo/c"];
    expect(call("exec_command", { cmd })?.paths).toEqual(["c"]);
  });

  test("unwraps shell launchers before attributing paths and normalizing display whitespace", () => {
    const python = "python -c 'print(1)'";
    expect(command(python)?.description).toBe(python);
    const repository = "/code/scan\u00a0project";
    const script =
      'cat  "/code/scan\u00a0project/src/a  b.ts"\n  "$CODEX_SECURITY_REPOSITORY/src/a\u00a0b.ts"';
    const expected = {
      description:
        'cat "/code/scan project/src/a b.ts" "$CODEX_SECURITY_REPOSITORY/src/a b.ts"',
      paths: ["src/a  b.ts", "src/a\u00a0b.ts"],
    };
    expect(
      command("/bin/zsh -lc '" + script + "'", undefined, repository),
    ).toMatchObject(expected);
    expect(
      call(
        "exec_command",
        { cmd: "/usr/bin/sh -c '" + script + "'" },
        repository,
      ),
    ).toMatchObject(expected);
  });

  test("extracts operands from partially quoted launcher output", () => {
    const script = `rg -n '(router\\.|app\\.(get|post))' "$CODEX_SECURITY_REPOSITORY/server/src" | head -500'`;
    expect(command('/bin/bash -c "' + script)).toMatchObject({
      description: script,
      paths: ["server/src"],
    });
    expect(
      command(
        'nl -ba "$CODEX_SECURITY_REPOSITORY/commands.py\\" printf "next" "$CODEX_SECURITY_REPOSITORY/server.py\\"',
      )?.paths,
    ).toEqual(["commands.py", "server.py"]);
  });

  test.each([
    '"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoProfile',
    'PowerShell.EXE -noprofile -ExecutionPolicy Bypass -wd "C:\\scan root"',
    "pwsh",
  ])("unwraps %s -Command only on Windows", (launcher) => {
    const script =
      'Get-Content -LiteralPath "$env:CODEX_SECURITY_REPOSITORY/app.ts"';
    for (const flag of ["-Command", "-c"]) {
      const wrapped = launcher + " " + flag + " '" + script + "'";
      expect(command(wrapped)).toMatchObject({
        description: windows ? script : wrapped,
        paths: windows ? ["app.ts"] : [],
      });
    }
  });

  test("keeps inner PowerShell literals quoted after stripping the launcher", () => {
    const script = "Write-Output '$env:CODEX_SECURITY_REPOSITORY/app.ts'";
    const cmd = 'pwsh -NoProfile -Command "' + script + '"';
    expect(call("exec_command", { cmd })).toMatchObject({
      description: windows ? script : cmd,
      paths: [],
    });
  });

  test("keeps commands with shell names outside supported launcher syntax", () => {
    for (const script of [
      "/bin/zsh -lc unquoted-script",
      "/bin/zsh -oNoRcs '/repo/my file.zsh'",
      "/bin/sh -i 'text'",
      "echo /bin/zsh -lc 'code'",
      "pwsh -File 'example.ps1'",
      "pwsh -f example.ps1 -c 'argument'",
      "pwsh -EncodedCommand 'ZQB4AGEAbQBwAGwAZQA='",
      "other.exe -Command 'example'",
      "echo pwsh -Command 'example'",
    ])
      expect(command(script)?.description).toBe(script);
  });

  test("attributes the repository reference generated by the prompt", () => {
    const arg = shellEnvironmentReference(
      "CODEX_SECURITY_REPOSITORY",
      "/src/app.ts",
    );
    expect(command("cat " + arg)?.paths).toEqual(["src/app.ts"]);
  });

  test("recognizes PowerShell variables case-insensitively on Windows", () => {
    const cmd =
      'Get-Content "$Env:Codex_Security_Repository\\src\\App page.ts" "${ENV:codex_security_repository}/src/Other.ts"';
    expect(command(cmd)?.paths).toEqual(
      windows ? ["src/App page.ts", "src/Other.ts"] : [],
    );
  });

  test("ignores PowerShell literals, other variables and paths outside the repository", () => {
    const script = [
      "Get-Content",
      "'$env:CODEX_SECURITY_REPOSITORY/src/app.ts'",
      "'${env:CODEX_SECURITY_REPOSITORY}/src/app.ts'",
      '"`$env:CODEX_SECURITY_REPOSITORY/src/app.ts"',
      '"$env:CODEX_SECURITY_REPOSITORY_BACKUP/src/app.ts"',
      '"${env:CODEX_SECURITY_REPOSITORY_BACKUP}/src/app.ts"',
      '"prefix$env:CODEX_SECURITY_REPOSITORY/src/app.ts"',
      '"${env:CODEX_SECURITY_REPOSITORY}\\src\\..\\..\\credentials.json"',
    ].join(" ");
    expect(command(script)?.paths).toEqual([]);
  });

  test("POSIX variables remain case-sensitive for Windows repositories", () => {
    const script =
      'cat "$CODEX_SECURITY_REPOSITORY//Src/App.ts" "${CODEX_SECURITY_REPOSITORY}/Src/Other.ts" "$codex_security_repository/bad.ts" "${Codex_Security_Repository}/bad.ts"';
    expect(command(script, undefined, "C:\\repo")?.paths).toEqual([
      "Src/App.ts",
      "Src/Other.ts",
    ]);
  });

  test.each([
    [
      "C:\\Work\\Repo",
      "c:/Work/Repo",
      [
        "c:/work/Repo",
        "c:/Work/repo",
        "c:/Work/Repo-other",
        "c:\\Work\\Repo\\..",
      ],
    ],
    ["C:/", "c:", ["D:"]],
    ["C:/", "C:/", ["D:/"]],
    ["//Server/Share/", "//server/Share/", ["//server/share/"]],
    ["C:Repo", "C:Repo", ["c:Repo"]],
    ["//?/C:/Repo", "//?/c:/Repo", []],
    [
      "//Server/Share/Repo",
      "\\\\server\\Share\\Repo",
      ["//server/share/Repo", "//server/Share/repo"],
    ],
    [
      "//?/UNC/Server/Share/Repo",
      "//?/UNC/server/Share/Repo",
      ["//?/UNC/server/share/Repo", "//?/UNC/server/Share/repo"],
    ],
    ["//HOST/K/Repo", "//host/K/Repo", ["//host/K/Repo"]],
    ["//Host@SSL/Docs", "//HOST@ssl/Docs", ["//host@SSL/docs"]],
    [
      "//?/UNC/Host@SSL@443/Docs",
      "//?/UNC/host@SSL@443/Docs",
      ["//?/UNC/host@SSL@443/docs"],
    ],
    ["/work/Repo", "/work/Repo", ["/work/repo", "/work/Repo/.."]],
    ["/\\Foo/Repo", "/\\Foo/Repo", ["/\\foo/Repo"]],
    ["//Foo/Repo", "//foo/Repo", ["/\\foo/Repo"]],
  ] as const)(
    "folds only the drive or server when attributing paths under %s",
    (repository, inside, outside) => {
      const paths = [
        inside + "/Src/A.ts",
        ...outside.map((p) => p + "/Wrong.ts"),
      ];
      const cmd = "type " + paths.map((p) => '"' + p + '"').join(" ");
      expect(command(cmd, undefined, repository)?.paths).toEqual(["Src/A.ts"]);
      expect(call("read_file", { paths }, repository)?.paths).toEqual([
        "Src/A.ts",
      ]);
    },
  );

  test("splits standalone reasoning headings and retains long prose in a single update", () => {
    const summaries = (text: string, type: string) =>
      scanActivitiesFromEvent(
        {
          type,
          item: { type: "reasoning", id: "r", text },
        },
        repo,
      );
    const headings = summaries(
      "**Check login**\n\n**Trace SQL**",
      "item.completed",
    );
    expect(headings).toMatchObject([
      {
        id: "r",
        description: "Check login",
        kind: "reasoning",
        status: "completed",
      },
      { description: "Trace SQL", kind: "reasoning", status: "completed" },
    ]);
    expect(headings[1]!.id).not.toBe("r");
    const detail = "Full details. ".repeat(100);
    expect(
      summaries("**Review**\n\n" + detail + "**Done**", "item.updated"),
    ).toMatchObject([
      { id: "r", description: "Review " + detail + "Done", status: "running" },
    ]);
  });

  test("preserves code and strips internal markers inside fenced assistant and worker prose", () => {
    const text =
      "**Review**   `server  source.ts`\n\n" +
      '```ts\nCODEX_SECURITY_WORKER_STATUS\nCODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery"}\n  check();\n```\n\nThen   continue.';
    const description =
      "Review `server  source.ts`\n```ts\nCODEX_SECURITY_WORKER_STATUS\n  check();\n```\nThen continue.";
    expect(live({ type: "agent_message", text })).toMatchObject({
      kind: "message",
      description,
    });
    expect(
      message({ type: "agent_reasoning_raw_content", text }),
    ).toMatchObject({ kind: "reasoning", description });
  });

  test("preserves a long backtick run followed by a bare carriage return", () => {
    const run = "`".repeat(16_000);
    expect(
      live({ type: "agent_message", text: run + "\rAfter" })?.description,
    ).toBe(run + " After");
  });

  test("live and saved tools show the same recipient and task, including Unicode preview limits", () => {
    function check(tool: string, args: Payload, description: string) {
      const item = {
        id: "worker",
        type: "mcp_tool_call",
        tool,
        arguments: args,
      };
      const expected = { kind: "tool", description, paths: [] };
      expect(
        scanActivitiesFromEvent({ type: "item.started", item }, repo),
      ).toEqual([expect.objectContaining(expected)]);
      expect(call(tool, args)).toMatchObject(expected);
    }
    check(
      "send_message",
      { target: "worker-4", message: "Check login" },
      "send_message → worker-4: Check login",
    );
    check(
      "followup_task",
      { recipient: "worker-2", text: "**Review** scope" },
      "followup_task → worker-2: Review scope",
    );
    const task = "🧪".repeat(999);
    check("spawn_agent", { task: task + "a" }, "spawn_agent · " + task + "a");
    check(
      "spawn_agent",
      { task: "fallback", message: task + "ab" },
      "spawn_agent · " + task + "…",
    );
  });

  test("malformed arguments reveal only the tool name", () => {
    const args = "invalid secret=do-not-print";
    const expected = { description: "read_file", paths: [] };
    expect(
      session({ type: "function_call", name: "read_file", arguments: args }),
    ).toMatchObject(expected);
    expect(
      live({ type: "mcp_tool_call", tool: "read_file", arguments: args }),
    ).toMatchObject(expected);
  });

  test("extracts commands from worker code with quoted and unquoted keys", () => {
    const script = 'rg -n "token" "$CODEX_SECURITY_REPOSITORY/login.ts"';
    for (const key of ["cmd", '"cmd"', '"command"']) {
      const input =
        "await tools.exec_command({" +
        key +
        ": " +
        JSON.stringify(script) +
        "})";
      expect(customExec(input)).toMatchObject({
        kind: "command",
        description: script,
        paths: ["login.ts"],
      });
    }
  });

  test.each([
    [
      "ALL_TOOLS.filter(x => /multi.?agent|spawn.*agent/i.test(x.name))",
      "find tools · multi-agent, spawn-agent",
    ],
    ["await tools.multi_agent_v1__spawn_agent({})", "spawn_agent"],
    ["await tools.update_plan({})", "update_plan"],
    ["await tools.exec_command({cmd: dynamic})", "exec · run shell command"],
    ["await tools.apply_patch(patch)", "exec · apply patch"],
  ])("identifies the tool in %s", (input, description) => {
    expect(customExec(input)).toMatchObject({ kind: "tool", description });
  });

  test("only exposes public worker reasoning summaries and assistant messages", () => {
    const reasoning = { type: "reasoning", encrypted_content: "never display" };
    expect(session({ ...reasoning, summary: [] })).toBeNull();
    expect(
      session({
        ...reasoning,
        summary: [{ type: "summary_text", text: "Trace SQL" }],
      }),
    ).toMatchObject({
      kind: "reasoning",
      description: "Trace SQL",
      status: "completed",
    });
    const content = [{ type: "output_text", text: "Found a query" }];
    expect(session({ type: "message", role: "user", content })).toBeNull();
    expect(
      session({ type: "message", role: "assistant", content }),
    ).toMatchObject({
      kind: "message",
      description: "Found a query",
      status: "completed",
    });
  });

  test("omits marker-only events and keeps user-visible prose on mixed lines", () => {
    const status =
      'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2,"started":1}';
    expect(live({ type: "agent_message", text: status })).toBeNull();
    expect(
      session({
        type: "message",
        role: "assistant",
        content: [{ type: "output_text", text: status }],
      }),
    ).toBeNull();
    const text = `Reviewed login.\r${status}\rChecking logout.`;
    expect(message({ type: "agent_message", message: text })).toMatchObject({
      description: "Reviewed login. Checking logout.",
      kind: "message",
      status: "completed",
    });
  });

  test.each([
    ["agent_reasoning", "text", "completed"],
    ["agent_reasoning_raw_content", "text", "completed"],
    ["agent_reasoning_raw_content_delta", "delta", "running"],
    ["agent_reasoning_delta", "delta", "running"],
  ])("uses public text and streaming status from %s", (type, key, status) => {
    expect(
      message({ type, [key]: "**Trace** SQL", encrypted_content: "secret" }),
    ).toMatchObject({ kind: "reasoning", description: "Trace SQL", status });
  });
});
