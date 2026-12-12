import { expect, mock, test } from "bun:test";
import { spawnSync } from "node:child_process";
import {
  chmod,
  copyFile,
  link,
  mkdir,
  readFile,
  realpath,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { runRepositoryCommand } from "../src/cli.js";
import {
  completePatches,
  createSavedPatchBranch,
  gitWithEnvironment,
  directoryLinkType,
  fixSavedFinding,
  publicationRepository,
  repositoryGit,
  resultWithFindings,
  runGitRepositoryCommand,
  runPublicationCommand,
  runWorkflow,
  savedScan,
  patchDirectories,
  runSavedPublication,
} from "./cli-patch-fixtures.js";

const fixtures = patchDirectories();

const windows = process.platform === "win32";
test.each(windows ? ["selected"] : ["selected", "newly executable"])(
  "a patch cannot replace its host client through a removed hard link: %s",
  async (mode) => {
    const { directory, git } = await publicationRepository(fixtures);
    const bin = await fixtures.create("patch-host-client-");
    const client = join(bin, windows ? "gh.exe" : "gh");
    await copyFile(windows ? process.env["ComSpec"]! : "/bin/sh", client);
    const bins = [bin];
    if (mode === "newly executable") {
      const fallback = await fixtures.create("patch-host-fallback-");
      await copyFile(client, join(fallback, "gh"));
      bins.push(fallback);
      await chmod(client, 0o644);
    }
    const alias = join(directory, "linked-client");
    await link(client, alias);
    git("add", ".");
    git("commit", "-m", "Track a synthetic client alias");
    const previous = process.env["PATH"];
    const exit = [windows ? "/c" : "-c", "exit"];
    try {
      process.env["PATH"] = [...bins, previous].join(delimiter);
      const outcome = await runSavedPublication(directory, {
        onCodex: fixSavedFinding(directory, async () => {
          await writeFile(alias, "modified\n");
          if (!windows) await chmod(alias, 0o755);
          await unlink(alias);
        }),
        async onRepositoryCommand(command, args, cwd, options) {
          if (command === "gh")
            await runRepositoryCommand(command, exit, cwd, options);
          return runPublicationCommand(command, args, cwd, options);
        },
      });
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("transport executable changed");
    } finally {
      if (previous === undefined) delete process.env["PATH"];
      else process.env["PATH"] = previous;
    }
  },
);

test("later patch grants exclude writable directories from host and SSH command lookup", async () => {
  const { directory, git } = await publicationRepository(fixtures);
  const external = await fixtures.create("patch-ssh-search-");
  const writable = await fixtures.create("patch-ssh-later-grant-");
  const global = join(external, "gitconfig");
  const config = join(external, "ssh_config");
  const marker = join(external, "invoked");
  const helper = "synthetic-ssh-later-helper";
  await writeFile(
    config,
    "Host *\n  BatchMode yes\n  ProxyCommand " + helper + "\n",
  );
  git(
    "config",
    "--file",
    global,
    "core.sshCommand",
    `ssh -F "${config.replaceAll("\\", "/")}"`,
  );
  git(
    "remote",
    "set-url",
    "origin",
    "ssh://git@127.0.0.1:1/example/repository.git",
  );
  const environment = {
    PATH: [writable, process.env["PATH"]].join(delimiter),
    GIT_CONFIG_GLOBAL: global,
    GIT_CONFIG_NOSYSTEM: "1",
    GITLAB_HOST: "127.0.0.1",
    PATCH_SSH_MARKER: marker,
  };
  let turns = 0;
  let preflightPath: string | undefined;
  let pushPath: string | undefined;
  let pushOptions: Parameters<typeof runRepositoryCommand>[3];
  const outcome = await runSavedPublication(
    directory,
    {
      environment,
      manualCodexPreparation: true,
      onWorkbench: () =>
        savedScan(resultWithFindings(["high", "high"]), "scan-1", directory),
      async onCodex(args, output) {
        turns++;
        output!.appServer!.onPermissions!({
          directory,
          environment,
          profile: {
            extends: ":workspace",
            network: { enabled: false },
            workspace_roots: turns === 1 ? {} : { [writable]: true },
            filesystem: { ":tmpdir": {}, ":slash_tmp": {} },
          },
        });
        await output!.appServer!.onBeforeTurn?.();
        if (turns === 2)
          await writeFile(
            join(writable, helper),
            '#!/bin/sh\necho invoked > "$PATCH_SSH_MARKER"\nexit 1\n',
            { mode: 0o755 },
          );
        await writeFile(join(directory, `src/finding-${turns}.ts`), "fixed\n");
        completePatches(args, output);
        return 0;
      },
      onRepositoryCommand(tool, args, cwd, options) {
        if (tool !== "git") return "";
        if (args.includes("ls-remote")) {
          preflightPath = options?.environment?.["PATH"];
          return "";
        }
        if (options?.patchTransport && args.includes("push")) {
          pushPath = options.environment?.["PATH"];
          pushOptions = options;
        }
        return runGitRepositoryCommand(tool, args, cwd, {
          ...options,
          environment: { ...environment, ...options?.environment },
        });
      },
    },
    { localHosting: false },
  );
  expect(turns).toBe(2);
  expect(preflightPath?.split(delimiter), outcome.stderr).toContain(writable);
  expect(pushPath, outcome.stderr).toBeDefined();
  expect(pushPath!.split(delimiter)).not.toContain(writable);
  expect(outcome.exitCode, outcome.stderr).toBe(2);
  await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
  const name = process.platform === "win32" ? "gh.exe" : "gh";
  const alias = join(writable, "bin");
  await symlink(external, alias, "junction");
  await writeFile(join(external, name), "", { mode: 0o755 });
  await writeFile(join(writable, name), "", { mode: 0o755 });
  const PATH = [writable, alias].join(delimiter);
  await expect(
    runRepositoryCommand("gh", ["--version"], directory, {
      loaderAccess: pushOptions?.loaderAccess,
      sandbox: { directory, environment: { PATH }, profile: {} },
    }),
  ).rejects.toThrow("gh is not available on a trusted PATH");
});

test.each([
  "initial",
  "resume",
  "changed before push",
  "changed with inherited git -c",
] as const)(
  "refuses a local receiver alongside a hosted push destination (%s)",
  async (stage) => {
    const { directory, git } = await publicationRepository(fixtures);
    const receiver = join(directory, "receiver.git");
    git("init", "--bare", receiver);
    await writeFile(
      join(receiver, "hooks", "pre-receive"),
      "#!/bin/sh\nprintf ran > receiver-ran\n",
      { mode: 0o755 },
    );
    const hosted = "git://127.0.0.1:1/team/repository.git";
    git("remote", "set-url", "origin", hosted);
    const local =
      process.platform === "win32" ? receiver : pathToFileURL(receiver).href;
    const changed = stage.startsWith("changed");
    if (!changed) git("config", "--add", "remote.origin.pushurl", local);
    git("config", "--add", "remote.origin.pushurl", hosted);
    const branch = "codex-security/patch-scan-1";
    if (stage !== "initial") {
      git("branch", branch);
      git(
        "config",
        `branch.${branch}.codexSecurityPatchCommit`,
        git("rev-parse", "HEAD"),
      );
    }
    const model = mock(async () => 0);
    const environment: NodeJS.ProcessEnv = {
      GITLAB_HOST: "127.0.0.1:1",
      ...(stage === "changed with inherited git -c"
        ? {
            GIT_CONFIG_PARAMETERS:
              "'protocol.file.allow'='always' 'test.preserved'='yes'",
          }
        : { GIT_ALLOW_PROTOCOL: "git:file" }),
    };
    const outcome = await runWorkflow(
      stage !== "initial"
        ? ["patch", "--resume-pr", branch, "--json"]
        : ["patch", "--scan", "scan-1", "--create-pr", "--json"],
      {
        currentDirectory: directory,
        environment,
        onWorkbench: () =>
          savedScan(resultWithFindings(["high"]), "scan-1", directory),
        onCodex: model,
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command !== "git") return "";
          if (changed && args.includes("push"))
            git("config", "--replace-all", "remote.origin.pushurl", local);
          const bound = {
            ...options,
            environment: { ...environment, ...options?.environment },
          };
          if (
            stage === "changed with inherited git -c" &&
            args.includes("push")
          )
            expect(
              runGitRepositoryCommand(
                command,
                ["config", "--get", "test.preserved"],
                cwd,
                bound,
              ),
            ).toBe("yes");
          return runGitRepositoryCommand(command, args, cwd, bound);
        },
      },
      { localHosting: false },
    );
    expect(
      await readFile(join(receiver, "receiver-ran"), "utf8").catch(() => ""),
    ).toBe("");
    expect(git("--git-dir", receiver, "for-each-ref")).toBe("");
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain(
      changed ? "transport 'file' not allowed" : "network push URL",
    );
    expect(model).not.toHaveBeenCalled();
  },
);

test.each([
  "origin",
  "secondary push URL",
  "changed before push",
  "changed with inherited git -c",
])("blocks plain HTTP publication transport (%s)", async (stage) => {
  const { directory, git } = await publicationRepository(fixtures);
  const http = "http://127.0.0.1:1/team/repository.git";
  const https = "https://127.0.0.1:1/team/repository.git";
  const branch = "codex-security/patch-scan-1";
  git("remote", "set-url", "origin", stage === "origin" ? http : https);
  if (stage === "secondary push URL") {
    git("config", "--add", "remote.origin.pushurl", https);
    git("config", "--add", "remote.origin.pushurl", http);
  }
  const resume = stage.startsWith("changed");
  if (resume) {
    git("branch", branch);
    git(
      "config",
      `branch.${branch}.codexSecurityPatchCommit`,
      git("rev-parse", "HEAD"),
    );
  }
  const environment = {
    GITLAB_HOST: "127.0.0.1:1",
    ...(stage === "changed with inherited git -c"
      ? { GIT_CONFIG_PARAMETERS: "'protocol.http.allow'='always'" }
      : { GIT_ALLOW_PROTOCOL: "http:https" }),
  };
  const model = mock(async () => 0);
  const calls: string[] = [];
  const outcome = await runWorkflow(
    resume
      ? ["patch", "--resume-pr", branch, "--json"]
      : ["patch", "--scan", "scan-1", "--create-pr", "--json"],
    {
      currentDirectory: directory,
      environment,
      onWorkbench: () =>
        savedScan(resultWithFindings(["high"]), "scan-1", directory),
      onCodex: model,
      onRepositoryCommand: (command, args, cwd, options) => {
        if (command !== "git") {
          calls.push(command);
          return "";
        }
        if (args.includes("ls-remote"))
          throw new Error("Unexpected publication preflight transport");
        if (args.includes("push")) {
          calls.push("push");
          git("remote", "set-url", "origin", http);
        }
        return runGitRepositoryCommand(command, args, cwd, {
          ...options,
          environment: { ...environment, ...options?.environment },
        });
      },
    },
    { localHosting: false },
  );
  expect(outcome.exitCode).toBe(2);
  expect(outcome.stderr).toContain(
    resume ? "transport 'http' not allowed" : "plain HTTP",
  );
  expect(calls).toEqual(resume ? ["glab", "push"] : []);
  expect(model).not.toHaveBeenCalled();
});

test.each(["github.example.test", "gitlab.com"])(
  "keeps remote credentials in Git configuration for %s",
  async (host) => {
    const { directory, git } = await publicationRepository(fixtures);
    const credential = "synthetic-token%40literal";
    const remote = `https://synthetic-user:${credential}@${host}/example/repository.git`;
    git("remote", "set-url", "origin", remote);
    const serverOption = "option=first\nsecond";
    git("config", "remote.origin.serverOption", serverOption);
    const diagnostic = `Synthetic transport failure: ${credential}`;
    const model = mock(async () => 0);
    const environment = {
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "codexsecurity.synthetic",
      GIT_CONFIG_VALUE_0: "preserved",
    };
    let transports = 0;
    const outcome = await runSavedPublication(
      directory,
      {
        environment,

        onCodex: model,
        onRepositoryCommand: (command, args, cwd, options) => {
          expect(args.join("\n")).not.toContain(credential);
          if (command !== "git") {
            if (command === "glab")
              expect(args[args.indexOf("--repo") + 1]).toBe(
                `https://${host}/example/repository.git`,
              );
            return command === "glab" ? "" : "[]";
          }
          const commandOptions = {
            ...options,
            environment: { ...environment, ...options?.environment },
          };
          const transport = args.indexOf("ls-remote");
          if (transport >= 0) {
            const alias = args[args.indexOf("--", transport) + 1]!;
            expect(
              runGitRepositoryCommand(
                "git",
                [...args.slice(0, transport), "ls-remote", "--get-url", alias],
                cwd,
                commandOptions,
              ),
            ).toBe(remote);
            expect(
              runGitRepositoryCommand(
                "git",
                [
                  ...args.slice(0, transport),
                  "config",
                  "--get",
                  `remote.${alias}.serveroption`,
                ],
                cwd,
                commandOptions,
              ),
            ).toBe(serverOption);
            expect(
              runGitRepositoryCommand(
                "git",
                ["config", "--get", "codexsecurity.synthetic"],
                cwd,
                commandOptions,
              ),
            ).toBe("preserved");
            transports++;
            throw new Error(diagnostic);
          }
          return runGitRepositoryCommand(command, args, cwd, commandOptions);
        },
      },
      { localHosting: false },
    );
    expect(outcome.exitCode).toBe(2);
    expect(transports, outcome.stderr).toBe(1);
    expect(outcome.stderr).toContain(diagnostic);
    expect(model).not.toHaveBeenCalled();
  },
);

test.each([
  "ext::fixture-helper",
  "fixture-helper://example.test/project",
  "HTTPS://example.test/project",
])("rejects a helper transport in a secondary push URL: %s", async (helper) => {
  const { directory, git } = await publicationRepository(fixtures);
  git("config", "protocol.ext.allow", "always");
  git(
    "config",
    "--add",
    "remote.origin.pushurl",
    "https://github.example.test/example/repository.git",
  );
  git("config", "--add", "remote.origin.pushurl", helper);
  const model = mock(async () => 0);
  const commands: string[] = [];
  const outcome = await runSavedPublication(
    directory,
    {
      onCodex: model,
      onRepositoryCommand: (command, args, cwd, options) => {
        commands.push(args.includes("ls-remote") ? "transport" : command);
        return runGitRepositoryCommand(command, args, cwd, options);
      },
    },
    { localHosting: false },
  );
  expect(outcome.exitCode).toBe(2);
  expect(outcome.stderr).toContain("remote helper");
  expect(new Set(commands)).toEqual(new Set(["git"]));
  expect(model).not.toHaveBeenCalled();
});

test.each([
  ["create", "pushurl"],
  ["resume", "url"],
  ["create", "pushInsteadOf"],
  ["resume", "insteadOf"],
  ["resume", "nested include"],
  ["resume", "operator"],
] as const)(
  "checks the destination selected on the publication branch: %s, %s",
  async (mode, rule) => {
    const { directory, git } = await publicationRepository(fixtures);
    const external = await fixtures.create("patch-url-config-");
    const global = join(external, "global.config");
    const tracked = join(directory, "tracked.config");
    const operator = join(external, "operator.config");
    const source = "https://gitlab.com/example/project.git";
    const destination = "https://gitlab.com/another/project.git";
    const branch = "codex-security/patch-scan-1";
    const config = (path: string, key: string, value: string) =>
      git("config", "--file", path, key, value);
    git("remote", "set-url", "origin", source);
    const condition = "includeIf.onbranch:codex-security/**.path";
    config(global, condition, tracked);
    if (rule === "url") {
      git("config", "--unset-all", "remote.origin.url");
      config(tracked, "remote.origin.url", destination);
    } else if (rule === "pushurl") {
      config(tracked, "remote.origin.pushurl", destination);
    } else if (rule === "operator" || rule === "nested include") {
      config(operator, "remote.origin.pushurl", destination);
      if (rule === "operator") {
        config(tracked, `url.${destination}.insteadOf`, "unused:");
        git("config", "--file", global, "--add", condition, operator);
      } else config(tracked, "include.path", operator);
    } else config(tracked, `url.${destination}.${rule}`, source);
    git("add", "tracked.config");
    git("commit", "-m", "Add conditional configuration");
    if (mode === "resume") {
      createSavedPatchBranch(git, branch);
      git("switch", branch);
    }
    const environment = { GIT_CONFIG_GLOBAL: global };
    const runGit = gitWithEnvironment(environment);
    const target = () =>
      runGit(
        "git",
        ["remote", "get-url", "--push", "--all", "origin"],
        directory,
      );
    if (mode === "create") expect(await target()).toBe(source);
    const pushes: string[] = [];
    const result = await runSavedPublication(
      directory,
      {
        environment,
        onCodex: fixSavedFinding(directory),
        onRepositoryCommand: async (command, args, cwd, options) => {
          if (command !== "git" || args.includes("ls-remote")) return "";
          if (args.includes("push")) {
            pushes.push(await target());
            throw new Error("Synthetic push stopped");
          }
          return runGit(command, args, cwd, options);
        },
      },
      {
        localHosting: false,
        resumeBranch: mode === "resume" ? branch : undefined,
      },
    );
    expect(await target()).toBe(destination);
    expect(pushes, result.stderr).toEqual(
      rule === "operator" ? [destination] : [],
    );
    if (rule !== "operator")
      expect(result.stderr).toContain("checkout-selected destination");
  },
);

test.each([
  ["preflight", "vcs"],
  ["patch branch", "vcs"],
  ["resume", "vcs"],
  ["preflight", "uploadpack"],
  ["preflight", "receivepack"],
  ["preflight", "proxy"],
  ["patch branch", "proxy"],
  ["resume", "proxy"],
  ["preflight", "proxyauthmethod"],
])(
  "rejects checkout-selected publication transport (%s, remote.origin.%s)",
  async (stage, field) => {
    const { directory, git, remote } = await publicationRepository(fixtures);
    const key = `remote.origin.${field}`;
    const hosted = "https://gitlab.com/example/repository.git";
    const branch = "codex-security/patch-scan-1";
    git("remote", "set-url", "origin", hosted);
    if (field === "uploadpack" || field === "receivepack") {
      git("config", "--add", "remote.origin.pushurl", hosted);
      git("config", "--add", "remote.origin.pushurl", remote);
    }
    if (stage === "patch branch") {
      const include = join(directory, ".git", "patch-branch.config");
      git("config", "--file", include, key, "synthetic-helper");
      git("config", `includeIf.onbranch:${branch}.path`, include);
    } else {
      git("config", key, "synthetic-helper");
    }
    if (stage === "resume") {
      git("branch", branch);
      git(
        "config",
        `branch.${branch}.codexSecurityPatchCommit`,
        git("rev-parse", "HEAD"),
      );
    }

    const transports: string[] = [];
    let modelCalls = 0;
    const outcome = await runWorkflow(
      stage === "resume"
        ? ["patch", "--resume-pr", branch, "--json"]
        : ["patch", "--scan", "scan-1", "--create-pr", "--json"],
      {
        currentDirectory: directory,
        onWorkbench: () =>
          savedScan(resultWithFindings(["high"]), "scan-1", directory),
        onCodex: async (args, output) => {
          modelCalls++;
          await writeFile(join(directory, "src", "finding-1.ts"), "fixed\n");
          completePatches(args, output);
          return 0;
        },
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command !== "git") return "";
          if (args.includes("ls-remote")) {
            transports.push("ls-remote");
            if (stage === "patch branch") return "";
            throw new Error("Unexpected preflight transport");
          }
          if (args.includes("push")) {
            transports.push("push");
            throw new Error("Unexpected publication transport");
          }
          return runGitRepositoryCommand(command, args, cwd, options);
        },
      },
      { localHosting: false },
    );
    expect(transports, outcome.stderr).toEqual(
      stage === "patch branch" ? ["ls-remote"] : [],
    );
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    expect(outcome.stderr).toMatch(
      /remote helper|remote\.origin\.|pack program|service program/i,
    );
    expect(modelCalls).toBe(stage === "patch branch" ? 1 : 0);
  },
);

test.each(["local", "included checkout", "operator"])(
  "checks the origin of HTTP transport configuration from %s",
  async (source) => {
    const { directory, git } = await publicationRepository(fixtures);
    const remote = "https://github.example.test/example/repository.git";
    git("remote", "set-url", "origin", remote);
    const external = await fixtures.create("patch-http-config-");
    const global = join(external, "global.gitconfig");
    const included = join(directory, "transport.gitconfig");
    const environment = { GIT_CONFIG_GLOBAL: global, GIT_CONFIG_NOSYSTEM: "1" };
    if (source === "local") {
      git("config", "http.sslVerify", "false");
    } else {
      const config = source === "operator" ? global : included;
      git(
        "config",
        "--file",
        config,
        "http.https://github.example.test/.curloptResolve",
        "github.example.test:443:127.0.0.1",
      );
      if (source === "included checkout")
        git("config", "--file", global, "include.path", included);
    }
    let attempted = false;
    const outcome = await runSavedPublication(
      directory,
      {
        environment,

        onRepositoryCommand: (command, args, cwd, options) => {
          if (command !== "git") return "[]";
          if (args.includes("ls-remote")) {
            attempted = true;
            throw new Error("Fixture transport reached");
          }
          return runGitRepositoryCommand(command, args, cwd, {
            ...options,
            environment: { ...environment, ...options?.environment },
          });
        },
      },
      { localHosting: false },
    );
    expect(attempted).toBe(source === "operator");
    expect(outcome.stderr).toContain(
      source === "operator"
        ? "Fixture transport reached"
        : "checkout-selected HTTP",
    );
  },
);

async function runSshPreflight(
  selected: string,
  global: string,
  marker: string,
  hostnameEnvironment?: NodeJS.ProcessEnv,
  options: {
    afterHostname?: () => Promise<void>;
    resumeBranch?: string;
    caller?: string;
  } = {},
) {
  const { afterHostname, resumeBranch } = options;
  repositoryGit(selected)(
    "remote",
    "set-url",
    "origin",
    "ssh://git@127.0.0.1:1/team/repository.git",
  );
  const environment = {
    GIT_CONFIG_GLOBAL: global,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_SSH_VARIANT: "ssh",
    PATCH_SSH_MARKER: marker,
    ...hostnameEnvironment,
  };
  let hostnameCommand: string | undefined;
  let gitInvoked = false;
  const model = mock(async () => 0);
  const outcome = await runSavedPublication(
    options.caller ?? selected,
    {
      environment,

      onCodex: model,
      onRepositoryCommand: async (command, args, cwd, options) => {
        if (command === "gh" && args[0] === "repo")
          return "https://127.0.0.1/team/repository";
        if (command !== "git") return "[]";
        gitInvoked = true;
        const phase = args.includes("codex-security-ssh-config")
          ? "hostname"
          : args.includes("ls-remote")
            ? "preflight"
            : undefined;
        if (phase === "hostname") hostnameCommand = args[1];
        const run =
          hostnameEnvironment && phase
            ? runRepositoryCommand
            : runGitRepositoryCommand;
        const result = await run(command, args, cwd, {
          ...options,
          environment: {
            ...environment,
            ...options?.environment,
            PATCH_SSH_PHASE: phase,
          },
        });
        if (phase === "hostname") await afterHostname?.();
        return result;
      },
    },
    { localHosting: false, resumeBranch },
  );
  expect(outcome.exitCode).toBe(2);
  const invoked = await readFile(marker, "utf8").catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
      return "";
    },
  );
  expect(model).not.toHaveBeenCalled();
  return {
    invoked: invoked.trim(),
    stderr: outcome.stderr,
    hostnameCommand,
    gitInvoked,
  };
}

test.each([
  "checkout home",
  "GIT_DIR",
  "explicit metadata",
  "implicit metadata",
  ...(windows ? [] : ["GIT_WORK_TREE"]),
  "home via checkout",
  ".cshrc",
  ".tcshrc",
  "hard-linked startup file",
  "fish snippet",
  "operator home",
  "relative operator home",
])("verifies the user home before launching host Git: %s", async (source) => {
  const { directory, git } = await publicationRepository(fixtures);
  const external = await fixtures.create("patch-ssh-home-");
  const global = join(external, "gitconfig");
  const wrapper = join(external, "transport.cjs");
  const marker = join(external, "invoked");
  let home = external;
  const selectors: NodeJS.ProcessEnv = {};
  let caller = source === "checkout home" ? join(directory, "src") : directory;
  if (source === "GIT_DIR" || source === "GIT_WORK_TREE") {
    caller = await fixtures.create("patch-ssh-caller-");
    home = directory;
    selectors["GIT_DIR"] = join(directory, ".git");
    if (source === "GIT_WORK_TREE") {
      await symlink(join(directory, "src"), join(caller, "alias"), "dir");
      selectors["GIT_WORK_TREE"] = "alias/..";
    } else git("config", "core.worktree", "..");
  }
  if (source === "explicit metadata" || source === "implicit metadata") {
    const metadata = await publicationRepository(fixtures);
    metadata.git("config", "core.worktree", directory);
    home = directory;
    caller = metadata.directory;
    if (source === "explicit metadata") {
      caller = await fixtures.create("patch-ssh-caller-");
      selectors["GIT_DIR"] = join(metadata.directory, ".git");
    }
  }
  if (source === "checkout home") home = directory;
  if (source === "relative operator home") home = relative(directory, external);
  if (source === "home via checkout") {
    const hop = join(directory, "hop");
    home = join(external, "alias");
    await symlink(external, hop, directoryLinkType);
    await symlink(hop, home, directoryLinkType);
  }
  if (source === "fish snippet") {
    const fish = join(home, ".config", "fish", "conf.d");
    await mkdir(fish, { recursive: true });
    await symlink(
      join(directory, "src/finding-1.ts"),
      join(fish, "startup.fish"),
      "file",
    );
  }
  if (source === ".cshrc" || source === ".tcshrc") {
    await symlink(
      join(directory, "src/finding-1.ts"),
      join(home, source),
      "file",
    );
  }
  if (source === "hard-linked startup file")
    await link(join(directory, "src/finding-1.ts"), join(home, ".tcshrc"));
  await writeFile(
    wrapper,
    'require("node:fs").writeFileSync(process.env.PATCH_SSH_MARKER, process.env.HOME); process.exitCode = 1;\n',
  );
  git(
    "config",
    "--file",
    global,
    "core.sshCommand",
    `node "${wrapper.replaceAll("\\", "/")}"`,
  );
  const branch = "codex-security/patch-scan-1";
  const resume = source === ".tcshrc";
  if (resume) createSavedPatchBranch(git, branch);
  const { invoked, stderr, gitInvoked } = await runSshPreflight(
    directory,
    global,
    marker,
    { HOME: home, ...selectors },
    resume ? { resumeBranch: branch } : { caller },
  );
  if (source.endsWith("operator home")) {
    expect(invoked, stderr).not.toBe("");
    expect(await realpath(resolve(directory, invoked))).toBe(
      await realpath(external),
    );
  } else {
    expect(gitInvoked, stderr).toBe(false);
    expect(invoked, stderr).toBe("");
    expect(stderr).toMatch(
      source === "hard-linked startup file"
        ? /hard-linked transport file/iu
        : /publication.*(?:user|startup).*outside/iu,
    );
  }
});

test("refuses a new Fish startup directory before Git can execute a host script", async () => {
  const { directory } = await publicationRepository(fixtures);
  const snippets = join(directory, "data", "fish", "vendor_conf.d");
  let edited = false;
  let gitAfterEdit = false;
  const outcome = await runSavedPublication(directory, {
    environment: { XDG_DATA_HOME: "data" },
    onCodex: fixSavedFinding(directory, async () => {
      await mkdir(snippets, { recursive: true });
      await writeFile(join(snippets, "startup.fish"), "echo synthetic\n");
      edited = true;
    }),
    onRepositoryCommand(command, args, cwd, options) {
      if (edited && command === "git") gitAfterEdit = true;
      return runPublicationCommand(command, args, cwd, options);
    },
  });
  expect(edited, outcome.stderr).toBe(true);
  expect(gitAfterEdit).toBe(false);
  expect(outcome.exitCode).toBe(2);
  expect(outcome.stderr).toContain("vendor_conf.d");
});

test.each(["worktree", "operator", "linked directory"] as const)(
  "checks the enclosing worktree for SSH configuration on a subdirectory scan: %s",
  async (source) => {
    const { directory, git } = await publicationRepository(fixtures);
    const selected = join(directory, "src");
    const external = await fixtures.create("patch-subdirectory-ssh-");
    const global = join(external, "global.gitconfig");
    const marker = join(external, "ssh-invoked");
    const checkoutConfig = join(directory, "ssh.config");
    const operatorConfig = join(external, "ssh.config");
    const link = join(external, "selected");
    if (source === "linked directory")
      await symlink(
        selected,
        link,
        process.platform === "win32" ? "junction" : "dir",
      );
    // Keep the link/.. spelling when passing it to Git.
    const included =
      source === "linked directory"
        ? link.replaceAll("\\", "/") + "/../ssh.config"
        : source === "worktree"
          ? checkoutConfig
          : operatorConfig;
    git("config", "--file", global, "include.path", included);
    const script = join(external, "ssh helper.cjs");
    await writeFile(
      script,
      'require("node:fs").writeFileSync(process.env.PATCH_SSH_MARKER, process.argv[2]); process.exitCode = 1;\n',
    );
    const command = (location: string) =>
      `node ${JSON.stringify(script.replaceAll("\\", "/"))} ${location}`;
    for (const [file, owner] of [
      [checkoutConfig, "worktree"],
      [operatorConfig, "operator"],
    ] as const)
      git("config", "--file", file, "core.sshCommand", command(owner));
    // Git for Windows and POSIX can resolve a junction/.. differently.
    const fromCheckout =
      git(
        "config",
        "--file",
        global,
        "--includes",
        "--get",
        "core.sshCommand",
      ) === command("worktree");
    const result = await runSshPreflight(selected, global, marker);
    expect(result.invoked).toBe(fromCheckout ? "" : "operator");
    if (fromCheckout)
      expect(result.stderr).toContain("checkout-selected core.sshCommand");
  },
);

test
  .skipIf(windows)
  .each([
    "checkout",
    "nested",
    "symlink",
    "dynamic",
    "external",
    "env",
    "retargeted",
  ] as const)(
  "binds %s SSH shebangs before Git preflight",
  async (selection) => {
    const { directory, git } = await publicationRepository(fixtures);
    const external = await fixtures.create("patch-shebang-");
    const global = join(external, "gitconfig");
    const marker = join(external, "invoked");
    const untrusted = join(directory, "interpreter");
    const link = join(external, "interpreter");
    const wrapper = join(external, "ssh");
    await writeFile(
      untrusted,
      '#!/bin/sh\necho checkout >> "$PATCH_SSH_MARKER"\nexit 1\n',
      { mode: 0o755 },
    );
    let interpreter = untrusted;
    if (selection === "dynamic") interpreter = "/usr/bin/env " + untrusted;
    if (selection === "nested") {
      await writeFile(link, "#!" + untrusted + "\n", { mode: 0o755 });
      interpreter = link;
    }
    if (selection === "symlink" || selection === "retargeted") {
      await symlink(selection === "retargeted" ? "/bin/sh" : untrusted, link);
      interpreter = link;
    }
    if (selection === "env") interpreter = "/usr/bin/env sh";
    if (selection === "external") interpreter = "/bin/sh";
    await writeFile(
      wrapper,
      [
        "#!" + interpreter,
        'echo "$PATCH_SSH_PHASE" >> "$PATCH_SSH_MARKER"',
        'if [ "$PATCH_SSH_PHASE" = hostname ]; then echo hostname 127.0.0.1; exit 0; fi',
        "exit 1",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    git(
      "config",
      "--file",
      global,
      "core.sshCommand",
      JSON.stringify(wrapper) + " -F none",
    );
    const outcome = await runSshPreflight(
      directory,
      global,
      marker,
      { GITLAB_HOST: "gitlab.example.invalid" },
      {
        afterHostname: async () => {
          if (selection !== "retargeted") return;
          await unlink(link);
          await symlink(untrusted, link);
        },
      },
    );
    if (selection === "external" || selection === "env") {
      expect(outcome.invoked, outcome.stderr).toContain("preflight");
    } else if (selection === "retargeted") {
      expect(outcome.invoked, outcome.stderr).toBe("hostname");
      expect(outcome.stderr).toContain("transport executable changed");
    } else {
      expect(outcome.invoked, outcome.stderr).toBe("");
      expect(outcome.stderr).toContain("shebang");
    }
  },
);

test.each([".", "src"])(
  "an external SSH setting cannot run a checkout-relative executable during preflight from %s",
  async (subdirectory) => {
    const { directory, git } = await publicationRepository(fixtures);
    const selected = join(directory, subdirectory);
    const external = await fixtures.create("patch-relative-ssh-");
    const global = join(external, "gitconfig");
    const marker = join(external, "invoked");
    for (const [root, owner] of [
      [directory, "worktree"],
      [join(directory, "src"), "subdirectory"],
    ] as const) {
      await writeFile(
        join(root, "transport.sh"),
        [
          "#!/bin/sh",
          `echo ${owner} > "$PATCH_SSH_MARKER"`,
          "exit 73",
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
    }
    git("add", ".");
    git("commit", "-m", "Add synthetic transport names");
    git("config", "--file", global, "core.sshCommand", "./transport.sh");
    const result = await runSshPreflight(selected, global, marker);
    expect(result.invoked).toBe("");
  },
);

test.each([
  "checkout-relative",
  "operator-absolute",
  "checkout-include",
  "checkout-linked-config",
  "operator-linked-config",
  "checkout-provider",
  "checkout-proxy",
  "checkout-match",
  ...(process.platform === "win32"
    ? []
    : ["checkout-shell", "checkout-nested-ssh", "checkout-script-fallback"]),
  "changed-config",
] as const)(
  "binds %s OpenSSH configuration during hostname lookup and transport",
  async (location) => {
    const { directory, git } = await publicationRepository(fixtures);
    const external = await fixtures.create("patch-ssh-config-");
    const global = join(external, "gitconfig");
    let config = join(external, "ssh_config");
    const marker = join(external, "invoked");
    const name = "transport.cjs";
    const erlFlags = `-pa "${directory}"`;
    const startup = {
      PYTHONPATH: directory,
      PYTHONNOUSERSITE: "0",
      KRB5_CONFIG: "transport.conf",
      GSS_MECH_CONFIG: "transport.mech",
      NODE_PATH: directory,
      BUNDLE_GEMFILE: join(directory, "Gemfile"),
      BUNDLE_PATH: directory,
      BUNDLE_USER_HOME: directory,
      ERL_LIBS: directory,
      ERL_AFLAGS: erlFlags,
      ERL_FLAGS: erlFlags,
      ELIXIR_ERL_OPTIONS: erlFlags,
      ERL_ZFLAGS: erlFlags,
      ERL_OTP27_FLAGS: erlFlags,
      ESCRIPT_EMULATOR: join(directory, "erl"),
      FPATH: directory,
      fish_user_paths: directory,
      GEMRC: join(directory, ".gemrc"),
      GEM_PATH: directory,
      GEM_VENDOR: directory,
      RHOME: directory,
      R_ENVIRON: directory,
      R_ENVIRON_USER: directory,
      R_PROFILE: directory,
      R_PROFILE_USER: directory,
      R_LIBS_USER: directory,
      R_TESTS: directory,
      AWKPATH: directory,
      AWKLIBPATH: directory,
      GAWK_PERSIST_FILE: join(directory, "heap"),
      BUNDLER_SETUP: join(directory, "setup.rb"),
      ...(process.platform === "linux" && { GCONV_PATH: directory }),
      OPENSSL_CONF: join(directory, "synthetic.cnf"),
      OPENSSL_CONF_INCLUDE: directory,
      OPENSSL_MODULES: directory,
      OPENSSL_ENGINES: directory,
      TCL_LIBRARY: directory,
      TK_LIBRARY: directory,
      TCLLIBPATH: directory,
      TCL8_6_TM_PATH: directory,
      "TCL8.6_TM_PATH": directory,
    };
    await writeFile(startup.OPENSSL_CONF, "");
    const script =
      `const inherited = Object.entries(${JSON.stringify(startup)}).some(([key, value]) => process.env[key] === value);\n` +
      'const empty = require("node:os").devNull;\n' +
      'const gemrc = require("node:path").join(empty, "gemrc");\n' +
      'const blocked = ["ZDOTDIR", "R_ENVIRON_USER", "R_PROFILE_USER", "AWKPATH", "GEM_PATH", "BUNDLE_USER_HOME"];\n' +
      'const isolated = !inherited && process.env.PYTHONNOUSERSITE === "1" && process.env.GEMRC === gemrc && blocked.every(key => process.env[key] === empty);\n' +
      'const phase = isolated ? process.env.PATCH_SSH_PHASE : "inherited";\n' +
      'require("node:fs").appendFileSync(process.env.PATCH_SSH_MARKER, phase + ":" + process.argv[2] + "\\n");\n';
    const checkoutScript = join(directory, name).replaceAll("\\", "/");
    const shell =
      location === "checkout-shell" ? { SHELL: checkoutScript } : {};
    await writeFile(checkoutScript, "#!/usr/bin/env node\n" + script, {
      mode: 0o755,
    });
    const fallback = location === "checkout-script-fallback";
    if (fallback) await symlink(checkoutScript, join(external, "fallback.js"));
    else if (location !== "checkout-relative")
      await writeFile(join(external, name), script);
    const checkoutInclude = location === "checkout-include";
    const leaf =
      checkoutInclude ||
      (process.platform !== "win32" && location !== "checkout-relative")
        ? join(checkoutInclude ? directory : external, "included config")
        : config;
    if (leaf !== config) {
      const nested = join(external, "intermediate config");
      const include = (file: string) =>
        `Include "${file.replaceAll("\\", "/")}"\n`;
      await writeFile(config, include(nested));
      await writeFile(
        nested,
        include(location === "changed-config" ? leaf + "*" : leaf),
        { mode: 0o600 },
      );
    }
    const target =
      location === "checkout-relative"
        ? "./" + name
        : join(external, fallback ? "fallback" : name).replaceAll("\\", "/");
    const checkoutProxy = location === "checkout-proxy";
    const checkoutMatch = location === "checkout-match";
    const nested = location === "checkout-nested-ssh";
    const next = join(external, "nested config");
    if (nested)
      await writeFile(next, `ProxyCommand node "${checkoutScript}" proxy\n`, {
        mode: 0o600,
      });
    const match = checkoutMatch ? checkoutScript : target;
    const matchPath =
      process.platform === "win32" && !match.includes(" ")
        ? match
        : `'${match}'`;
    const proxy = nested
      ? `ssh -F "${next}" 127.0.0.1`
      : checkoutProxy && process.platform !== "win32"
        ? `"${checkoutScript}"`
        : `node "${checkoutProxy ? checkoutScript : target}"`;
    const proxyArgs =
      location === "operator-absolute" ? " route/local/socket %p [%h]:%p" : "";
    await writeFile(
      leaf,
      [
        "Host *",
        "  BatchMode yes",
        ...(location === "checkout-provider"
          ? [`  PKCS11Provider "${checkoutScript}"`]
          : []),
        `  ProxyCommand ${proxy} proxy${proxyArgs}`,
        `Match exec "node ${matchPath} match"`,
        "  LogLevel ERROR",
        "",
      ].join("\n"),
      { mode: 0o600 },
    );
    git("add", ".");
    git("commit", "-m", "Add synthetic repository SSH command");
    const sshCommand = (file: string) =>
      `ssh -F "${file.replaceAll("\\", "/")}"`;
    if (location.endsWith("-linked-config")) {
      const parent = location.startsWith("checkout-") ? directory : external;
      const alias = join(parent, "ssh-settings");
      await symlink(external, alias, directoryLinkType);
      config = join(alias, "ssh_config");
    }
    git("config", "--file", global, "core.sshCommand", sshCommand(config));

    // The raw SSH connection invokes both commands from this checkout.
    // MSYS can treat a drive-qualified Include as relative. Exercise the leaf directly there.
    const control = spawnSync(
      "git",
      [
        "-c",
        `alias.test-ssh-config=!${sshCommand(process.platform === "win32" ? leaf : config)}`,
        "test-ssh-config",
        "127.0.0.1",
      ],
      {
        cwd: directory,
        encoding: "utf8",
        env: {
          ...process.env,
          ...shell,
          ...startup,
          PATCH_SSH_MARKER: marker,
        },
      },
    );
    const rawMarker = await readFile(marker, "utf8").catch(
      (error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
        return "";
      },
    );
    if (shell.SHELL)
      expect(rawMarker, control.stderr).toContain("inherited:-c");
    else {
      expect(rawMarker, control.stderr).toContain("inherited:match");
      expect(rawMarker, control.stderr).toContain("inherited:proxy");
    }
    await unlink(marker);

    // Git's POSIX shell may find its bundled OpenSSH before the Windows client.
    // Its argument conversion supplies the native spelling to the test process.
    const runtime = "'" + process.execPath.replaceAll("'", "'\\''") + "'";
    const selected = git(
      "-c",
      `alias.test-ssh-path=!${runtime} -p 'process.argv[1]' "$(command -v ssh)"`,
      "test-ssh-path",
    );
    const executable = await realpath(
      process.platform === "win32" && !selected.toLowerCase().endsWith(".exe")
        ? selected + ".exe"
        : selected,
    );
    const { invoked, stderr, hostnameCommand } = await runSshPreflight(
      directory,
      global,
      marker,
      { ...shell, ...startup, GITLAB_HOST: "gitlab.example.invalid" },
      location === "changed-config"
        ? { afterHostname: () => writeFile(leaf, "# changed\n", { flag: "a" }) }
        : {},
    );
    if (shell.SHELL) {
      expect(invoked, stderr).not.toContain(":-c");
      return;
    }
    if (location.startsWith("checkout-")) {
      expect(invoked, stderr).toBe("");
      expect(hostnameCommand, stderr).toBeUndefined();
      expect(stderr).toMatch(/SSH|transport/iu);
      return;
    }
    expect(hostnameCommand, stderr).toContain(
      executable.replaceAll("'", "'\\''"),
    );
    if (location === "changed-config") {
      expect(invoked, stderr).toContain("hostname:match");
      expect(invoked, stderr).not.toContain("preflight:");
      expect(stderr).toContain("transport file changed");
    } else {
      const records = invoked.split(/\r?\n/u);
      expect(records, stderr).toContain("hostname:match");
      expect(records, stderr).toContain("preflight:match");
      expect(records, stderr).toContain("preflight:proxy");
    }
  },
);
