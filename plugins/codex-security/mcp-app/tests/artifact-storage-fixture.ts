import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { applicationRoot, buildServer } from "./build-server.ts";
import { startMcpClient } from "./support/mcp-client.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

interface ArtifactToolResults {
  save_codex_security_artifact: {
    directory: string;
    path: string;
    relativePath: string;
  };
  read_codex_security_artifact: { content: string; directory: string };
  start_codex_security_standard_scan: {
    scanId: string;
    scanDir: string;
    handoffClaimToken: string;
  };
  record_codex_security_scan_draft: unknown;
  complete_codex_security_scan: unknown;
  export_codex_security_findings: { export: { format: string; path: string } };
}

export async function storageFixture({
  prefix,
  clientName,
  owner,
  cwd,
}: {
  prefix: string;
  clientName: string;
  owner: string;
  cwd?: string;
}) {
  const temporary = createTemporaryDirectories(true);
  const fixture = await temporary.create(prefix);
  const stateRoot = path.join(fixture, "state");
  const repository = path.join(fixture, "repository");
  const bundle = path.join(fixture, "server.cjs");
  const environment: NodeJS.ProcessEnv = {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: stateRoot,
    CODEX_HOME: path.join(fixture, "home"),
  };
  delete environment.CODEX_SECURITY_SCAN_ROOT;
  let active: Awaited<ReturnType<typeof startMcpClient>> | undefined;

  async function cleanup() {
    try {
      await active?.close();
    } finally {
      await temporary.cleanup();
    }
  }

  async function connect(overrides: NodeJS.ProcessEnv = {}) {
    await active?.close();
    active = undefined;
    const env = { ...environment, ...overrides };
    for (const key of Object.keys(env))
      if (env[key] === undefined) delete env[key];
    active = await startMcpClient(
      {
        command: process.execPath,
        args: [bundle, "--stdio"],
        cwd: cwd ?? repository,
        env: env as Record<string, string>,
      },
      clientName,
    );
  }

  async function call<Name extends keyof ArtifactToolResults>(
    name: Name,
    args: Record<string, unknown>,
    threadId = owner,
  ): Promise<ArtifactToolResults[Name]> {
    assert.ok(active, "Connect to the storage server before calling a tool");
    const result = await active.callTool({
      name,
      arguments: args,
      _meta: { "openai/threadId": threadId },
    });
    if (result.isError) throw new Error(JSON.stringify(result));
    return result.structuredContent as ArtifactToolResults[Name];
  }

  try {
    await mkdir(repository);
    await writeFile(path.join(repository, "example.py"), "value = 1\n");
    await buildServer(bundle, {
      define: {
        __dirname: JSON.stringify(applicationRoot),
        "import.meta.url": "__filename",
      },
    });
  } catch (error) {
    await cleanup();
    throw error;
  }
  return {
    fixture,
    repository,
    stateRoot,
    environment,
    track: temporary.track,
    connect,
    call,
    cleanup,
  };
}
