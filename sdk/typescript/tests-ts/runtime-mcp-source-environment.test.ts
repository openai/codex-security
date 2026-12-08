import { expect, test } from "bun:test";
import { resolve } from "node:path";

const sandboxSource = new URL(
  "../../../plugins/codex-security/mcp-app/src/deep-scan/parent-sandbox.ts",
  import.meta.url,
);
const { resolveDeepWorkerParentSandbox } = await import(sandboxSource.href);

test("Windows workers use the repository from the MCP environment only with a matching parent read grant", () => {
  const source = resolve("selected source [fixture]");
  const previous = process.env["CODEX_SECURITY_REPOSITORY"];
  process.env["CODEX_SECURITY_REPOSITORY"] = source;
  try {
    function sourceReadRoot(grant: string) {
      const permissionProfile = {
        type: "managed",
        file_system: {
          type: "restricted",
          entries: [
            {
              path: { type: "special", value: { kind: "root" } },
              access: "read",
            },
            { path: { type: "path", path: grant }, access: "read" },
          ],
        },
      };
      return resolveDeepWorkerParentSandbox({
        _meta: { "codex/sandbox-state-meta": { permissionProfile } },
      }).sourceReadRoot;
    }
    expect(sourceReadRoot(source)).toBe(
      process.platform === "win32" ? source : undefined,
    );
    expect(sourceReadRoot(resolve("another source"))).toBeUndefined();
  } finally {
    if (previous === undefined) delete process.env["CODEX_SECURITY_REPOSITORY"];
    else process.env["CODEX_SECURITY_REPOSITORY"] = previous;
  }
});
