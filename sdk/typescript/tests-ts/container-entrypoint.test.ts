import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { existsSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { delimiter, join } from "node:path";
import { describe, expect, test } from "bun:test";

const testPosix = process.platform === "win32" ? test.skip : test;
function dockerScript(name: string): string {
  const canonical = join(import.meta.dir, "..", "..", "..", "docker", name);
  return existsSync(canonical)
    ? canonical
    : join(import.meta.dir, "..", "public-repo", "docker", name);
}
const entrypoint = dockerScript("entrypoint.sh");
async function runEntrypoint(
  args: readonly string[],
  overrides: Record<string, string> = {},
  command = "printf '%s\\n' \"$@\"",
): Promise<SpawnSyncReturns<string>> {
  await using temp = await scopedTemporaryDirectory(
    "codex-security-container-entrypoint-",
  );
  const root = temp.path;
  await writeFile(join(root, "codex-security"), `#!/bin/sh\n${command}\n`, {
    mode: 0o755,
  });

  return spawnSync("sh", [entrypoint, ...args], {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      GH_TOKEN: "",
      GITHUB_TOKEN: "",
      PATH: `${root}${delimiter}${process.env["PATH"] ?? ""}`,
      ...overrides,
    },
    timeout: 10_000,
  });
}

describe("customer container entrypoint", () => {
  const options = [
    "--format",
    "json",
    "bulk-scan",
    "--mode",
    "deep",
    "--workers",
    "2",
    "--max-cost",
    "12.50",
    "--max-total-cost",
    "30",
    "--config",
    "settings.json",
    "-c",
    "extra.json",
    "--validation-prompt-file",
    "validate.md",
    "--scan-prompt-file",
    "scan.md",
    "--post-scan-prompt-file",
    "post.md",
    "--output-dir=/output",
  ];

  testPosix(
    "passes CSV arguments through unchanged, including after options, without injecting sandbox settings",
    async () => {
      for (const args of [
        [...options, "/input/repo list.csv"],
        [
          "bulk-scan",
          "bulk-scan",
          "--codex",
          "features.use_legacy_landlock=false",
        ],
        ["bulk-scan", "--help"],
        ["--version"],
      ]) {
        const result = await runEntrypoint(args);
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toBe(args.join("\n") + "\n");
      }
    },
  );

  testPosix(
    "rejects bulk discovery before invoking the CLI, even with positional-looking option values",
    async () => {
      for (const [args, message] of [
        [["bulk-scan"], "interactive discovery is not supported"],
        [options, "interactive discovery is not supported"],
        [
          ["bulk-scan", "--output-dir", "--", "--help"],
          "does not support the -- option terminator",
        ],
        [
          ["bulk-scan", "repo.csv", "--", "--help"],
          "does not support the -- option terminator",
        ],
      ] as const) {
        const result = await runEntrypoint(args);
        expect(result.status).toBe(2);
        expect(result.stdout).toBe("");
        expect(result.stderr).toContain(message);
      }
    },
  );
  testPosix(
    "appends authentication settings after existing Git configuration",
    async () => {
      for (const count of [0, 129]) {
        const entries = Array.from({ length: count }, (_, index) => [
          `fixture.setting${index}`,
          `synthetic-value-${index}`,
        ]);
        const configuration = Object.fromEntries(
          entries.flatMap(([key, value], index) => [
            [`GIT_CONFIG_KEY_${index}`, key],
            [`GIT_CONFIG_VALUE_${index}`, value],
          ]),
        );
        const result = await runEntrypoint(
          ["--version"],
          {
            GH_TOKEN: "synthetic-token",
            CODEX_SECURITY_GIT_HOST: "git.example.test",
            GIT_CONFIG_COUNT: count ? String(count) : "",
            GIT_CONFIG_NOSYSTEM: "1",
            GIT_CONFIG_GLOBAL: "/dev/null",
            GIT_CONFIG_PARAMETERS: "",
            ...configuration,
          },
          "printf '%s\\n' \"$GIT_CONFIG_COUNT\"\nexec git config --get-regexp '^(fixture|credential|url)\\.'",
        );

        expect(result.status).toBe(0);
        expect(result.stderr).toBe("");
        expect(result.stdout).toBe(
          [
            String(count + 2),
            ...entries.map(([key, value]) => `${key} ${value}`),
            "credential.https://git.example.test.helper /usr/local/bin/codex-security-git-credential",
            "url.https://git.example.test/.insteadof git@git.example.test:",
            "",
          ].join("\n"),
        );
      }
    },
  );

  testPosix(
    "appends within Git's integer limit without wrapping existing indices",
    async () => {
      const result = await runEntrypoint(
        [],
        {
          GITHUB_TOKEN: "synthetic-token",
          CODEX_SECURITY_GIT_HOST: "git.example.test",
          GIT_CONFIG_COUNT: "2147483645",
          GIT_CONFIG_KEY_0: "fixture.original",
          GIT_CONFIG_VALUE_0: "original-value",
        },
        'printf \'%s\\n\' "$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_KEY_2147483645" "$GIT_CONFIG_VALUE_2147483645" "$GIT_CONFIG_KEY_2147483646" "$GIT_CONFIG_VALUE_2147483646"',
      );

      expect(result.status).toBe(0);
      expect(result.stderr).toBe("");
      expect(result.stdout).toBe(
        [
          "2147483647",
          "fixture.original",
          "original-value",
          "credential.https://git.example.test.helper",
          "/usr/local/bin/codex-security-git-credential",
          "url.https://git.example.test/.insteadOf",
          "git@git.example.test:",
          "",
        ].join("\n"),
      );
    },
  );

  testPosix(
    "rejects invalid or overflowing Git counts before starting the CLI",
    async () => {
      for (const count of [
        "-1",
        "01",
        "1+1",
        "2147483646",
        "18446744073709551616",
      ]) {
        const result = await runEntrypoint(["--version"], {
          GH_TOKEN: "synthetic-token",
          GIT_CONFIG_COUNT: count,
        });

        expect(result.status).toBe(2);
        expect(result.stdout).toBe("");
        expect(result.stderr).toContain("GIT_CONFIG_COUNT");
      }
    },
  );

  testPosix(
    "rejects invalid credential hosts with a large Git count",
    async () => {
      const result = await runEntrypoint(["--version"], {
        GH_TOKEN: "synthetic-token",
        CODEX_SECURITY_GIT_HOST: "git.example.test/path",
        GIT_CONFIG_COUNT: "129",
      });

      expect(result.status).toBe(2);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain("must be a valid hostname");
    },
  );
});
