import { readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { dependencies } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "large-finding-");

test.each(["validate", "patch", "verify-fix"])(
  "%s reads a complete oversized finding file",
  async (command) => {
    const repository = await temporaryDirectory();
    const original = join(repository, "finding with spaces.json");
    const finding = JSON.stringify(
      { evidence: "x".repeat(1 << 20), tail: "Last evidence" },
      null,
      2,
    );
    const answer = "Reviewed last evidence.";
    await writeFile(original, finding);
    let path = "";
    const { stdout } = await expectCliExit(0, [command, original], {
      ...dependencies({
        onCodex: async (_args, output, _environment, input) => {
          const prompt = output?.appServer?.prompt ?? input!;
          expect(prompt.length).toBeLessThan(1 << 20);
          path = JSON.parse(prompt.match(/^".+"$/m)![0]);
          // The file must outlive the asynchronous worker call.
          await Promise.resolve();
          expect(await readFile(path, "utf8")).toBe(finding);
          output!.stdout.write(
            command === "verify-fix"
              ? JSON.stringify({
                  results: [
                    { id: "finding-1", status: "fixed", evidence: answer },
                  ],
                })
              : answer,
          );
          return 0;
        },
      }),
      currentDirectory: () => repository,
    });
    expect(stdout).toContain(answer);
    await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
    expect(await readFile(original, "utf8")).toBe(finding);
  },
);
