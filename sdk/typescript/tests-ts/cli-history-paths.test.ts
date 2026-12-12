import { mkdir, mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, mock } from "bun:test";
import { estimateTokenCount, sliceByTokens } from "tokenx";
import { main } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import { captureCli } from "./support/cli-run.js";

test.skipIf(process.platform !== "win32")(
  "rejects an aliased Windows scan root before querying history",
  async () => {
    const root = await realpath(
      await mkdtemp(join(tmpdir(), "codex-security-history-root-alias-")),
    );
    try {
      const scanRoot = join(root, "history");
      const ambiguous = join(root, "history.");
      await Promise.all([mkdir(scanRoot), mkdir(ambiguous)]);
      expect(await realpath(scanRoot)).not.toBe(await realpath(ambiguous));
      const onWorkbench = mock(() => {
        return { scans: [] };
      });
      const stderr = captureCli(main, "stderr");

      expect(
        await stderr.run(
          ["scans", "list", "--scan-root", ambiguous],
          dependencies({
            currentDirectory: root,
            onWorkbench,
          }),
        ),
      ).toBe(2);
      expect(onWorkbench).toHaveBeenCalledTimes(0);
      expect(stderr.text()).toContain("Windows-ambiguous components");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  },
);

test("Markdown history escapes imported terminal sequences while JSON preserves them", async () => {
  const title = "Imported\x1b[2K\r\nsk-proj-SYNTHETIC_KEY";
  const deps = dependencies({
    onWorkbench: () => ({
      scans: [{ targetSummary: title, scanId: "scan-id" }],
    }),
  });
  for (const extra of [[], ["--full-output"], ["--filter-output", "scans"]]) {
    const cli = captureCli(main, "stdout");
    expect(
      await cli.run(["scans", "list", "--format=md", ...extra], deps),
    ).toBe(0);
    expect(cli.text()).not.toContain("\x1b[2K");
    expect(cli.text()).not.toContain("\nsk-proj");
    expect(cli.text()).toContain("sk-proj-SYNTHETIC_KEY");
  }
  const cli = captureCli(main, "stdout");
  expect(await cli.run(["scans", "list", "--json"], deps)).toBe(0);
  expect(JSON.parse(cli.text()).scans[0].targetSummary).toBe(title);
});

test("Markdown windows count escaped history labels and preserve multiline prose", async () => {
  const scan = {
    scanId: "scan-id",
    title: "Before\t\nAfter",
    summary: "First line\n\tSecond line",
  };
  const deps = dependencies({ onWorkbench: () => ({ scan }) });
  const field = async (name: string, ...flags: string[]) => {
    const cli = captureCli(main, "stdout");
    expect(
      await cli.run(
        [
          "scans",
          "show",
          scan.scanId,
          "--format=md",
          "--filter-output",
          name,
          ...flags,
        ],
        deps,
      ),
    ).toBe(0);
    return cli.text().trimEnd();
  };
  expect(await field("summary")).toBe(scan.summary);
  const title = await field("title");
  expect(title).toBe("Before\\u0009\\u000aAfter");
  const tokens = estimateTokenCount(title);
  expect(await field("title", "--full-output", "--token-count")).toBe(
    String(tokens),
  );
  const page = await field("title", "--token-limit", "2");
  expect(page).toStartWith(sliceByTokens(title, 0, 2));
  expect(page).toContain(`0–2 of ${tokens}`);
});
