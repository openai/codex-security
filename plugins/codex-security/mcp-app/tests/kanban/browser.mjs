// Optional real-browser regression. NODE_PATH may point to an existing
// @playwright/test installation with Chromium. See TESTING.md.
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startStandalone } from "../../src/kanban/standalone.ts";
import { Client } from "../../src/kanban/client.ts";

const { chromium, expect } = createRequire(import.meta.url)("@playwright/test");

test(
  "an interrupted submission is saved once and its history follows ticket privacy",
  { timeout: 60_000 },
  async (t) => {
    const browser = await chromium.launch();
    t.after(() => browser.close());
    const data = await mkdtemp(join(tmpdir(), "kanban-browser-"));
    const { url, close } = await startStandalone({
      listen: "127.0.0.1:0",
      data,
      token: "write",
      viewerToken: "read",
    });
    t.after(async () => {
      await close();
      await rm(data, { recursive: true });
    });
    const api = new Client(url, "write");
    const { id } = await api.call("board-save", {
      request_id: "setup",
      board: {
        name: "Archive review",
        stages: [
          { name: "Review", prompt: "Read each extraction path." },
          {
            name: "Independent validation",
            prompt: "Reproduce on a clean checkout.",
            confidential: true,
          },
          { name: "Done", final: true },
        ],
      },
    });
    const errors = [];
    async function page(password) {
      const context = await browser.newContext({
        httpCredentials: { username: "fixture", password },
      });
      await context.route("**/*", (route) => {
        if (new URL(route.request().url()).origin === url)
          return route.continue();
        errors.push(route.request().url());
        return route.abort();
      });
      const p = await context.newPage();
      p.on("pageerror", (e) => errors.push(e.message));
      return p;
    }
    const base = `${url}/boards/${id}`;
    const editor = await page("write"),
      reader = await page("read");
    await editor.goto(base);
    await editor.getByRole("button", { name: "New ticket" }).click();
    const dialog = editor.getByRole("dialog", { name: "New ticket" });
    const assignment =
      "\n# Evidence\n\nCheck $n < 10$ against [notes](notes.txt).\n\n" +
      '[Entry](#file%20"><img>) [Top](#) [Unsafe](javascript:alert%281%29)\n' +
      "[Literal](#café:50%) [Encoded](#caf%c3%a9%3A50%25) [Passage](#:~:text=archive,paths)\n";
    await dialog.getByLabel("Title").fill("Check archive paths");
    await dialog.getByLabel("Assignment", { exact: true }).fill(assignment);
    await dialog.getByLabel("Add files").setInputFiles({
      name: "notes.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("Example input."),
    });
    const bodies = [];
    await editor.route("**/api/create", async (route) => {
      bodies.push(route.request().postData());
      if (bodies.length > 1) return route.continue();
      assert.equal((await route.fetch()).status(), 200);
      return route.abort();
    });
    await dialog.getByRole("button", { name: "Create ticket" }).click();
    await dialog.getByRole("button", { name: "Retry request" }).click();
    await expect(editor.locator("#overview math")).toBeVisible();
    assert.equal(bodies.length, 2);
    assert.equal(bodies[0], bodies[1]);
    assert.equal((await api.call("find", { board_id: id })).length, 1);

    const detail = editor.url();
    await reader.setViewportSize({ width: 390, height: 844 });
    await reader.goto(detail);
    await t.test(
      "a fragment with markup stays in the current ticket",
      async () => {
        const markdown = reader.locator("#overview .markdown");
        const link = (name) =>
          markdown.getByRole("link", { name, exact: true });
        const hash = "#file%20%22%3E%3Cimg%3E";
        await expect(link("Entry")).toHaveAttribute("href", hash);
        await expect(link("Top")).toHaveAttribute("href", "#");
        await expect(markdown.locator("img")).toHaveCount(0);
        await expect(
          markdown.getByText("Unsafe", { exact: true }),
        ).toBeVisible();
        await expect(link("Unsafe")).toHaveCount(0);
        await link("Entry").click();
        await expect(reader).toHaveURL(new URL(hash, detail).href);
      },
    );
    await t.test(
      "literal and encoded anchors reach the same heading",
      async () => {
        const link = (name) => reader.getByRole("link", { name, exact: true });
        await expect(link("Passage")).toHaveAttribute(
          "href",
          "#:~:text=archive,paths",
        );
        await reader.locator("#overview .markdown h1").evaluate((heading) => {
          heading.id = "café:50%";
        });
        for (const name of ["Literal", "Encoded"]) {
          await link("Top").click();
          await expect(reader.locator(":target")).toHaveCount(0);
          await link(name).click();
          await expect(reader.locator("h1:target")).toHaveText("Evidence");
        }
      },
    );
    await expect(
      reader.getByRole("button", { name: "Edit ticket" }),
    ).toHaveCount(0);
    assert.equal(
      await reader.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      true,
    );
    const file = await reader
      .locator(".file-actions")
      .getByRole("link", { name: "View" })
      .getAttribute("href");
    const download = () => reader.request.get(new URL(file, url).href);
    assert.equal(await (await download()).text(), "Example input.");

    await editor.getByRole("button", { name: "Edit ticket" }).click();
    const form = editor.getByRole("dialog", { name: "Edit ticket" });
    await expect(form.getByLabel("Assignment", { exact: true })).toHaveValue(
      assignment,
    );
    await form.getByLabel("Stage").selectOption("Independent validation");
    await form.getByRole("button", { name: "Save changes" }).click();
    await expect(editor.locator(".ticket-meta")).toContainText("Revision 2");

    assert.equal((await download()).status(), 404);
    assert.equal((await reader.goto(detail + "?revision=1")).status(), 404);
    await reader.goto(base);
    await expect(reader.locator(".kanban-board")).not.toContainText(
      "Independent validation",
    );
    await expect(reader.locator(".ticket-card")).toHaveCount(0);
    assert.deepEqual(errors, []);
  },
);
