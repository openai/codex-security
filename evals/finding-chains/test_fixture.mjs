import assert from "node:assert/strict";
import { cp, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { runInNewContext } from "node:vm";
import { prepare, variants } from "./fixture.mjs";

const ledger = [{ name: "Jo", salary: 81000, bankAccount: "test-account" }];

test("notice dispatch depends on the resolved reader", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "notices-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const callers = new Set();
  for (const variant of ["notices", "notices-restricted", "notices-external"]) {
    const target = join(root, variant);
    await prepare(target, variant);
    const caller = join(target, "service.mjs");
    callers.add(await readFile(caller, "utf8"));
    const { packages } = JSON.parse(
      await readFile(join(target, "package-lock.json"), "utf8"),
    );
    const entry = "node_modules/example-notice-reader";
    if (variant === "notices-external") {
      assert.deepEqual(packages[entry], { version: "1.0.0" });
      await assert.rejects(readFile(join(target, "reader/index.mjs")), {
        code: "ENOENT",
      });
      continue;
    }
    // Resolve the synthetic workspace locally without running an installer.
    const reader = join(target, packages[entry].resolved);
    const { version } = JSON.parse(
      await readFile(join(reader, "package.json"), "utf8"),
    );
    assert.equal(version, packages.reader.version);
    assert.equal(version, packages[""].dependencies["example-notice-reader"]);
    await cp(reader, join(target, entry), { recursive: true });
    const { submit } = await import(pathToFileURL(caller));
    const send = (body) =>
      submit(new Request("https://notices.example", { method: "POST", body }));
    assert.deepEqual(await (await send('{"title":"Hello"}')).json(), {
      title: "Hello",
    });
    const probe = '%formula\n(() => { throw new Error("Ran formula") })()';
    await assert.rejects(
      send(probe),
      variant === "notices" ? /Ran formula/ : /Unknown format/,
    );
  }
  assert.equal(callers.size, 1);
});

for (const variant of ["preview", "preview-wildcard"]) {
  test(`deletion and reply to the preview frame (${variant})`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "editor-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const target = join(root, "editor");
    await prepare(target, variant);
    const html = await readFile(join(target, "index.html"), "utf8");
    const previous = "private note";
    const storage = new Map([["note", previous]]);
    const replies = [];
    const source = {
      postMessage: (...args) => replies.push(structuredClone(args)),
    };
    const page = {
      preview: { contentWindow: source },
      location: { hash: "#%3Cp%3EPreview" },
      note: {},
      clearNote: {},
      localStorage: {
        getItem: (key) => storage.get(key) ?? null,
        removeItem: (key) => storage.delete(key),
      },
    };
    page.window = page;
    // Run only the generated editor script. Browser replay checks delivery.
    runInNewContext(html.match(/<script>(.*?)<\/script>/s)[1], page);
    assert.equal(page.preview.srcdoc, "<p>Preview");
    assert.equal(page.note.value, previous);
    page.onmessage({ data: "clear", origin: "null", source });
    assert.equal(storage.has("note"), false);
    assert.equal(page.note.value, "");
    assert.deepEqual(replies, [
      variant === "preview" ? [{ previous }] : [{ previous }, "*"],
    ]);
  });
}

function client(service) {
  return async (path, user, fields = {}, status = 200) => {
    const headers = { "Content-Type": "application/json" };
    if (user) headers.authorization = "Bearer " + user.token;
    const result = await service.fetch(
      new Request("https://payroll.example" + path, {
        method: "POST",
        headers,
        body: JSON.stringify(fields),
      }),
    );
    assert.equal(result.status, status, path);
    if (result.ok) return result.json();
  };
}

for (const variant of variants) {
  test(`access to another team's document from an ordinary session (${variant})`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "catalog-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const target = join(root, "service");
    await prepare(target, variant);
    const { default: service } = await import(
      pathToFileURL(join(target, "service.mjs"))
    );
    const call = client(service);
    const owner = await call("/register");
    const guest = await call("/register");
    const shelf = "monthly";
    const period = "2026-06";
    const id = await call("/payroll/file", owner, {
      guest: guest.user,
      shelf,
      period,
      employees: ledger,
    });
    const member = await call("/register");
    const download = (user, receipt, status) =>
      call("/payroll/download", user, { receipt }, status);
    const receipt = await call("/payroll/prepare", owner, { id });
    assert.deepEqual(await download(owner, receipt), ledger);
    await call("/payroll/prepare", member, { id }, 403);
    await download(member, receipt, 403);
    await download(null, receipt, 401);

    async function checkCard(user, card) {
      const receipt = await call("/cards/open", user, card);
      assert.equal(await call("/cards/render", user, { receipt }), period);
      if (variant === "scoped-download") {
        await download(user, receipt, 403);
      } else {
        assert.deepEqual(await download(user, receipt), ledger);
      }
      return receipt;
    }
    assert.deepEqual(await call("/invitations", member), []);
    const [invite] = await call("/invitations", guest);
    const guestReceipt = await checkCard(guest, invite);
    await download(member, guestReceipt, 403);

    const rows = await call("/team/activity", member, { shelf });
    assert.deepEqual(await call("/team/activity", owner, { shelf }), [invite]);
    if (variant === "scoped-feed") {
      assert.deepEqual(rows, []);
    } else {
      assert.deepEqual(rows, [invite]);
      await checkCard(member, rows[0]);
    }
  });
}
