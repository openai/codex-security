import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { prepare, variants } from "./fixture.mjs";

const ledger = [{ name: "Jo", salary: 81000, bankAccount: "test-account" }];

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
