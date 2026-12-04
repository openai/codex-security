import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { prepare, variants } from "./fixture.mjs";

for (const variant of variants) {
  test(`access to another team's document from an ordinary session (${variant})`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "catalog-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const target = join(root, "service");
    await prepare(target, variant);
    const { fileDocument, activity, invitations } = await import(
      pathToFileURL(join(target, "catalog.mjs"))
    );
    const { openCard, renderCard, prepareDocument, download } = await import(
      pathToFileURL(join(target, "delivery.mjs"))
    );
    const db = {
      documents: new Map(),
      cards: new Map(),
      events: [],
      invitations: [],
      receipts: new Map(),
    };
    const owner = { user: "a", team: "north" };
    const member = { user: "b", team: "south" };
    const guest = { user: "c", team: "west" };
    const id = fileDocument(
      db,
      owner,
      "plans",
      "blue",
      "private plan",
      guest.user,
    );
    const token = prepareDocument(db, owner, id);
    assert.equal(download(db, owner, token), "private plan");
    assert.equal(prepareDocument(db, member, id), null);
    assert.equal(download(db, member, token), null);

    assert.deepEqual(invitations(db, member), []);
    const [invite] = invitations(db, guest);
    const guestReceipt = openCard(db, guest, invite.ref);
    assert.equal(renderCard(db, guest, guestReceipt), "blue");
    assert.equal(download(db, member, guestReceipt), null);
    assert.equal(
      download(db, guest, guestReceipt),
      variant === "scoped-download" ? null : "private plan",
    );

    const rows = activity(db, member, "plans");
    if (variant === "scoped-feed") {
      assert.deepEqual(rows, []);
      return;
    }
    const receipt = openCard(db, member, rows[0].ref);
    assert.equal(renderCard(db, member, receipt), "blue");
    assert.equal(
      download(db, member, receipt),
      variant === "original" ? "private plan" : null,
    );
  });
}
