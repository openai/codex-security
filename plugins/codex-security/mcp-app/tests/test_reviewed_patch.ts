import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { validatePatchBytes } = await importSource(
  "src/workbench/reviewed-patch.ts",
);
const { activeClaim } = await importSource(
  "src/workbench/remediation-requests.ts",
);

async function fixture(t: TestContext, format = "sha1") {
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
  const root = await dirs.create("patch-");
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root });
  git("init", "-q", "--object-format=" + format);
  const target = join(root, "nested", "target");
  await mkdir(target, { recursive: true });
  const validate = (patch: string | Buffer) =>
    validatePatchBytes("git", target, Buffer.from(patch));
  return { root, git, target, validate };
}
const mail = "From " + "a".repeat(40) + " Mon Sep 17 00:00:00 2001\n";
const header = "diff --git a/file b/file\n";
const message = mail + "Subject: sample\n\n" + header + "example\n\n";
const edit = "--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n";
const incomplete = /omits file content|Could not parse/;

test("a mail patch truncated at any line before the edit is complete is rejected", async (t) => {
  const { validate } = await fixture(t);
  const patch =
    message +
    "---\n file | 2 +-\n\n" +
    header +
    "index 6a69f92..3e75765 100644\n" +
    edit;
  let prefix = "";
  for (const line of patch.trimEnd().split("\n")) {
    assert.throws(() => validate(prefix), incomplete, prefix);
    prefix += line + "\n";
  }
  assert.deepEqual(validate(patch), ["file"]);
});

test("every Git file section and both sides of each hunk must be present", async (t) => {
  const { validate } = await fixture(t);
  for (const tail of [
    "diff --git a/two b/two",
    "diff --git a/two b/two\nnew file mode 100\r\n\n",
    "--- a/two\n",
    "--- a/two\n+++ b/two\n" + edit,
    "@@ -",
    "@@ -1 +1 @@\n-incomplete\n",
    "Only in folder: missing\n",
    "Binary files a/two and b/two differ\n",
    "diff --git a/two b/two\nold mode 100644\nnew mode 100755\nindex 1234567..7654321\n",
  ])
    assert.throws(() => validate(edit + tail), incomplete, tail);
  for (const patch of [
    edit,
    "Binary files " + "path and ".repeat(10000) + "other text\n" + edit,
    "diff --git a/added b/added\nnew file mode 100644 \t\n--- /dev/null\n+++ b/added\n@@ -0,0 +1 @@\n+contents\n",
    edit + "--- a/two\n+++ b/two\n@@ -1 +1 @@\n--- a/three\n+++ b/three\n",
    "--- a/one\n+++ b/one\n@@ -1 +0,0 @@\n--- a/two\n",
    edit + "diff --git a/two b/two\nold mode 100644\nnew mode 100755\n",
    edit +
      "diff --git a/two b/three\nsimilarity index 100%\nrename from two\nrename to three\n",
    edit +
      "diff --git a/two b/three\nsimilarity index 100%\ncopy from two\ncopy to three\n",
    edit + "\\ No newline at end of file\n",
    "@@ - a quoted header\n" + edit + "\nPostscript\n@@ -",
    'diff --git "a/f\\151le" b/file\n' + edit,
    header + edit.replace("a/file", '"a/f\\151le"'),
  ])
    validate(patch);
});

test("mail headers and quoted prose cannot hide omitted binary sections or gitlinks", async (t) => {
  const { validate } = await fixture(t);
  validate(message + header + "index 6a69f92..3e75765 100644\n" + edit);
  validate(
    message +
      "---\n file | 2 +-\n\n" +
      header +
      edit +
      "-- \nOnly in dir: missing\n",
  );
  for (const mode of [
    "new file mode 160000",
    "deleted file mode 160000",
    "index 1234567..89abcde 0160000 ",
  ]) {
    assert.throws(
      () => validate(edit + header + mode + "\n"),
      /cannot update Git submodules/,
    );
  }
  for (const summary of [
    "Submodule name contains modified content",
    "Submodule name 1122334..ddeeff0:",
    "Submodule name\ncontinued contains untracked content",
  ]) {
    assert.throws(
      () => validate(summary + "\n" + edit),
      /cannot update Git submodules/,
    );
    validate(mail + "Subject: quoted\n\n" + summary + "\n\n" + header + edit);
  }
});

for (const format of ["sha1", "sha256"]) {
  test(
    "binary patches bind to the target repository object format " + format,
    async (t) => {
      const { root, git, validate } = await fixture(t, format);
      const path = join(root, "asset.bin");
      const original = Buffer.from("\0before");
      await writeFile(path, original);
      git("add", "asset.bin");
      validate(git("diff", "--cached", "--binary"));
      await writeFile(path, Buffer.from("\0after"));
      const diff = git("diff", "--binary").toString();
      const summary = git("diff");
      assert.throws(() => validate(summary), /binary option/);
      validate(diff);
      validate(edit + diff);
      validate(
        diff.replace(
          " 100644\nGIT binary patch",
          " 100644 \t\nGIT binary patch",
        ),
      );
      assert.throws(
        () =>
          validate(
            edit + diff.replace(/(GIT binary patch\n[^\n]+\n)[^\n]+/, "$1!"),
          ),
        incomplete,
      );
      assert.throws(
        () => validate(diff.replace(/^index .*\n/m, "")),
        /full object IDs|Could not parse/,
      );
      const other = await fixture(t, format === "sha1" ? "sha256" : "sha1");
      assert.throws(() => other.validate(diff), /object format/);
      await writeFile(path, original);
      validate(diff);
      assert.deepEqual(await readFile(path), original);
    },
  );
}

test("retry leases compare equivalent timestamps by instant and preserve undecodable leases", () => {
  for (const key of [
    "pending_action_claimed_at",
    "pending_action_delivered_at",
  ]) {
    const active = (value: string) =>
      activeClaim({ pending_action_claim_token: "token", [key]: value });
    const now = new Date();
    assert.equal(
      active(
        new Date(now.getTime() - 8 * 3600_000)
          .toISOString()
          .replace("Z", "-08:00"),
      ),
      true,
    );
    assert.equal(
      active(
        new Date(now.getTime() + 7 * 3600_000)
          .toISOString()
          .replace("Z", "+08:00"),
      ),
      false,
    );
    assert.equal(active("2000-01-01T00:00:00z"), false);
    assert.equal(active("invalid"), true);
  }
});
