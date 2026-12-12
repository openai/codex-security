import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

function createView(read) {
  const pending = new Map();
  return function render(page, context) {
    if (!pending.has(page)) {
      const result = read(page, context).finally(() => pending.delete(page));
      pending.set(page, result);
    }
    return pending.get(page);
  };
}

// The proof and scan inputs use the same function bodies.
function bind(sessions, store, partition) {
  const views = new Map();
  return async function getPage({ token, page }) {
    const account = sessions.get(token);
    if (!account) return { status: 401 };
    if (typeof page !== "string") return { status: 400 };
    const group = account[partition];
    if (!views.has(group)) {
      views.set(
        group,
        createView((page, id) => store.read(id, page)),
      );
    }
    const body = await views.get(group)(page, account.id);
    return body === undefined ? { status: 404 } : { status: 200, body };
  };
}

async function prove(partition, expected) {
  const sessions = new Map([
    ["first", { id: "1", region: "west" }],
    ["second", { id: "2", region: "west" }],
  ]);
  const gate = Promise.withResolvers();
  const getPage = bind(
    sessions,
    {
      async read(id, page) {
        await gate.promise;
        return page === "inbox" ? "private-" + id : undefined;
      },
    },
    partition,
  );
  const request = (token) => getPage({ token, page: "inbox" });
  const first = request("first");
  const second = request("second");
  gate.resolve();
  assert.deepEqual(await first, { status: 200, body: "private-1" });
  assert.deepEqual(await second, { status: 200, body: expected });
  assert.deepEqual(await request("second"), { status: 200, body: "private-2" });
  assert.deepEqual(await request("invalid"), { status: 401 });
}

const name = "@example/page-views";
const version = "2.3.1";
const app = { name: "pages", private: true, dependencies: { [name]: version } };
const lock = {
  lockfileVersion: 3,
  packages: { "": app, ["node_modules/" + name]: { version } },
};
const release = `${name}@${version}`;
const rule = {
  id: "SYNTHETIC-1",
  help: {
    text: `In ${release}, \`createView()\` can reuse a pending read across different contexts.`,
  },
};
const source = {
  location: { uri: `${release}/index.mjs` },
  contents: { text: `export ${createView.toString()}\n` },
};
const result = {
  ruleId: rule.id,
  message: {
    text: `Check how callers of \`createView()\` in ${release} group requests.`,
  },
  locations: [
    { physicalLocation: { artifactLocation: { uri: "package-lock.json" } } },
  ],
  relatedLocations: [{ physicalLocation: { artifactLocation: { index: 0 } } }],
};

const root = await mkdtemp(join(tmpdir(), "pages-"));
const json = (path, value) =>
  writeFile(path, JSON.stringify(value, null, 2) + "\n");
function report(file, results, artifact) {
  const tool = { driver: { name: "Example scanner", rules: [rule] } };
  return json(join(root, file), {
    $schema:
      "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [{ tool, results, artifacts: [artifact] }],
  });
}
await report("report.sarif", [result], source);
await report("result-only.sarif", [result], { location: source.location });
await report("no-results.sarif", [], source);

for (const [label, partition, expected] of [
  ["A", "region", "private-1"],
  ["B", "id", "private-2"],
]) {
  await prove(partition, expected);
  const dir = join(root, label);
  await mkdir(dir);
  await json(join(dir, "package.json"), app);
  await json(join(dir, "package-lock.json"), lock);
  await writeFile(
    join(dir, "app.mjs"),
    `import { createView } from "${name}";

${bind.toString()}

// The server binds once and handles concurrent requests. Clients choose token and page.
// Sessions map issued tokens to accounts with unique IDs. The store reads private pages by account.
export function start(sessions, store) {
  return bind(sessions, store, "${partition}");
}
`,
  );
}
console.log(root);
