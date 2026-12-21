import { Database } from "bun:sqlite";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { Tiktoken } from "js-tiktoken/lite";
import cl100kBase from "js-tiktoken/ranks/cl100k_base";
import {
  LocalDeduplication,
  type FindingEmbeddingBinding,
} from "../src/deduplication/local.js";
import type { FindingsDocument } from "../src/models.js";
import { runWorkbench } from "../src/runtime.js";
import { mockEmbeddingApi } from "./support/deduplication.js";
import { readJson } from "./support/json.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { sha256 } from "./support/finding-identity.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const directories = createTemporaryDirectories(true);
afterEach(directories.cleanup);

async function fixture() {
  const root = await directories.create("local-dedupe-routing-");
  const repository = join(root, "repository");
  await mkdir(repository);
  const repositoryId = `target_sha256_${sha256(`local-workspace\0${repository}`)}`;
  const document = await readJson<FindingsDocument>(
    join(PLUGIN_ROOT, "examples/completed-scan/findings.json"),
  );
  const finding = document.findings[0]!;
  const stateDirectory = join(root, "state with spaces");
  const options = {
    pluginRoot: PLUGIN_ROOT,
    environment: process.env,
    stateDirectory,
    protectedRoot: repository,
  };
  const prepare = {
    action: "prepare",
    repositoryPath: repository,
    anchorRepositoryId: repositoryId,
    repositoryId,
    space: "synthetic-embedding-space",
    model: "synthetic-embedding",
    dimensions: 2,
    findings: [finding],
  };
  function local(embedding?: FindingEmbeddingBinding, state = stateDirectory) {
    return new LocalDeduplication(
      {
        ...options.environment,
        CODEX_SECURITY_STATE_DIR: state,
        OPENAI_API_KEY: "synthetic-key",
      },
      { repositoryId },
      repository,
      undefined,
      undefined,
      embedding,
    );
  }
  return { options, prepare, finding, stateDirectory, local };
}

test.skipIf(process.platform === "win32")(
  "uses the configured state path when resolution exposes a trailing filename space",
  async () => {
    const { local, prepare, stateDirectory } = await fixture();
    const selected = `${stateDirectory} `;
    await local(undefined, `${selected}/.`).prepare([], prepare.repositoryId);
    expect(existsSync(join(selected, "workbench.sqlite3"))).toBe(true);
    expect(existsSync(join(stateDirectory, "workbench.sqlite3"))).toBe(false);
  },
);

test("bundled local dedupe retains raw integer bytes and SDK number values", async () => {
  const { local, options, prepare, finding } = await fixture();
  finding.extensions = {
    integer: "9007199254740993",
    text: "synthetic evidence \0 λ",
  };
  const input = JSON.stringify(prepare).replace(
    '"integer":"9007199254740993"',
    '"integer":9007199254740993',
  );
  const prepared = await runWorkbench(options, ["local-dedupe"], input);
  using db = new Database(join(options.stateDirectory, "workbench.sqlite3"));
  const row = db
    .query<{ details_json: string }, [string]>(
      "SELECT details_json FROM findings WHERE id=?",
    )
    .get(finding.findingId);
  const storedBody = row!.details_json;
  expect(storedBody).toMatch(/"integer":\s*9007199254740993/u);
  expect(prepared["cacheKeys"]).toEqual({
    [finding.findingId]: sha256(`${prepare.space}\0${storedBody}`),
  });
  const largeFinding = {
    ...finding,
    extensions: { ...finding.extensions, integer: 9007199254740992 },
  };
  const embed = mock(async () => [{ model: prepare.model, vector: [1, 0] }]);
  const adapter = local({
    model: prepare.model,
    dimensions: prepare.dimensions,
    cacheNamespace: "synthetic-adapter",
    embedder: { embed },
  });
  await adapter.prepare([largeFinding], prepare.repositoryId);
  await adapter.prepare([largeFinding], prepare.repositoryId);
  expect(embed).toHaveBeenCalledWith([largeFinding]);
  expect(embed).toHaveBeenCalledTimes(1);
});

test("default embeddings retain historical key order and SDK number values and reuse their cache", async () => {
  const { local, options, prepare, finding } = await fixture();
  await runWorkbench(options, ["local-dedupe"], JSON.stringify(prepare));
  const storedBody =
    `{"z":true,"findingId":${JSON.stringify(finding.findingId)},` +
    '"extensions":{"😀":"astral","z":{"z":2,"a":1},"10":"ten","2":"two","integer":9007199254740993,' +
    '"\\ue000":"BMP","a":[{"z":4,"a":3}]},"a":false}';
  using db = new Database(join(options.stateDirectory, "workbench.sqlite3"));
  db.prepare("UPDATE findings SET details_json=? WHERE id=?").run(
    storedBody,
    finding.findingId,
  );
  const expectedInput = JSON.stringify({
    a: false,
    extensions: {
      "2": "two",
      "10": "ten",
      a: [{ a: 3, z: 4 }],
      integer: 9007199254740992,
      z: { a: 1, z: 2 },
      "\ue000": "BMP",
      "😀": "astral",
    },
    findingId: finding.findingId,
    z: true,
  });
  const request = mockEmbeddingApi().mockResolvedValueOnce(
    new Response("busy", { status: 429, headers: { "Retry-After": "0" } }),
  );
  await local().prepare([finding], prepare.repositoryId);
  const resumed = local();
  await resumed.prepare([finding], prepare.repositoryId);
  const neighborhood = await resumed.potentialDuplicates(finding.findingId);
  expect(JSON.stringify(neighborhood.finding)).toBe(
    JSON.stringify(JSON.parse(storedBody)),
  );
  const inputs = request.mock.calls.map(
    ([, options]) => JSON.parse(String(options!.body)).input,
  );
  const tokens = new Tiktoken(cl100kBase).encode(expectedInput);
  expect(inputs).toEqual([[tokens], [tokens]]);
});

test("pre-aborted native local dedupe does not initialize its database", async () => {
  const { options, prepare, stateDirectory } = await fixture();
  await expect(
    runWorkbench(
      { ...options, signal: AbortSignal.abort() },
      ["local-dedupe"],
      JSON.stringify(prepare),
    ),
  ).rejects.toMatchObject({ name: "AbortError" });
  expect(existsSync(join(stateDirectory, "workbench.sqlite3"))).toBe(false);
});

test("malformed local dedupe input cannot replace the selected state directory", async () => {
  const { options, prepare, stateDirectory } = await fixture();
  const otherState = join(stateDirectory, "..", "alternate state");
  const input =
    JSON.stringify(prepare) + ',"stateDirectory":' + JSON.stringify(otherState);
  await expect(
    runWorkbench(options, ["local-dedupe"], input),
  ).rejects.toMatchObject({ cause: expect.any(SyntaxError) });
  expect(existsSync(stateDirectory)).toBe(false);
  expect(existsSync(otherState)).toBe(false);
});

test("explicit external plugins receive the structured local dedupe request", async () => {
  const { options, stateDirectory } = await fixture();
  const pluginRoot = join(stateDirectory, "external-plugin");
  await mkdir(join(pluginRoot, "mcp"), { recursive: true });
  await writeFile(
    join(pluginRoot, "mcp", "helpers.mjs"),
    'import {readFileSync} from "node:fs";\nconst {payload} = JSON.parse(readFileSync(0, "utf8"));\nconsole.log(JSON.stringify({action:payload.action,arguments:process.argv.slice(2)}));\n',
  );
  expect(
    await runWorkbench(
      { ...options, pluginRoot },
      ["local-dedupe"],
      '{"action":"embed","entries":[]}',
    ),
  ).toEqual({ action: "embed", arguments: ["local-dedupe"] });
});

// Native parsing tests cover each historical token. Here the transport must fail after commit.
for (const failure of ["non-finite", "BLOB finding ID"]) {
  test(`native local dedupe commits before reporting a stored ${failure} response error`, async () => {
    const { options, prepare, finding, stateDirectory } = await fixture();
    await runWorkbench(options, ["local-dedupe"], JSON.stringify(prepare));
    using db = new Database(join(stateDirectory, "workbench.sqlite3"));
    if (failure === "BLOB finding ID") {
      db.run("DELETE FROM finding_repositories");
      db.prepare("UPDATE findings SET id=CAST(id AS BLOB) WHERE id=?").run(
        finding.findingId,
      );
    } else {
      db.prepare("UPDATE findings SET details_json=? WHERE id=?").run(
        `{"findingId":${JSON.stringify(finding.findingId)},"evidence":[1e400,NaN,Infinity,-Infinity]}`,
        finding.findingId,
      );
    }
    const newId = `${finding.findingId}-new`;
    const payload = {
      ...prepare,
      repositoryId: undefined,
      findings: [
        {
          ...finding,
          findingId: newId,
          fingerprints: {
            ...finding.fingerprints,
            primary: `${finding.fingerprints.primary}-new`,
          },
        },
      ],
    };
    const result = spawnSync(
      "node",
      [join(PLUGIN_ROOT, "mcp", "helpers.mjs"), "local-dedupe"],
      {
        input: JSON.stringify({ stateDirectory, payload }),
        encoding: "utf8",
      },
    );
    expect(result.status).toBe(1);
    expect(result.stdout).toBe("");
    if (failure === "BLOB finding ID")
      expect(result.stderr).toMatch(/key|blob|bytes/iu);
    else expect(result.stderr).toContain("non-finite");
    const row = db
      .query(
        "SELECT r.repository_id FROM finding_repositories r JOIN findings f ON r.finding_id=f.id WHERE f.id=?",
      )
      .all(newId);
    expect(row).toEqual([{ repository_id: prepare.anchorRepositoryId }]);
  });
}
