import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { devNull, tmpdir } from "node:os";
import { join } from "node:path";
import { check } from "./check.mjs";
import { plan as defaults } from "./evidence.mjs";

const app = `const { defaultsDeep } = require('lodash');

exports.settings = function settings(req) {
  return defaultsDeep({}, req.body, { theme: 'light' });
};
`;
export const manifest = (version) =>
  JSON.stringify({
    name: "orders-api",
    private: true,
    dependencies: { lodash: version },
  });
export function git(repo, ...args) {
  return execFileSync("git", args, {
    cwd: repo,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH,
      SYSTEMROOT: process.env.SYSTEMROOT,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: devNull,
      GIT_AUTHOR_DATE: "2026-09-30T12:00:00Z",
      GIT_COMMITTER_DATE: "2026-09-30T12:00:00Z",
    },
  }).trim();
}

export function createCheckout(repo) {
  mkdirSync(repo);
  writeFileSync(join(repo, "app.cjs"), app);
  writeFileSync(join(repo, "package.json"), manifest("4.17.11") + "\n");
  git(repo, "init", "-q", "--template=", "--object-format=sha1");
  git(repo, "add", "app.cjs", "package.json");
  git(
    repo,
    "-c",
    "user.name=Example",
    "-c",
    "user.email=example@example.invalid",
    "commit",
    "-qm",
    "Synthetic settings handler",
  );
  return git(repo, "rev-parse", "HEAD");
}

const fixture = JSON.parse(
  readFileSync(new URL("./fixture.json", import.meta.url), "utf8"),
);

export const plan = { ...defaults, scope: fixture.scope };

export function fixtureInputs({ revision, scenario }) {
  if (!Object.hasOwn(fixture.scenarios, scenario))
    throw new Error("Unknown fixture scenario");
  const { sources, expectedRows, refs, rejection } =
    fixture.scenarios[scenario];
  const { service, environment, route } = fixture.scope;
  const [target, other] = fixture.deployments;
  return {
    inventory: {
      synthetic: true,
      cve: plan.case,
      rule: { detector: plan.detector, package: "lodash" },
      scope: { ...fixture.scope },
      sources: [...sources],
      expectedRows: { ...expectedRows },
      targetDigest: target.digest,
      deployments: [{ ...target, revision }, { ...other }],
    },
    response: {
      synthetic: true,
      scope: { ...fixture.scope },
      detector: plan.detector,
      job: `fixture-${scenario}`,
      complete: true,
      warnings: [],
      ...rejection,
      results: fixture.results
        .filter((row) => refs.includes(row.ref))
        .map((row) => ({ service, environment, route, ...row })),
    },
  };
}

function paths(root) {
  return {
    repo: join(root, "orders-api"),
    inventory: join(root, "inventory.json"),
    export: join(root, "export.json"),
  };
}

async function sample(scenario = "reached") {
  const root = mkdtempSync(join(tmpdir(), "activity-sample-"));
  try {
    const inputs = paths(root);
    const revision = createCheckout(inputs.repo);
    const { inventory, response } = fixtureInputs({ revision, scenario });
    writeFileSync(inputs.inventory, JSON.stringify(inventory, null, 2));
    writeFileSync(inputs.export, JSON.stringify(response, null, 2));
    const result = await check(plan.case, inputs);
    const saved = join(result.dir, "sample");
    renameSync(root, saved);
    return { ...paths(saved), ...result };
  } catch (error) {
    rmSync(root, { recursive: true, force: true });
    throw error;
  }
}

if (import.meta.main) {
  const [scenario = "reached", ...extra] = process.argv.slice(2);
  const usage = "node sample.mjs [reached|blocked|gap|filtered|quiet|denied]";
  if (scenario === "--help") console.log(usage);
  else if (extra.length || !Object.hasOwn(fixture.scenarios, scenario)) {
    console.error(usage);
    process.exitCode = 1;
  } else {
    const result = await sample(scenario);
    console.log(JSON.stringify(result, null, 2));
    if (result.evidence.search.coverage === "not_checked") process.exitCode = 2;
  }
}
