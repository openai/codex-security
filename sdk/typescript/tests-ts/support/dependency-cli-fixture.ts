import {
  synthesisAnswer,
  submitDependencyAnswer,
} from "./dependency-report-fixtures.js";
import { main } from "../../src/cli.js";
import { capture, dependencies, type OnCodex } from "../cli-fixtures.js";
import { initGitFixture } from "../git-fixture.js";
import { approvedReview } from "./dependency-review-fixture.js";

export function preparePackage(path: string) {
  initGitFixture(path, {
    "caller.js": "export const decode = value => value;\n",
    "package.json": '{"name":"fixture","version":"1.0.0"}',
  });
}

export function promptPacket(prompt: string) {
  return JSON.parse(prompt.split("\n\n").at(-1)!);
}

export const noBuild = JSON.stringify({
  uses: [],
  limitations: ["No candidate build."],
});

export function agentAnswer(prompt: string) {
  const synthesis = synthesisAnswer(prompt);
  if (synthesis) return JSON.stringify(synthesis);
  const { claims } = promptPacket(prompt);
  return claims ? approvedReview(claims) : noBuild;
}

export const answer: OnCodex = async (_args, output, _env, prompt) => {
  await submitDependencyAnswer(
    output,
    agentAnswer(prompt ?? output!.appServer!.prompt),
  );
  return 0;
};

export const enabled = { CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY: "1" };

export async function checkPackage(
  path: string,
  flags: string[],
  options: {
    environment?: NodeJS.ProcessEnv;
    onCodex?: OnCodex;
    tty?: boolean;
  } = {},
) {
  const stdout = capture(options.tty);
  const stderr = capture();
  const status = await main(
    [
      "exploitability",
      "check",
      "npm:sample",
      "--vuln-description",
      "Supplied condition",
      ...flags,
    ],
    stdout.stream,
    stderr.stream,
    dependencies({
      currentDirectory: path,
      environment: { ...enabled, TERM: "dumb", ...options.environment },
      onCodex: options.onCodex ?? answer,
    }),
  );
  return { status, stdout: stdout.text().trim(), stderr: stderr.text() };
}

export async function progressEvents(path: string) {
  return (await Bun.file(path).text())
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
}
