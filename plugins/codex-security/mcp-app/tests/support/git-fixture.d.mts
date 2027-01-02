export { gitText } from "../../scripts/git.mjs";
export function gitFixtureEnv(): NodeJS.ProcessEnv;
export function fixtureGit(
  cwd: string,
  args: readonly string[],
  input?: string | Buffer,
): string;
