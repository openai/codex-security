import { gitText as rawGit } from "../../scripts/git.mjs";

// Git hooks export the caller's repository and index. Keep transport
// restrictions, but never let a fixture write to that checkout.
export function gitFixtureEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env))
    if (
      /^GIT_/iu.test(key) &&
      !/^GIT_(ALLOW_PROTOCOL|PROTOCOL_FROM_USER|NO_LAZY_FETCH)$/iu.test(key)
    )
      delete env[key];
  return {
    ...env,
    // Git for Windows accepts /dev/null and rejects os.devNull.
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
  };
}

export function gitText(args, options) {
  return rawGit(args, { ...options, env: options?.env ?? gitFixtureEnv() });
}

export function fixtureGit(cwd, args, input = "") {
  return gitText(
    [
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.com",
      ...args,
    ],
    { cwd, input, stdio: "pipe" },
  ).trim();
}
