import { runRepositoryCommand } from "../../src/cli.js";

// Keep real pushes inside the bare fixture while exercising hosted PR routing.
export const patchGitCommand: typeof runRepositoryCommand = async (
  command,
  args,
  cwd,
  options,
) => {
  const value = await runRepositoryCommand(command, args, cwd, options);
  if (
    args[0] === "remote" &&
    args.includes("--push") &&
    /^[^\r\n]+[\\/]remote\.git(?:\r?\n)?$/u.test(value)
  )
    return "git@github.example.test:example/repository.git";
  return value;
};
