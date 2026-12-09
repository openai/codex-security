import { execFileSync } from "node:child_process";

const options = { encoding: "utf8", maxBuffer: Infinity };

export function readRepositoryApi(path) {
  const endpoint = `repos/${process.env.GITHUB_REPOSITORY}/${path}`;
  return JSON.parse(execFileSync("gh", ["api", endpoint], options));
}
