import { expect, test } from "bun:test";
import { isGitHubCloudHost, parseGitRemote } from "../src/git-remote.js";

test("URL remotes retain transport and credentials while normalizing the repository path", () => {
  const remote = parseGitRemote(
    "http://synthetic:password@example.test/Team/../Project.git/?ref#part",
  )!;
  expect(remote.scpStyle).toBe(false);
  expect(remote.path).toBe("Project.git/");
  expect(remote.url.href).toBe(
    "http://synthetic:password@example.test/Project.git/?ref#part",
  );
  const ipv6 = "ssh://git@[2001:db8::1]:2222/team/project.git";
  expect(parseGitRemote(ipv6)?.url.href).toBe(ipv6);
});

test.each(["git@example.test", "[2001:db8::1]"])(
  "parses %s as an SSH host with a literal SCP path",
  (host) => {
    const path = "team/../project.git?ref#part";
    const remote = parseGitRemote(`${host}:${path}`)!;
    expect(remote.scpStyle).toBe(true);
    expect(remote.path).toBe(path);
    expect(remote.url.href).toBe(`ssh://${host}`);
  },
);

test("distinguishes plain paths and malformed URLs", () => {
  expect(parseGitRemote("./team/project")).toBeUndefined();
  expect(() => parseGitRemote("https://[invalid/team/project")).toThrow();
});

test.each([
  ["github.com", true],
  ["example-enterprise.ghe.com", true],
  ["ghe.com", false],
  ["github.example.test", false],
  ["github.com.example.test", false],
  ["example-enterprise.ghe.com.example.test", false],
] as const)("recognizes GitHub Cloud host %s", (host, expected) => {
  expect(isGitHubCloudHost(host)).toBe(expected);
});
