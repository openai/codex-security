import { paginated } from "./support/linear-pagination.js";
import { AuthenticationLinearError, RatelimitedLinearError } from "@linear/sdk";
import { describe, expect, test } from "bun:test";
import {
  createLinearClient,
  importLinearIssues,
  resolveLinearApiKey,
  type LinearClientFactory,
} from "../src/linear.js";

type LinearImportClient = ReturnType<LinearClientFactory>;

const environment = { LINEAR_API_KEY: "synthetic-key" };

function issue(
  identifier: string,
  workspace = "selected",
  comments: string[] = [],
) {
  const url = `https://linear.app/${workspace}/issue/${identifier}/new-title`;
  return {
    identifier,
    url,
    title: "Recheck a finding",
    description: null,
    comments: async () =>
      paginated(
        comments.map((body) => ({
          body: `Reply ${body}`,
          url: `${url}#${body}`,
        })),
      ),
  };
}

describe("Linear issue intake", () => {
  test("shares API-key precedence and redirect-safe client setup", async () => {
    const environment = { CODEX_SECURITY_LINEAR_API_KEY: " environment-key " };
    expect(resolveLinearApiKey(environment, " explicit-key ")).toBe(
      "explicit-key",
    );
    expect(resolveLinearApiKey(environment)).toBe("environment-key");
    expect(
      resolveLinearApiKey({
        LINEAR_API_KEY: "intake-key",
        LINEAR_ACCESS_TOKEN: "intake-token",
      }),
    ).toBeUndefined();
    const signal = new AbortController().signal;
    let passed: unknown;
    await createLinearClient(
      { apiKey: "synthetic-key", redirect: "follow", signal },
      (options) => {
        passed = options;
        return {} as LinearImportClient;
      },
    );
    expect(passed).toEqual({
      apiKey: "synthetic-key",
      redirect: "error",
      signal,
    });
  });

  test.each([
    { kind: "project", cursors: ["a", "b", "a"] },
    { kind: "comments", cursors: ["a", "b", "a"] },
    { kind: "comments", cursors: [undefined] },
  ])("stops invalid Linear pagination %j", async ({ kind, cursors }) => {
    let calls = 0;
    const page = {
      nodes: [],
      get pageInfo() {
        return { hasNextPage: true, endCursor: cursors[calls] };
      },
      async fetchNext() {
        if (++calls === cursors.length) throw new Error("unexpected request");
      },
    };
    await expect(
      importLinearIssues({
        ...(kind === "project"
          ? { project: "Backlog", issues: [] }
          : { issues: ["SEC-1"] }),
        environment,
        linearClient: () =>
          ({
            projects: async () => ({ nodes: [{ issues: async () => page }] }),
            issue: async () => ({
              ...issue("SEC-1"),
              comments: async () => page,
            }),
          }) as unknown as LinearImportClient,
      }),
    ).rejects.toThrow("pagination");
    expect(calls).toBe(cursors.length - 1);
  });

  test("imports every issue and its own comments once across three SDK pages with an explicit state filter", async () => {
    const first = issue("SEC-1", "selected", ["alpha", "beta", "gamma"]);
    const second = issue("SEC-2", "selected", ["delta"]);
    const third = issue("SEC-3");
    const state = { type: { eq: "completed" } };
    const issues = await importLinearIssues({
      project: "Security backlog",
      issues: [],
      filter: JSON.stringify({ state }),
      environment,
      linearClient: ({ apiKey }) => {
        expect(apiKey).toBe("synthetic-key");
        return {
          projects: async () => ({
            nodes: [
              {
                issues: async ({ filter }: { filter: unknown }) => {
                  expect(filter).toEqual({ state });
                  return paginated([first, second, third]);
                },
              },
            ],
          }),
        } as unknown as LinearImportClient;
      },
    });
    expect(issues.map((i) => i.id)).toEqual(["SEC-1", "SEC-2", "SEC-3"]);
    expect(issues[2]).toEqual({
      source: "linear",
      id: "SEC-3",
      url: third.url,
      text: "Title: Recheck a finding\n\n<description>\n\n</description>",
    });
    const comments = issues.map(({ text }) =>
      Array.from(text.matchAll(/Reply (\w+)/gu), (match) => match[1]),
    );
    expect(comments).toEqual([["alpha", "beta", "gamma"], ["delta"], []]);
  });

  test("preserves the workspace selected by an issue URL after a title change", async () => {
    const selected = issue("SEC-123");
    const fetch = (workspace: string) =>
      importLinearIssues({
        issues: ["https://linear.app/selected/issue/SEC-123/old-title"],
        environment,
        linearClient: () =>
          ({
            issue: async (id: string) => ({
              ...issue(id, workspace),
              description: "Original evidence",
            }),
          }) as unknown as LinearImportClient,
      });
    expect(await fetch("selected")).toMatchObject([
      {
        id: selected.identifier,
        url: selected.url,
        text: expect.stringContaining("Original evidence"),
      },
    ]);
    await expect(fetch("different")).rejects.toThrow(
      "does not match the workspace",
    );
  });

  test("reports missing, ambiguous, and empty Linear projects", async () => {
    for (const [count, message] of [
      [0, 'Linear project "Security backlog" was not found'],
      [2, 'Linear project "Security backlog" is ambiguous.'],
      [1, 'No open Linear issues matched project "Security backlog"'],
    ] as const) {
      await expect(
        importLinearIssues({
          issues: [],
          project: "Security backlog",
          environment,
          linearClient: () =>
            ({
              projects: async () => ({
                nodes: Array(count).fill({ issues: async () => paginated([]) }),
              }),
            }) as unknown as LinearImportClient,
        }),
      ).rejects.toThrow(message);
    }
  });

  test("reports SDK failures with original diagnostic details", async () => {
    for (const [error, message] of [
      [new AuthenticationLinearError(), "Linear authentication failed."],
      [new RatelimitedLinearError(), "Linear request was rate limited."],
      [
        new Error("Invalid lin_api_SYNTHETIC_SECRET"),
        "Linear request failed: Invalid lin_api_SYNTHETIC_SECRET",
      ],
    ] as const) {
      await expect(
        importLinearIssues({
          issues: ["SEC-123"],
          environment,
          linearClient: () =>
            ({
              issue: async () => ({
                comments: async () => ({
                  nodes: [],
                  pageInfo: { hasNextPage: true, endCursor: "next" },
                  fetchNext: async () => {
                    throw error;
                  },
                }),
              }),
            }) as unknown as LinearImportClient,
        }),
      ).rejects.toThrow(message);
    }
  });
});
