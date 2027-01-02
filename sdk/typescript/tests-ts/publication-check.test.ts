import { dependencies as cliDependencies } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { copyCompletedScan } from "./plugin-root.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { resolving } from "./support/promises.js";
import { cancelInspection } from "./support/workbench-fakes.js";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, test, mock } from "bun:test";
import {
  checkScanPublicationInternal,
  type CheckScanPublicationDependencies,
  type CheckScanPublicationOptions,
} from "../src/publish.js";
import type { PreparedScanPublication } from "../src/publication.js";
import { fail } from "./support/errors.js";

const OPTIONS = {
  destination: "linear",
  teamId: "team-example",
  projectId: "project-example",
} satisfies CheckScanPublicationOptions;
const PUBLICATION: PreparedScanPublication = {
  scanId: "scan-example",
  scanDirectory: join(tmpdir(), "completed-scan"),
  destination: {
    type: "linear",
    teamId: "team-example",
    projectId: "project-example",
  },
  issues: [],
};
type ReadClient = ReturnType<
  NonNullable<CheckScanPublicationDependencies["linearClient"]>
>;

function dependencies(
  overrides: Partial<CheckScanPublicationDependencies> = {},
): CheckScanPublicationDependencies {
  return {
    environment: {},
    prepare: async () => PUBLICATION,
    inspectPublicationStore: async () => [],
    ...overrides,
  };
}

function readClient() {
  const members = [{ id: "assignee-example" }];
  const team = {
    id: "canonical-team",
    visibility: "public",
    retiredAt: null as Date | null,
    members: mock(async () => ({ nodes: members })),
    parent: Promise.resolve({
      id: "parent-team",
      visibility: "private",
      members: async () => ({ nodes: [{ id: "assignee-example" }] }),
    }),
  };
  const teams = [{ id: team.id }];
  const project = {
    archivedAt: null as Date | null,
    autoArchivedAt: null as Date | null,
    trashed: false,
    teams: mock(async () => ({ nodes: teams })),
  };
  const assignee = {
    id: "assignee-example",
    active: true,
    isAssignable: true,
    canAccessAnyPublicTeam: true,
  };
  const queries = {
    createIssue: mock(() => fail("Preflight must not create issues.")),
    viewer: mock(async () => ({ id: "viewer-example" })),
    team: mock(async () => team),
    project: mock(async () => project),
    users: mock(async () => ({ nodes: [assignee] })),
    user: mock(async () => assignee),
  };
  const client = {
    ...queries,
    get viewer() {
      return queries.viewer();
    },
  } as unknown as ReadClient;
  return { client, queries, team, project, assignee, teams, members };
}

function checkAssignee(client: ReadClient) {
  return checkScanPublicationInternal(
    "scan",
    {
      ...OPTIONS,
      linearApiKey: "synthetic-key",
      assigneeId: "assignee-example",
    },
    dependencies({ linearClient: () => client }),
  );
}

describe("read-only publication preflight", () => {
  test("CLI flags select read-only access for an assignee who can access any public team", async () => {
    const { client, queries, project, team, members } = readClient();
    members.length = 0;
    const key = "lin_api_SYNTHETIC_PREFLIGHT_KEY";
    const assignee = "teammate@example.com";
    await using temp = await scopedTemporaryDirectory("publish-check-");
    await copyCompletedScan(temp.path);
    const environment = {
      CODEX_SECURITY_STATE_DIR: join(temp.path, "state"),
      CODEX_SECURITY_LINEAR_API_KEY: "wrong-key",
      CODEX_SECURITY_LINEAR_TEAM: "wrong-team",
      CODEX_SECURITY_LINEAR_PROJECT: "wrong-project",
    };
    const deps = cliDependencies({ currentDirectory: temp.path, environment });
    deps.checkScanPublication = (directory, options) =>
      checkScanPublicationInternal(directory, options, {
        environment,
        inspectPublicationStore: async () => [],
        linearClient: (configuration) => {
          expect(configuration).toEqual({
            apiKey: key,
            redirect: "error",
            signal: options.signal,
          });
          return client;
        },
      });
    const { stdout, stderr } = await expectCliExit(
      0,
      [
        "publish",
        "check",
        "scan",
        "--to",
        "linear",
        "--linear-team",
        OPTIONS.teamId,
        "--linear-project",
        OPTIONS.projectId,
        "--linear-api-key",
        key,
        "--linear-assignee",
        assignee,
        "--json",
      ],
      deps,
    );
    const result = JSON.parse(stdout);
    expect(stderr).toBe("");
    expect(queries.createIssue).not.toHaveBeenCalled();
    expect(team.members).not.toHaveBeenCalled();
    expect(queries.viewer).toHaveBeenCalled();
    expect(queries.team).toHaveBeenCalledWith(OPTIONS.teamId);
    expect(queries.project).toHaveBeenCalledWith(OPTIONS.projectId);
    expect(project.teams).toHaveBeenCalledWith(
      expect.objectContaining({ filter: { id: { eq: team.id } } }),
    );
    expect(queries.users).toHaveBeenCalledWith({
      filter: { email: { eqIgnoreCase: assignee } },
      first: 2,
    });
    expect(queries.user).toHaveBeenCalledWith("assignee-example");
    expect(result).toEqual({
      scanId: "scan_example_001",
      destination: PUBLICATION.destination,
      recorded: [],
      counts: { findings: 1, recorded: 0, pending: 1 },
      access: {
        transport: "linear-api",
        authentication: "verified",
        team: "verified",
        project: "verified",
        assignee: "verified",
        issueCreation: "not-tested",
      },
    });
  });

  test("checks team-only destinations without requesting a project or assignee", async () => {
    const { client, queries } = readClient();
    const publication = {
      ...PUBLICATION,
      destination: { type: "linear" as const, teamId: OPTIONS.teamId },
    };
    const result = await checkScanPublicationInternal(
      "scan",
      { destination: "linear", teamId: OPTIONS.teamId },
      dependencies({
        environment: { CODEX_SECURITY_LINEAR_API_KEY: "environment-key" },
        prepare: async () => publication,
        linearClient: () => client,
      }),
    );
    expect(result.access.team).toBe("verified");
    expect(queries.project).not.toHaveBeenCalled();
    expect(queries.users).not.toHaveBeenCalled();
    expect(queries.user).not.toHaveBeenCalled();
    expect(result.access.project).toBe("not-requested");
    expect(result.access.assignee).toBe("not-requested");
    expect(result.access.issueCreation).toBe("not-tested");
  });

  test("only direct API checks can reject a project belonging to a different team", async () => {
    const { client, teams } = readClient();
    teams[0]!.id = "other-team";
    const local = await checkScanPublicationInternal(
      "scan",
      OPTIONS,
      dependencies({
        linearClient: () => fail("No remote client should be constructed."),
      }),
    );
    expect(local.access.project).toBe("not-checked");
    await expect(checkAssignee(client)).rejects.toThrow(/does not belong/u);
  });

  test.each([
    ["project", { archivedAt: new Date(0) }, /project is archived/u],
    ["project", { autoArchivedAt: new Date(0) }, /project is archived/u],
    ["project", { trashed: true }, /project is archived or deleted/u],
    ["team", { retiredAt: new Date(0) }, /team is archived or retired/u],
    ["assignee", { active: false }, /assignee is inactive/u],
    ["assignee", { isAssignable: false }, /cannot be assigned/u],
  ] as const)(
    "rejects an unavailable %s with %j",
    async (resource, fields, message) => {
      const f = readClient();
      Object.assign(f[resource], fields);
      await expect(checkAssignee(f.client)).rejects.toThrow(message);
    },
  );

  test.each([
    ["public", false],
    ["private", true],
    ["restricted", true],
  ] as const)(
    "requires membership of the selected %s team despite parent access",
    async (visibility, publicTeamAccess) => {
      const { client, team, assignee, members } = readClient();
      team.visibility = visibility;
      assignee.canAccessAnyPublicTeam = publicTeamAccess;
      members[0]!.id = "other-member";
      await expect(checkAssignee(client)).rejects.toThrow(
        /assignee cannot access the selected team/,
      );
      expect(team.members).toHaveBeenCalledWith(
        expect.objectContaining({ filter: { id: { eq: assignee.id } } }),
      );
      members[0]!.id = assignee.id;
      expect((await checkAssignee(client)).access.assignee).toBe("verified");
    },
  );

  test("verifies local history before contacting Linear and preserves cancellation", async () => {
    const linearClient = mock(() => readClient().client);
    await expect(
      checkScanPublicationInternal(
        "scan",
        { ...OPTIONS, linearApiKey: "synthetic-key" },
        dependencies({
          inspectPublicationStore: async () => fail("Missing local history."),
          linearClient,
        }),
      ),
    ).rejects.toThrow("Missing local history.");
    const controller = new AbortController();
    controller.abort(new Error("Canceled preflight."));
    await expect(
      checkScanPublicationInternal(
        "scan",
        { ...OPTIONS, signal: controller.signal },
        dependencies({
          prepare: async () => fail("Must not prepare after cancellation."),
        }),
      ),
    ).rejects.toThrow("Canceled preflight.");
    expect(linearClient).not.toHaveBeenCalled();
  });

  test("forwards cancellation while history inspection is in progress", async () => {
    const controller = new AbortController();
    const reason = new Error("History check canceled.");
    await expect(
      checkScanPublicationInternal(
        "scan",
        {
          ...OPTIONS,
          signal: controller.signal,
          linearApiKey: "synthetic-key",
        },
        dependencies({
          inspectPublicationStore: cancelInspection(controller, reason),
          linearClient: () => fail("Canceled checks must not contact Linear."),
        }),
      ),
    ).rejects.toBe(reason);
  });

  test("stops before inspecting history when preparation is canceled", async () => {
    const controller = new AbortController();
    const reason = new Error("Preparation canceled.");
    const inspectPublicationStore = mock(resolving([]));
    await expect(
      checkScanPublicationInternal(
        "scan",
        { ...OPTIONS, signal: controller.signal },
        dependencies({
          prepare: async (_directory, options) => {
            expect(options.signal).toBe(controller.signal);
            controller.abort(reason);
            return PUBLICATION;
          },
          inspectPublicationStore,
        }),
      ),
    ).rejects.toBe(reason);
    expect(inspectPublicationStore).not.toHaveBeenCalled();
  });

  test("preserves provider response details on an access failure", async () => {
    const key = "lin_api_SYNTHETIC_PRIVATE_KEY";
    const { client } = readClient();
    client.team = (() =>
      fail(`Provider response included ${key}`)) as ReadClient["team"];
    const checking = checkScanPublicationInternal(
      "scan",
      { ...OPTIONS, linearApiKey: key },
      dependencies({ linearClient: () => client }),
    );
    await expect(checking).rejects.toThrow(`Provider response included ${key}`);
    await expect(checking).rejects.toThrow(/API key.*publication destination/u);
  });
});
