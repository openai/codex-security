import { expect, mock, test } from "bun:test";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { basename, delimiter, join } from "node:path";
import { main } from "../src/cli.js";
import { prepareContinuumAws } from "../src/continuum-aws.js";
import {
  collectContinuumFinding,
  collectContinuumIssues,
} from "../src/continuum-collector.js";
import { normalizeContinuumFindings } from "../src/continuum-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  continuumDetail,
  continuumEvidenceArtifact,
  continuumIssueExport,
  continuumRepository,
  continuumValidationArtifact,
  patchArtifact,
} from "./support/continuum-import-fixtures.js";

const command = ["import", "continuum", "example", "--format", "json"];

test.skipIf(process.platform === "win32")(
  "launches AWS outside the checkout with vetted settings and no Python on PATH",
  async () => {
    await using fixture = await scopedTemporaryDirectory("continuum-aws-");
    const cwd = join(fixture.path, "checkout");
    const tools = join(fixture.path, "tools");
    const observed = join(fixture.path, "observed");
    await mkdir(cwd);
    await mkdir(tools);
    await writeFile(
      join(tools, "aws"),
      [
        "#!/bin/sh",
        'printf \'%s\\n\' "$PWD" "$AWS_REGION" "$UNRELATED_SETTING" > "$AWS_TEST_OBSERVED"',
        "printf '{}\\n'",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );

    const environment = {
      PATH: tools,
      HOME: fixture.path,
      AWS_REGION: "us-east-1",
      AWS_TEST_OBSERVED: observed,
      UNRELATED_SETTING: "ignore me",
    };
    await expect(
      collectContinuumIssues({ environmentId: "example", cwd, environment }),
    ).rejects.toThrow("requires exactly one configured Git repository");
    expect(await readFile(observed, "utf8")).toBe(`${tools}\nus-east-1\n\n`);
  },
);

async function awsSettingsFixture(root: string) {
  const cwd = join(root, "checkout");
  const tools = join(root, "tools");
  const home = join(root, "home");
  await mkdir(cwd);
  await mkdir(tools);
  await mkdir(home);
  const executable = join(
    tools,
    process.platform === "win32" ? "aws.exe" : "aws",
  );
  await writeFile(executable, "", { mode: 0o755 });
  return {
    cwd,
    tools,
    home,
    executable,
    environment: {
      PATH: [cwd, tools].join(delimiter),
      HOME: home,
      USERPROFILE: home,
    },
  };
}

test("pins trusted AWS settings and excludes the selected checkout even when launched elsewhere", async () => {
  await using fixture = await scopedTemporaryDirectory("continuum-settings-");
  const {
    cwd: checkout,
    tools,
    home,
    executable,
    environment,
  } = await awsSettingsFixture(fixture.path);
  await writeFile(join(checkout, basename(executable)), "", { mode: 0o755 });
  const config = join(home, "config");
  const fromHome = (settings: NodeJS.ProcessEnv) =>
    prepareContinuumAws(
      home,
      { ...environment, ...settings },
      undefined,
      checkout,
    );
  const launch = await fromHome({
    AWS_CONFIG_FILE:
      process.platform === "win32"
        ? "%CONTINUUM_TEST_CONFIG%"
        : "$CONTINUUM_TEST_CONFIG",
    CONTINUUM_TEST_CONFIG: config,
  });
  expect(launch.executable).toBe(executable);
  expect(launch.cwd).toBe(tools);
  expect(launch.environment["PATH"]).toBe(tools);
  expect(launch.environment["AWS_CONFIG_FILE"]).toBe(config);
  expect(launch.environment["CONTINUUM_TEST_CONFIG"]).toBeUndefined();
  await expect(
    fromHome({ AWS_CONFIG_FILE: join(checkout, "profile") }),
  ).rejects.toThrow(
    "Use an AWS_CONFIG_FILE file outside the selected checkout.",
  );
  await expect(
    prepareContinuumAws(checkout, {
      ...environment,
      AWS_SHARED_CREDENTIALS_FILE: "credentials",
    }),
  ).rejects.toThrow(
    "Use an AWS_SHARED_CREDENTIALS_FILE file outside the selected checkout.",
  );
});

test.skipIf(process.platform === "win32")(
  "rejects aliases and custom AWS models linked from the checkout",
  async () => {
    await using fixture = await scopedTemporaryDirectory("continuum-settings-");
    const { cwd, home, environment } = await awsSettingsFixture(fixture.path);
    const settings = join(cwd, "settings");
    await writeFile(settings, "{}");
    const models = join(home, "models");
    const version = join(models, "example", "2020-01-01");
    await mkdir(version, { recursive: true });
    await symlink(settings, join(version, "service-2.json"));
    await expect(
      prepareContinuumAws(cwd, {
        ...environment,
        AWS_DATA_PATH: models,
      }),
    ).rejects.toThrow(
      "Use an AWS model path separate from the selected checkout",
    );

    const aliases = join(home, ".aws", "cli");
    await mkdir(aliases, { recursive: true });
    await symlink(settings, join(aliases, "alias"));
    await expect(prepareContinuumAws(cwd, environment)).rejects.toThrow(
      "Use an AWS CLI alias file outside the selected checkout.",
    );
  },
);

type Aws = (args: string[]) => Promise<Record<string, unknown>>;
type Artifact = { artifactId: string; artifactType: string; body: object };
const { issue, findings } = continuumIssueExport().issues[0]!;
const parent = { ...continuumDetail(), createdIssueId: issue.issueId };
function asArtifact(patch: { artifactId: string }): Artifact {
  return {
    artifactId: patch.artifactId,
    artifactType: "PATCH",
    body: { patch },
  };
}
const evidence = continuumEvidenceArtifact(issue.issueId);
const validation = continuumValidationArtifact();
const patch = patchArtifact("patch1", "+// example\n");
const issueArtifacts = [evidence, validation, asArtifact(patch)];
const sibling = {
  ...issue,
  issueId: "issue2",
  issueArn: issue.issueArn.replace(/issue1$/u, "issue2"),
  findingIds: ["two"],
  evidenceAvailability: "NONE",
};
const selectedArgs = ["--finding-id", "one", "--source-root", process.cwd()];
const namedArgs = [...selectedArgs, "--repository-name", "project"];

function option(args: string[], flag: string) {
  const index = args.indexOf(flag);
  return index === -1 ? undefined : args[index + 1];
}
function sources(
  repositories: readonly string[],
  s3 = false,
  integrationId = "git",
) {
  return {
    configuration: {
      codeConfiguration: {
        sourceConfiguration: {
          repositorySources: repositories.map((repository) => ({
            integrationId,
            repository,
          })),
          s3Sources: s3
            ? [{ integrationId: "archive", codePrefix: "code/" }]
            : [],
        },
      },
    },
  };
}
function awsFixture({
  finding = parent as ReturnType<typeof continuumDetail>,
  findingIds = issue.findingIds as readonly string[],
  artifacts = issueArtifacts as Artifact[],
  gitlab = false,
  s3 = false,
  integrationId = "git",
} = {}) {
  const run: Aws = async (args) => {
    const id = option(args, "--issue-id");
    const target = option(args, "--finding-id");
    switch (args[1]) {
      case "get-environment":
        return sources(
          [gitlab ? "example/team/project" : "example/project"],
          s3,
          integrationId,
        );
      case "get-integration":
        if (option(args, "--integration-id") === integrationId)
          return gitlab
            ? {
                integrationType: "GITLAB",
                providerDetails: {
                  gitlab: { instanceUrl: "https://gitlab.example.com/" },
                },
              }
            : { integrationType: "GITHUB" };
        break;
      case "list-code-issues":
        return {
          items: [issue, sibling].map(({ issueArn, issueId }) => ({
            issueArn,
            issueId,
          })),
        };
      case "get-code-issue":
        if (id === sibling.issueId) return sibling;
        if (id === issue.issueId) return { ...issue, findingIds };
        break;
      case "get-code-finding":
        if (target === "two") return findings[0]!;
        if (target === "one") return finding;
        break;
      case "list-code-issue-artifacts":
        if (id === issue.issueId)
          return {
            items: [
              ...artifacts.map(({ artifactId, artifactType }) => ({
                artifactId,
                artifactType,
              })),
              { artifactId: "decision1", artifactType: "DECISION" },
            ],
          };
        break;
      case "get-code-issue-artifact": {
        const response = artifacts.find(
          ({ artifactId }) => artifactId === option(args, "--artifact-id"),
        );
        if (id === issue.issueId && response) return response;
        break;
      }
    }
    throw new Error(`Unexpected AWS request ${args.join(" ")}`);
  };
  return run;
}

async function collect(aws: Aws, args: readonly string[] = [], expected = 0) {
  const cli = createCliTest(main);
  const code = await cli.runCli([...command, ...args], {
    ...dependencies(),
    collectContinuumIssues: (options) => collectContinuumIssues(options, aws),
    collectContinuumFinding: (options) => {
      expect(options.sourceRoot).toBe(process.cwd());
      return collectContinuumFinding(options, aws);
    },
  });
  const stderr = cli.stderr.text();
  expect(code, stderr).toBe(expected);
  if (expected === 0) return { capture: JSON.parse(cli.stdout.text()), stderr };
  expect(cli.stdout.text()).toBe("");
  return { stderr };
}
test("bulk import with S3 omits patches and reuses a finding shared by two issues", async () => {
  const aws = mock(awsFixture({ s3: true }));
  const { capture, stderr } = await collect(aws, [
    "--aws-profile",
    "example role",
    "--aws-region",
    "us-east-1",
  ]);
  expect(stderr).toBe("");
  expect(capture).toEqual({
    format: "aws-continuum-code-issues/v1",
    environmentId: "example",
    sourceRepositoryUrl: continuumRepository,
    issues: [
      {
        issue: { ...issue, artifacts: [evidence, validation] },
        findings: [parent, findings[0]],
      },
      { issue: { ...sibling, artifacts: [] }, findings: [findings[0]] },
    ],
  });
  const calls = aws.mock.calls.map(([args]) => args);
  expect(
    calls.filter((args) => option(args, "--finding-id") === "two"),
  ).toHaveLength(1);
  expect(calls.some((args) => option(args, "--artifact-id") === "patch1")).toBe(
    false,
  );
  for (const args of calls) {
    expect(args[0]).toBe("continuum");
    expect(option(args, "--profile")).toBe("example role");
    expect(option(args, "--region")).toBe("us-east-1");
    expect(option(args, "--output")).toBe("json");
    expect(args).toContain("--no-cli-pager");
    if (args[1] !== "get-integration")
      expect(option(args, "--environment-id")).toBe("example");
  }
});

test("imports accept a hyphenated integration ID and refuse one that looks like an option", async () => {
  const aws = awsFixture({ integrationId: "a1b2-c3d4" });
  const { capture } = await collect(aws);
  expect(capture.sourceRepositoryUrl).toBe(continuumRepository);
  expect((await collect(aws, selectedArgs)).capture.finding).toEqual(parent);

  const refused = mock(awsFixture({ integrationId: "--debug" }));
  await collect(refused, [], 2);
  await collect(refused, selectedArgs, 2);
  expect(refused.mock.calls.map(([args]) => args[1])).toEqual([
    "get-environment",
    "get-environment",
  ]);
});

test("Git-only import binds self-managed GitLab and preserves patches through normalization", async () => {
  const { capture } = await collect(awsFixture({ gitlab: true }));
  expect(capture.sourceRepositoryUrl).toBe(
    "https://gitlab.example.com/example/team/project",
  );
  expect(normalizeContinuumFindings(capture)).toMatchObject({
    findings: [
      {
        source_finding_id: issue.issueArn,
        evidence: {
          details: { scanner_verdict: "EXPLOITABLE" },
          source_data: {
            patches: [patch],
            evidence_artifacts: [evidence, validation],
          },
        },
      },
      { source_finding_id: sibling.issueArn },
    ],
  });
});

test.each(
  [[], ["example/project", "example/other"]].map((repositories) => ({
    repositories,
  })),
)(
  "refuses ambiguous bulk imports with Git sources $repositories before listing issues",
  async ({ repositories }) => {
    const aws = mock(async (_args: string[]) => sources(repositories, true));
    expect((await collect(aws, [], 2)).stderr).toContain(
      `requires exactly one configured Git repository. This environment has ${repositories.length}.`,
    );
    expect(aws.mock.calls.map(([args]) => args[1])).toEqual([
      "get-environment",
    ]);
  },
);

test.each([
  ["bulk", "list-code-issues", "NextToken", "complete Continuum issue list"],
  [
    "bulk",
    "list-code-issue-artifacts",
    "NextToken",
    "complete Continuum issue artifact list",
  ],
  [
    "selected",
    "list-code-issue-artifacts",
    "nextToken",
    "complete Continuum issue artifact list",
  ],
  ["bulk", "get-code-finding", null, "AWS AccessDenied"],
  ["selected", "get-code-issue-artifact", null, "AWS AccessDenied"],
  ["selected", "get-code-issue", null, "AWS AccessDenied"],
] as const)(
  "emits no partial %s capture when %s fails",
  async (mode, operation, token, message) => {
    const run = awsFixture({
      artifacts: [
        asArtifact(patch),
        {
          ...validation,
          body: { validationEvidence: { exploitable: "UNCERTAIN" } },
        },
      ],
    });
    const { stderr } = await collect(
      async (args) => {
        const result = await run(args);
        if (
          args[1] !== operation ||
          option(args, "--artifact-id") === patch.artifactId
        )
          return result;
        if (token) return { ...result, [token]: "next" };
        throw new Error(message);
      },
      mode === "selected" ? namedArgs : [],
      2,
    );
    expect(stderr).toContain(message);
  },
);

const issueProof = [
  {
    ...validation,
    body: {
      validationEvidence: {
        exploitable: "UNCERTAIN",
        sourceAnalysis: {
          summary: "The example is reachable for local users.",
        },
      },
    },
  },
  {
    ...validation,
    artifactId: "validation2",
    body: { raw: "Example validation output." },
  },
];
const validationIssue = {
  issueArn: issue.issueArn,
  issueId: issue.issueId,
  findingIds: ["one"],
};

test("merged findings collect only the destination issue's proof and named source's patches", async () => {
  const finding = {
    ...continuumDetail(),
    createdIssueId: "original",
    duplicateOfIssueId: "duplicate",
    mergedIntoIssueId: "issue1",
  };
  const other = { ...patch, artifactId: "other", repositoryName: "archive" };
  const { repositoryName: _name, ...unnamed } = {
    ...patch,
    artifactId: "unnamed",
  };
  const aws = mock(
    awsFixture({
      finding,
      findingIds: ["one"],
      artifacts: [...issueProof, ...[unnamed, other, patch].map(asArtifact)],
    }),
  );
  const { capture, stderr } = await collect(aws, [
    ...namedArgs,
    "--aws-profile",
    "selected role",
    "--aws-region",
    "us-east-2",
  ]);
  expect(option(aws.mock.calls[0]![0], "--profile")).toBe("selected role");
  expect(option(aws.mock.calls[0]![0], "--region")).toBe("us-east-2");
  expect(
    aws.mock.calls.filter(([args]) => args[1] === "get-code-issue"),
  ).toHaveLength(1);
  const patches = [{ ...patch, issueArn: issue.issueArn }];
  expect(capture).toEqual({
    finding,
    patches,
    validationIssue,
    evidenceArtifacts: issueProof,
  });
  expect(stderr).toContain(
    "Skipped Continuum patch unnamed: AWS did not identify its repository.",
  );
  for (const target of ["local", "cloud"] as const) {
    const { findings } = normalizeContinuumFindings(
      capture,
      continuumRepository,
      target,
    );
    expect(findings[0]?.evidence).toMatchObject({
      details: { scanner_verdict: finding.validation.verdict },
      source_data: {
        validation_issue: validationIssue,
        evidence_artifacts: issueProof,
        patches,
      },
    });
  }
});

const duplicate = { ...continuumDetail(), duplicateOfIssueId: "issue1" };

async function collectSelectedArtifacts(
  findingIds: readonly string[],
  artifacts: Artifact[],
) {
  const aws = mock(awsFixture({ finding: duplicate, findingIds, artifacts }));
  const { capture } = await collect(aws, namedArgs);
  return { capture, aws };
}

test("a bundled validation artifact includes only the selected finding's proof and verdict alongside its patch", async () => {
  const artifact = continuumValidationArtifact();
  const validation = artifact.body.validationEvidence;
  const selected = {
    ...validation.perFindingResults[0]!,
    exploitArtifact: validation.exploitArtifact,
  };
  const sibling = validation.perFindingResults[1]!;
  const bundle = {
    ...artifact,
    metadata: { siblingFinding: sibling.findingId },
    body: {
      validationEvidence: {
        ...validation,
        exploitable: "UNCERTAIN",
        perFindingResults: [sibling, selected],
      },
    },
  };
  const selectedBody = {
    validationEvidence: {
      terminalStatus: validation.terminalStatus,
      exploitable: selected.exploitable,
      perFindingResults: [selected],
    },
  };
  const { capture } = await collectSelectedArtifacts(
    ["one", "two"],
    [
      bundle,
      {
        ...artifact,
        artifactId: "sibling",
        body: {
          validationEvidence: {
            exploitable: sibling.exploitable,
            perFindingResults: [sibling],
          },
        },
      },
      asArtifact(patch),
    ],
  );
  expect(capture).toEqual({
    finding: duplicate,
    patches: [patch],
    evidenceArtifacts: [{ ...artifact, body: selectedBody }],
  });
});

test("conflicting results retain only the verified issue verdict in live and saved captures", async () => {
  const descriptor = continuumValidationArtifact();
  const artifacts = [
    {
      ...descriptor,
      body: {
        validationEvidence: {
          exploitable: "UNCERTAIN",
          terminalStatus: "FAILED",
          sourceAnalysis: { summary: "Bundled analysis" },
          perFindingResults: [
            { findingId: "one", exploitable: "EXPLOITABLE" },
            { findingId: "one", exploitable: "NOT_EXPLOITABLE" },
          ],
        },
      },
    },
  ];
  const { capture } = await collectSelectedArtifacts(["one"], artifacts);
  const proof = [
    {
      ...descriptor,
      body: {
        validationEvidence: {
          exploitable: "UNCERTAIN",
          terminalStatus: "FAILED",
        },
      },
    },
  ];
  expect(capture).toEqual({
    finding: duplicate,
    validationIssue,
    evidenceArtifacts: proof,
  });
  const saved = { finding: duplicate, evidenceArtifacts: artifacts };
  function replay(input: unknown) {
    return normalizeContinuumFindings(input, continuumRepository).findings[0]!
      .evidence;
  }
  const verified = replay({ ...saved, validationIssue });
  expect(verified.source_data?.["validation_issue"]).toEqual(validationIssue);
  expect(verified.source_data?.["evidence_artifacts"]).toEqual(proof);
  expect(verified.details?.["scanner_verdict"]).toBe(
    duplicate.validation.verdict,
  );
  expect(verified).toEqual(replay(capture));
  const unverified = replay(saved);
  expect(unverified.source_data).not.toHaveProperty("evidence_artifacts");
  expect(unverified).toEqual(replay(duplicate));
});

test.each([[["one", "two"]], [["two"]]] as const)(
  "single-finding import omits issue-wide proof linked to %j",
  async (findingIds) => {
    const { capture, aws } = await collectSelectedArtifacts(
      findingIds,
      issueProof,
    );
    expect(capture).toEqual(duplicate);
    expect(
      aws.mock.calls.filter(([args]) => args[1] === "get-code-issue"),
    ).toHaveLength(1);
  },
);

test("accepts unnamed patches after checking the environment is Git-only", async () => {
  const { repositoryName: _, ...unnamed } = patch;
  const run = awsFixture({ artifacts: [asArtifact(unnamed)] });
  expect(await collect(run, selectedArgs)).toEqual({
    capture: { finding: parent, patches: [unnamed] },
    stderr: "",
  });
});
test.each([
  { repositories: ["example/project"], s3: true },
  { repositories: ["example/project", "example/other"], s3: false },
  { repositories: [], s3: false },
])(
  "requires --repository-name with sources $repositories, S3 $s3",
  async ({ repositories, s3 }) => {
    const aws = mock(async (_args: string[]) => sources(repositories, s3));
    expect((await collect(aws, selectedArgs, 2)).stderr).toContain(
      "Pass --repository-name",
    );
    expect(aws.mock.calls.map(([args]) => args[1])).toEqual([
      "get-environment",
    ]);
  },
);

test("an unlinked finding needs no issue lookup", async () => {
  const finding = continuumDetail();
  const aws = mock(awsFixture({ finding }));
  expect((await collect(aws, namedArgs)).capture).toEqual(finding);
  expect(aws.mock.calls.map(([args]) => args[1])).toEqual(["get-code-finding"]);
});

test("import continuum rejects inconsistent finding options before collecting", async () => {
  const bulk = mock(collectContinuumIssues);
  const selected = mock(collectContinuumFinding);
  const root = ["--source-root", process.cwd()];
  for (const [args, message] of [
    [root, "require --finding-id"],
    [["--finding-id", "one"], "requires --source-root"],
    [
      ["--finding-id", "one", "--source-root", "relative"],
      "must be an absolute path",
    ],
    [
      ["--finding-id", "one", ...root, "--single-repository"],
      "--single-repository",
    ],
  ] as const) {
    const cli = createCliTest(main);
    expect(
      await cli.runCli([...command, ...args], {
        ...dependencies(),
        collectContinuumIssues: bulk,
        collectContinuumFinding: selected,
      }),
    ).not.toBe(0);
    expect(cli.stderr.text()).toContain(message);
  }
  const cli = createCliTest(main);
  const arn = "arn:aws:continuum:us-east-1:000000000000:environments/example";
  expect(
    await cli.runCli(command.with(2, arn), {
      ...dependencies(),
      collectContinuumIssues: bulk,
    }),
  ).not.toBe(0);
  expect(bulk).not.toHaveBeenCalled();
  expect(selected).not.toHaveBeenCalled();
});
