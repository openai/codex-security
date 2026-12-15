export function sonarCapture(repositoryUrl: string) {
  return {
    format: "sonar-issues/v1" as const,
    server: "https://sonarcloud.io",
    organization: "example",
    project: "example_project",
    branch: "main",
    repositoryUrl,
    pages: [
      {
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [
          {
            key: "issue-1",
            project: "example_project",
            component: "example_project:service.ts",
            rule: "example:R1",
            type: "VULNERABILITY",
            severity: "CRITICAL",
            message: "Reviewed evidence",
          },
        ],
      },
    ],
  };
}
