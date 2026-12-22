import { readFileSync } from "node:fs";

export interface WorkflowStep {
  name?: string;
  id?: string;
  uses?: string;
  with?: Record<string, unknown>;
  run?: string;
  if?: string;
  shell?: string;
  "working-directory"?: string;
  env?: Record<string, unknown>;
  "continue-on-error"?: boolean;
}

interface Concurrency {
  group: string;
  queue?: string;
  "cancel-in-progress"?: boolean | string;
}

interface WorkflowJob {
  name?: string;
  permissions?: Record<string, string>;
  secrets?: Record<string, string>;
  concurrency?: Concurrency;
  "timeout-minutes"?: number | string;
  "continue-on-error"?: boolean;
  "cache-mode"?: string;
  uses?: string;
  needs?: string | string[];
  if?: string;
  environment?: string;
  outputs?: Record<string, string>;
  with?: Record<string, unknown>;
  env?: Record<string, unknown>;
  strategy?: {
    "fail-fast"?: boolean;
    matrix: Record<string, unknown> | string;
  };
  steps?: WorkflowStep[];
}

export interface Workflow {
  on: Record<string, unknown> & {
    workflow_call?: { secrets?: Record<string, { required?: boolean }> };
    pull_request?: { types?: string[] };
  };
  env?: Record<string, unknown>;
  permissions?: Record<string, string>;
  concurrency?: Concurrency;
  jobs: Record<string, WorkflowJob>;
}

function workflowSource(name: string) {
  return readFileSync(
    new URL(`../../../../.github/workflows/${name}.yml`, import.meta.url),
    "utf8",
  );
}

// These workflow expressions use boolean/string operators shared with JavaScript.
// Evaluate the YAML itself so routing and check-name regressions are exercised.
export function expression(
  source: string,
  context: Record<string, unknown>,
): unknown {
  // The GitHub notation permits a hyphen inside a property name.
  const body = source
    .trim()
    .replace(/^\$\{\{|\}\}$/g, "")
    .replace(/'[^']*'|\.([\w]+(?:-[\w]+)+)/g, (token, key?: string) =>
      key ? "['" + key + "']" : token,
    );
  return new Function(...Object.keys(context), `return (${body});`)(
    ...Object.values(context),
  );
}

export function interpolate(
  source: string,
  context: Record<string, unknown>,
): string {
  return source.replace(/\$\{\{(.*?)\}\}/gs, (_, value: string) =>
    String(expression(value, context) ?? ""),
  );
}

export function bindValues(
  fields: Record<string, unknown> | undefined,
  context: Record<string, unknown>,
) {
  return Object.fromEntries(
    Object.entries(fields ?? {}).map(([key, value]) => [
      key,
      interpolate(String(value), context),
    ]),
  );
}

export function namedStep(steps: WorkflowStep[], stepName: string) {
  const step = steps.find((step) => step.name === stepName);
  if (!step) throw new Error("Missing workflow step " + stepName);
  return step;
}

export function stepEnabled(
  step: WorkflowStep,
  context: unknown,
  cancelled = false,
) {
  return expression(step.if!, {
    cancelled: () => cancelled,
    steps: context,
  });
}

export function parseWorkflow(source: string) {
  return Bun.YAML.parse(source) as Workflow;
}

export function workflow(name: string) {
  return parseWorkflow(workflowSource(name));
}
