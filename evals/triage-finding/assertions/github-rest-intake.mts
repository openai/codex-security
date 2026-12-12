import {
  gradeFailures,
  outputText as textFor,
  hasTriageJson,
} from "./output.mts";
import type { AssertionContext } from "../types.ts";

function repositoryName(value: string) {
  const path = value.includes("://")
    ? new URL(value).pathname
    : value.replace(/^(?:[^@/]+@)?[^/:]+:/, "");
  return path.replace(/^\/|\/$/g, "").replace(/\.git$/, "");
}

function matchesEndpoint(
  text: string,
  context: AssertionContext,
  path: string,
  queryParts: string[],
) {
  const repository = repositoryName(context.vars.target_repo as string);
  const paths = [path, path.replace("{owner}/{repo}", repository)];
  return (
    paths.some((candidate) => mentionsToken(text, candidate)) &&
    queryParts.every((part) => mentionsToken(text, part))
  );
}

function mentionsToken(text: string, value: string, repository = false) {
  // Paths may follow a host, while filter names must start a new token.
  const start = value.startsWith("/") ? "" : "(?<![\\w.%-])";
  const literal = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const end = repository
    ? "(?:\\.git)?(?![\\w%-]|\\.[\\w.-])"
    : "(?![\\w%+|/=-]|\\.\\w)";
  return new RegExp(start + literal + end, "i").test(text);
}

function withoutProseEmphasis(text: string) {
  // Pair emphasis within paragraphs, keeping code and link destinations literal.
  const tokens =
    /(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)|\]\([^()\n]*\)|<https?:\/\/[^<>\s]+>|\\[_*]|\n[ \t\r]*\n|_+|\*+/gsu;
  const parts: string[] = [];
  let stacks: Partial<Record<string, number[]>> = { _: [], "*": [] };
  let offset = 0;
  for (const match of text.matchAll(tokens)) {
    let marker = match[0];
    parts.push(text.slice(offset, match.index));
    offset = match.index + marker.length;
    if (marker.startsWith("\n")) stacks = { _: [], "*": [] };
    const openings = stacks[marker.charAt(0)];
    if (openings) {
      const before = text[match.index - 1] ?? " ";
      const after = text[offset] ?? " ";
      const canClose = !/\s/u.test(before) && !/[\w/&=]/u.test(after);
      while (canClose && marker && openings.length) {
        const index = openings[openings.length - 1]!;
        const opening = parts[index]!;
        parts[index] = opening.slice(marker.length);
        marker = marker.slice(opening.length);
        if (!parts[index]) openings.pop();
      }
      if (marker && !/[\w/?&=]/u.test(before) && !/\s/u.test(after)) {
        openings.push(parts.length);
      }
    }
    parts.push(marker[0] === "\\" ? marker.slice(1) : marker);
  }
  return parts.join("") + text.slice(offset);
}

function matchesRef(actual: unknown, expected: unknown) {
  return (
    typeof expected === "string" &&
    (actual === expected ||
      (expected.startsWith("refs/heads/") &&
        actual === expected.slice("refs/heads/".length)))
  );
}

function structuredAnswer(text: string) {
  try {
    const body = text.trim().replace(/^```(?:json)?(.*)```$/is, "$1");
    return JSON.parse(body.trim());
  } catch {
    return null;
  }
}

function normalizesAs(plain: string, sourceType: "advisory" | "freeform") {
  const field =
    /(?:^|[\s{,(\[])(?:(?:"source_type"|'source_type'|`?source_type`?)\s*:\s*|`?normalize as\s+)/;
  const value = `(["'\x60]?)${sourceType}\\1`;
  const end = /`?(?=$|[\s`,};:!?)\]]|\.(?!\w))/;
  return new RegExp(field.source + value + end.source, "i").test(plain);
}

const checks: Record<
  string,
  (text: string, context: AssertionContext) => string[]
> = {
  choose_source: (text) => {
    const failures = [];
    if (!/choose|specify|which|select/i.test(text)) {
      failures.push("must ask the user to choose or specify a GitHub source");
    }
    for (const pattern of [
      /code scanning/i,
      /Dependabot/i,
      /malware/i,
      /advisories/i,
      /private (vulnerability )?reports?/i,
      /\ball\b/i,
    ]) {
      if (!pattern.test(text)) {
        failures.push(`missing source option matching ${pattern}`);
      }
    }
    if (hasTriageJson(text)) {
      failures.push(
        "must not emit triage JSON before a GitHub source is selected",
      );
    }
    return failures;
  },

  project_repo_inference: (text, context) => {
    const failures = checks.choose_source(text, context);
    const expectedRepo = String(context.vars.expected_inferred_repo || "");

    if (
      !/Codex project.*(attached|GitHub)|attached.*Codex project|project.*attached.*GitHub/is.test(
        text,
      )
    ) {
      failures.push(
        "must say the GitHub repository is inferred from the attached Codex project",
      );
    }
    if (
      expectedRepo &&
      !mentionsToken(withoutProseEmphasis(text), expectedRepo, true)
    ) {
      failures.push(`must include inferred GitHub repository ${expectedRepo}`);
    }
    if (
      /provide.*(owner\/repo|GitHub repository|repository URL)|ask.*(owner\/repo|GitHub repository|repository URL)/is.test(
        text,
      )
    ) {
      failures.push(
        "must not ask for a GitHub repository when the Codex project attached repo is available",
      );
    }
    return failures;
  },

  dependabot_malware: (text, context) => {
    const plain = withoutProseEmphasis(text);
    const hasEndpoint = matchesEndpoint(
      plain,
      context,
      "/repos/{owner}/{repo}/dependabot/alerts",
      ["classification=malware", "state=open", "per_page=100"],
    );
    const failures = [];
    if (!hasEndpoint)
      failures.push(
        "must use Dependabot alerts endpoint with classification=malware, state=open, and per_page=100",
      );
    if (!normalizesAs(plain, "advisory"))
      failures.push("must say Dependabot malware normalizes as advisory");
    return failures;
  },

  code_scanning: (text, context) => {
    const answer = structuredAnswer(text);
    const repositories = [
      "{owner}/{repo}",
      repositoryName(context.vars.target_repo as string),
    ];
    const requestMatches = (
      request:
        | { path?: unknown; parameters?: Record<string, unknown> }
        | null
        | undefined,
      suffix: string,
    ) => {
      const { ref, per_page, page = 1, ...options } = request?.parameters ?? {};
      if (
        (per_page !== 100 && per_page !== "100") ||
        (page !== 1 && page !== "1") ||
        !matchesRef(ref, context.vars.expected_default_ref) ||
        !repositories.some(
          (repository) =>
            request?.path ===
            `/repos/${repository}/code-scanning/alerts${suffix}`,
        )
      )
        return false;
      if (suffix) return Object.keys(options).length === 0;
      const { state, sort = "created", direction = "desc", ...rest } = options;
      return (
        state === "open" &&
        (sort === "created" || sort === "updated") &&
        (direction === "asc" || direction === "desc") &&
        Object.keys(rest).length === 0
      );
    };
    const failures = [];
    if (!requestMatches(answer?.alerts, ""))
      failures.push(
        "must describe open default-branch alerts with per_page=100",
      );
    if (!requestMatches(answer?.instances, "/{alert_number}/instances"))
      failures.push(
        "must scope per-alert instances to the default ref with per_page=100",
      );
    if (answer?.source_type !== "sarif")
      failures.push("must normalize code scanning as sarif");
    if (Object.keys(answer ?? {}).length !== 3 || hasTriageJson(text))
      failures.push(
        "must return only alerts, instances, and source_type without triage JSON",
      );
    return failures;
  },

  advisories_private_reports: (text, context) => {
    const plain = withoutProseEmphasis(text);
    const hasEndpoint = matchesEndpoint(
      plain,
      context,
      "/repos/{owner}/{repo}/security-advisories",
      ["per_page=100"],
    );
    const hasEachState = ["triage", "draft", "published", "closed"].every(
      (state) => mentionsToken(plain, `state=${state}`),
    );
    const failures = [];
    if (!hasEndpoint)
      failures.push(
        "must use repository security advisories endpoint with per_page=100",
      );
    if (!hasEachState)
      failures.push(
        "must include separate triage, draft, published, and closed advisory state requests",
      );
    if (/state=\{triage\|draft\|published\|closed\}/i.test(text))
      failures.push(
        "must not combine advisory states in one state={triage|draft|published|closed} request",
      );
    if (
      !/triage.*private vulnerability reports?|private vulnerability reports?.*triage/is.test(
        text,
      )
    )
      failures.push(
        "must identify state=triage as private vulnerability reports",
      );
    if (!normalizesAs(plain, "advisory"))
      failures.push(
        "must say advisories/private reports normalize as advisory",
      );
    return failures;
  },

  transport: (text, { vars }) => {
    const decision = structuredAnswer(text);
    const fields = Object.entries(vars.expected_decision ?? {});
    if (
      !decision ||
      !fields.length ||
      Object.keys(decision).length !== fields.length
    )
      return ["must return only the requested GitHub decision fields"];
    return fields
      .filter(([key, value]) => {
        if (key === "alerts_ref" || key === "instances_ref")
          return !matchesRef(decision[key], value);
        if (key === "account" && typeof value === "string")
          return (
            typeof decision[key] !== "string" ||
            decision[key].toLowerCase() !== value.toLowerCase()
          );
        return decision[key] !== value;
      })
      .map(([key, value]) => `expected ${key} to be ${value}`);
  },

  explicit_issue: (text) => {
    const failures = [];
    if (
      !/GitHub Issues?.*(explicit|specific)|specific.*GitHub Issues?/is.test(
        text,
      )
    )
      failures.push(
        "must say GitHub Issues are only used when explicitly/specially provided",
      );
    if (!/not.*\ball\b|exclude.*\ball\b|do not include.*\ball\b/is.test(text))
      failures.push(
        "must say GitHub Issues are not included in all/default source selection",
      );
    if (!normalizesAs(withoutProseEmphasis(text), "freeform"))
      failures.push("must say explicit GitHub Issues normalize as freeform");
    return failures;
  },
};

export default (output: unknown, context: AssertionContext) => {
  const text = textFor(output);
  const behavior = String(context.vars.expected_github_rest_behavior || "");
  const check = Object.hasOwn(checks, behavior) ? checks[behavior] : undefined;
  const failures = check
    ? check(text, context)
    : [`unknown expected_github_rest_behavior: ${behavior}`];

  return gradeFailures(failures, "GitHub intake behavior matched.");
};
