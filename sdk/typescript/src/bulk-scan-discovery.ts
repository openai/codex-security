import { createHash } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { join } from "node:path";
import { stdin } from "node:process";
import { Writable } from "node:stream";
import type { Octokit } from "@octokit/core";
import Papa from "papaparse";
import {
  createInventory,
  INVENTORY_FILENAME,
} from "./bulk-inventory-writer.js";
import { createAuthenticatedGitHub } from "./github.js";
import {
  requireTrustedOutputAncestor,
  requireOutputDirectoryOwnership,
  resolveInputPath,
  validateOutputDir,
} from "./runtime.js";
import { nullIfMissingFile, pathAncestors } from "./targets.js";
import { CLI_NAME } from "./version.js";

const GITHUB_REPOSITORIES_QUERY = `
  query($owner: String!, $cursor: String) {
    repositoryOwner(login: $owner) {
      repositories(
        first: 100
        after: $cursor
        isArchived: false
        isFork: false
        ownerAffiliations: [OWNER]
        orderBy: { field: PUSHED_AT, direction: DESC }
      ) {
        nodes {
          nameWithOwner
          pushedAt
          defaultBranchRef { target { oid } }
        }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
`;

interface GitHubRepository {
  fullName: string;
  revision: string;
}

interface GitHubRepositoriesResponse {
  repositoryOwner: {
    repositories: {
      nodes: Array<{
        nameWithOwner: string;
        pushedAt: string | null;
        defaultBranchRef: { target: { oid: string } | null } | null;
      } | null> | null;
      pageInfo: { hasNextPage: boolean; endCursor: string | null };
    };
  } | null;
}

type PromptOption<Value> = { label: string; value: Value; short?: string };
type SearchOption<Value> = PromptOption<Value> & { searchText?: string };

export interface BulkScanPrompt {
  isInteractive(): boolean;
  write(value: string): void;
  confirm(
    question: string,
    defaultValue?: boolean,
    signal?: AbortSignal,
  ): Promise<boolean>;
  input(
    question: string,
    defaultValue?: string,
    signal?: AbortSignal,
    prefill?: "editable",
  ): Promise<string>;
  select<Value extends string>(
    question: string,
    options: readonly SearchOption<Value>[],
    presentation?: { header?: string },
    signal?: AbortSignal,
  ): Promise<Value>;
  checkbox<Value extends string>(
    question: string,
    options: readonly (PromptOption<Value> & { checked?: boolean })[],
    presentation?: { header?: string; required?: boolean },
    signal?: AbortSignal,
  ): Promise<Value[]>;
}

export interface BulkScanDiscoveryDependencies {
  prompt: BulkScanPrompt;
  now(): number;
  currentDirectory(): string;
  githubHost?: string;
  createGitHub(host: string, signal?: AbortSignal): Promise<Octokit>;
}

export interface BulkScanWizardResult {
  inputPath: string;
  inventory: string;
  outputDir: string;
  githubHost: string;
}

interface PromptOutput {
  write(value: string): unknown;
  readonly isTTY?: boolean;
  readonly columns?: number;
}

export function createBulkScanDiscoveryDependencies(options: {
  output: PromptOutput;
  now(): number;
  currentDirectory(): string;
}): BulkScanDiscoveryDependencies {
  return {
    prompt: createTerminalPrompt(options.output),
    now: options.now,
    currentDirectory: options.currentDirectory,
    ...(process.env["GH_HOST"]?.trim()
      ? { githubHost: process.env["GH_HOST"].trim() }
      : {}),
    createGitHub: (host, signal) =>
      createAuthenticatedGitHub(host, {
        environment: process.env,
        currentDirectory: options.currentDirectory(),
        signal,
      }),
  };
}

export async function runBulkScanWizard(
  dependencies: BulkScanDiscoveryDependencies,
  signal?: AbortSignal,
  defaultOutputDir = "./security-scans",
): Promise<BulkScanWizardResult | null> {
  const { prompt } = dependencies;
  if (!prompt.isInteractive()) {
    throw new Error(
      `Interactive repository selection requires a terminal. Provide a CSV with '${CLI_NAME} bulk-scan repositories.csv --output-dir ./security-scans'.`,
    );
  }
  signal?.throwIfAborted();

  const githubHost = dependencies.githubHost ?? "github.com";
  const github = await dependencies.createGitHub(githubHost, signal);
  const owner = await selectGitHubOwner(github, prompt, signal);
  prompt.write("\nFinding active repositories...\n");
  const discovered = await discoverGitHubRepositories(
    github,
    owner,
    dependencies.now() - 90 * 86_400_000,
    signal,
  );
  if (discovered.length === 0) {
    prompt.write("\nNo repositories matched your selection.\n");
    return null;
  }

  prompt.write(`\nFound ${formatRepositoryCount(discovered.length)}.\n`);
  const repositories = await selectGitHubRepositories(
    discovered,
    prompt,
    signal,
  );

  const requested = resolveInputPath(
    await prompt.input(
      "Where should scan results be saved?",
      defaultOutputDir,
      signal,
    ),
    dependencies.currentDirectory(),
  );
  const outputDir = (await validateOutputDir(requested, true))!;
  const inputPath = join(outputDir, INVENTORY_FILENAME);
  const reviewed = [];
  for (const path of [...pathAncestors(outputDir)].reverse()) {
    const entry = await lstat(path, { bigint: true }).catch(nullIfMissingFile);
    if (!entry) break;
    if (!entry.isDirectory())
      throw new Error(`Expected a real directory: ${path}`);
    reviewed.push({ path, entry });
  }
  const anchor = reviewed.at(-1)!;
  // Hold the directory through confirmation so its identity cannot be reused.
  // Linux O_PATH and Darwin O_SEARCH need no permission to list its contents.
  let flags = constants.O_RDONLY;
  if (process.platform !== "win32") {
    flags |= constants.O_DIRECTORY | constants.O_NOFOLLOW;
    if (process.platform === "linux") flags |= 0x200000; // O_PATH
    if (process.platform === "darwin") flags |= 0x40000000; // O_EXEC
  }
  const held = await open(anchor.path, flags);
  try {
    const info = await held.stat({ bigint: true });
    if (
      !info.isDirectory() ||
      info.ino !== anchor.entry.ino ||
      (process.platform !== "win32" && info.dev !== anchor.entry.dev)
    ) {
      throw new Error(`Scan output directory changed: ${anchor.path}`);
    }
    if (anchor.path === outputDir) await validateWizardOutput(outputDir, info);
    prompt.write(
      `\nReady to scan ${formatRepositoryCount(repositories.length)}?\n` +
        `Results: ${outputDir}\nRepository list: ${inputPath}\n`,
    );
    if (!(await prompt.confirm("Start scanning?", false, signal))) {
      prompt.write("\nScan canceled.\n");
      return null;
    }
    signal?.throwIfAborted();

    // Recheck the reviewed path and its permissions before creating anything.
    for (const { path, entry } of reviewed) {
      const current = await lstat(path, { bigint: true });
      if (
        !current.isDirectory() ||
        current.dev !== entry.dev ||
        current.ino !== entry.ino
      ) {
        throw new Error(
          `Scan output directory changed during confirmation: ${path}`,
        );
      }
      if (path === outputDir) await validateWizardOutput(path, current);
      else if (process.platform !== "win32") {
        requireTrustedOutputAncestor(
          { uid: Number(current.uid), mode: Number(current.mode) },
          path,
        );
      }
    }
    const inventory = `${Papa.unparse(
      repositories.map(({ fullName, revision }) => ({
        id: repositoryId(fullName),
        repository: `https://${githubHost}/${fullName}.git`,
        revision,
      })),
    )}\n`;
    await createInventory(anchor, outputDir, inventory, signal);
    return { inputPath, inventory, outputDir, githubHost };
  } finally {
    await held.close();
  }
}

async function selectGitHubOwner(
  github: Octokit,
  prompt: BulkScanPrompt,
  signal?: AbortSignal,
): Promise<string> {
  const [firstPage, user] = await Promise.all([
    github.request("GET /user/orgs", { per_page: 100, request: { signal } }),
    github.request("GET /user", { request: { signal } }),
  ]);
  const organizations = [...firstPage.data];
  let response = firstPage;
  let page = 1;
  while (response.headers.link?.includes('rel="next"')) {
    signal?.throwIfAborted();
    response = await github.request("GET /user/orgs", {
      per_page: 100,
      page: ++page,
      request: { signal },
    });
    organizations.push(...response.data);
  }
  const personal = user.data.login;
  const owners = [personal, ...organizations.map(({ login }) => login)].sort();
  if (owners.length > 1) {
    return await prompt.select(
      "Which account or organization should we scan?",
      owners.map((owner) => ({ label: owner, value: owner })),
      undefined,
      signal,
    );
  }
  prompt.write(`\nFinding repositories in ${personal}.\n`);
  return personal;
}

function formatRepositoryCount(count: number): string {
  return count === 1 ? "1 repository" : `${count} repositories`;
}

async function selectGitHubRepositories(
  repositories: GitHubRepository[],
  prompt: BulkScanPrompt,
  signal?: AbortSignal,
) {
  const allLabel =
    repositories.length === 1
      ? "All repositories"
      : `All ${formatRepositoryCount(repositories.length)}`;
  const selected = new Set<string>();
  while (selected.size < repositories.length) {
    const choice = await prompt.select(
      "Select repositories to scan (type to filter)",
      [
        {
          label: selected.size ? `Done (${selected.size} selected)` : allLabel,
          value: "",
        },
        ...repositories
          .filter(({ fullName }) => !selected.has(fullName))
          .map(({ fullName }) => ({ label: fullName, value: fullName })),
      ],
      undefined,
      signal,
    );
    if (!choice) break;
    selected.add(choice);
  }
  return selected.size
    ? repositories.filter(({ fullName }) => selected.has(fullName))
    : repositories;
}

async function discoverGitHubRepositories(
  github: Octokit,
  owner: string,
  cutoff: number,
  signal?: AbortSignal,
): Promise<GitHubRepository[]> {
  const repositories = new Map<string, GitHubRepository>();
  const cursors = new Set<string>();
  let cursor: string | null = null;

  while (true) {
    signal?.throwIfAborted();
    const result: GitHubRepositoriesResponse = await github.graphql(
      GITHUB_REPOSITORIES_QUERY,
      { owner, cursor, request: { signal } },
    );
    const connection = result.repositoryOwner?.repositories;
    if (!connection?.nodes) {
      throw new Error("GitHub could not list repositories for this account.");
    }

    for (const repository of connection.nodes) {
      if (!repository?.pushedAt) continue;
      if (Date.parse(repository.pushedAt) < cutoff)
        return [...repositories.values()];
      if (!repository.defaultBranchRef?.target) continue;
      const key = repository.nameWithOwner.toLowerCase();
      if (repositories.has(key)) continue;
      repositories.set(key, {
        fullName: repository.nameWithOwner,
        revision: repository.defaultBranchRef.target.oid.toLowerCase(),
      });
    }
    if (!connection.pageInfo.hasNextPage) return [...repositories.values()];
    cursor = connection.pageInfo.endCursor;
    if (!cursor || cursors.has(cursor))
      throw new Error("GitHub returned invalid repository pagination.");
    cursors.add(cursor);
  }
}

function repositoryId(fullName: string): string {
  const id = fullName.replace("/", "--");
  if (id.length <= 128) return id;
  return `${id.slice(0, 111)}-${createHash("sha256").update(fullName).digest("hex").slice(0, 16)}`;
}

async function validateWizardOutput(outputDir: string, metadata: BigIntStats) {
  requireOutputDirectoryOwnership({ uid: Number(metadata.uid) }, outputDir);
  if (process.platform !== "win32" && (metadata.mode & 0o022n) !== 0n) {
    throw new Error("Scan output must not be group- or world-writable.");
  }

  for (const name of [INVENTORY_FILENAME, "manifest.json", "results.jsonl"]) {
    if (!(await lstat(join(outputDir, name)).catch(nullIfMissingFile)))
      continue;
    throw new Error(
      "The selected output directory already contains a repository list or scan. Choose a new directory or resume the existing scan.",
    );
  }
}

function promptChoice<Value>({ label, value, short }: PromptOption<Value>) {
  return { name: label, value, short };
}

function folded(value: string) {
  return value.normalize("NFD").toLowerCase().normalize("NFC");
}

export function pickerSource<Value>(options: readonly SearchOption<Value>[]) {
  const entries = options.map((option) => ({
    choice: promptChoice(option),
    label: folded(option.label),
    searchText:
      option.searchText && option.searchText !== option.label
        ? folded(option.searchText)
        : undefined,
  }));
  return (term = "") => {
    const query = folded(term);
    const matches = [];
    for (const { label, searchText, choice } of entries) {
      if (label.includes(query) || searchText?.includes(query))
        matches.push(choice);
    }
    return matches;
  };
}

export function createTerminalPrompt(
  output: PromptOutput,
  input: NodeJS.ReadableStream & { isTTY?: boolean } = stdin,
): BulkScanPrompt {
  const context = (signal?: AbortSignal) => {
    const stream = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        output.write(chunk.toString("utf8"));
        callback();
      },
    });
    Object.defineProperty(stream, "columns", {
      configurable: true,
      get: () => output.columns,
    });
    return { input, output: stream, signal };
  };

  return {
    isInteractive: () => input.isTTY === true && output.isTTY === true,
    write: (value) => {
      output.write(value);
    },
    async confirm(message, defaultValue = false, signal) {
      const { default: confirm } = await import("@inquirer/confirm");
      return confirm({ message, default: defaultValue }, context(signal));
    },
    async input(message, defaultValue, signal, prefill) {
      const { default: input } = await import("@inquirer/input");
      return input(
        { message, default: defaultValue, prefill },
        context(signal),
      );
    },
    async checkbox(message, options, presentation, signal) {
      const { default: checkbox, Separator } =
        await import("@inquirer/checkbox");
      return checkbox(
        {
          message,
          choices: [
            ...(presentation?.header === undefined
              ? []
              : [new Separator(presentation.header)]),
            ...options.map(({ label, ...choice }) => ({
              name: label,
              ...choice,
            })),
          ],
          required: presentation?.required,
        },
        context(signal),
      );
    },
    async select(message, options, presentation, signal) {
      const { default: search } = await import("@inquirer/search");
      const header = presentation?.header;
      return search(
        {
          message,
          theme:
            header === undefined
              ? undefined
              : {
                  style: {
                    searchTerm: (term: string) => `${term}\n  ${header}`,
                  },
                },
          source: pickerSource(options),
        },
        context(signal),
      );
    },
  };
}
