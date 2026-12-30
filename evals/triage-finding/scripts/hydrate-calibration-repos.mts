#!/usr/bin/env node
import { isMain } from "../../../sdk/typescript/scripts/is-main.mjs";
import { runGit } from "../sastbench/scripts/hydrate-sastbench-repos.mts";

import {
  calibrationArgs,
  selectedVariants,
} from "./generate-calibration-tests.mts";

import fs from "node:fs";
import path from "node:path";

function gitOutput(args: string[], cwd: string) {
  try {
    return runGit(args, cwd, "ignore");
  } catch {
    return null;
  }
}

function ensureGitCheckout(job: ReturnType<typeof plannedJobs>[number]) {
  fs.mkdirSync(path.dirname(job.targetDir), { recursive: true });

  if (!fs.existsSync(job.targetDir)) {
    fs.mkdirSync(job.targetDir, { recursive: true });
  }

  if (
    !fs.existsSync(path.join(job.targetDir, ".git")) ||
    gitOutput(["rev-parse", "--show-prefix"], job.targetDir) !== ""
  ) {
    const entries = fs.readdirSync(job.targetDir);
    if (entries.length > 0) {
      throw new Error(
        `Refusing to hydrate into non-empty non-git directory: ${job.targetDir}`,
      );
    }
    runGit(["init"], job.targetDir);
    runGit(["remote", "add", "origin", job.repoUrl], job.targetDir);
  } else {
    const originUrl = gitOutput(["remote", "get-url", "origin"], job.targetDir);
    if (!originUrl) {
      runGit(["remote", "add", "origin", job.repoUrl], job.targetDir);
    } else if (originUrl !== job.repoUrl) {
      runGit(["remote", "set-url", "origin", job.repoUrl], job.targetDir);
    }
  }

  if (fs.lstatSync(path.join(job.targetDir, ".git")).isDirectory()) {
    runGit(
      ["init", "--separate-git-dir", `${job.targetDir}.git`],
      job.targetDir,
    );
  }

  const currentHead = gitOutput(["rev-parse", "HEAD"], job.targetDir);
  if (currentHead === job.checkoutRef) {
    return "already current";
  }

  runGit(
    ["fetch", "--depth", "1", "--", "origin", `${job.checkoutRef}:`],
    job.targetDir,
  );
  runGit(["checkout", "--detach", "FETCH_HEAD"], job.targetDir);
  return "hydrated";
}

function plannedJobs(args: ReturnType<typeof calibrationArgs>) {
  return selectedVariants(args).map(({ testCase, variant, id }) => ({
    repoUrl: testCase.repo.url,
    checkoutRef: variant.checkout_ref,
    targetDir: path.join(args.repoRoot, id),
    label: `${testCase.case_id}/${variant.variant_id}`,
  }));
}

if (isMain(import.meta.url)) {
  const args = calibrationArgs("hydrate");
  const jobs = plannedJobs(args);
  const variantWord = jobs.length === 1 ? "variant" : "variants";
  console.log(
    `${args.dryRun ? "would hydrate" : "hydrating"} ${jobs.length} calibration ${variantWord}`,
  );
  for (const job of jobs) {
    if (args.dryRun) {
      console.log(`${job.label} <- ${job.repoUrl} @ ${job.checkoutRef}`);
      console.log(`  ${job.targetDir}`);
    } else {
      const status = ensureGitCheckout(job);
      console.log(`${status}: ${job.label} @ ${job.checkoutRef}`);
    }
  }
}
