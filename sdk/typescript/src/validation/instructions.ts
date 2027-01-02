import { readFileSync } from "node:fs";
import { SHORT_CLI_NAME } from "../version.js";

// src and dist share a package root. Always load the bundled skill, never
// instructions from the target checkout.
export function investigationSkill(
  section?:
    | "Search the checkout"
    | "Advisory analysis"
    | "Investigate"
    | "Keep track of research"
    | "Verdicts"
    | "Review",
) {
  return readSkill("validation-session", section).replaceAll(
    "cs validate",
    `${SHORT_CLI_NAME} validate`,
  );
}

export function repositorySkill(
  section:
    | "Repository scope"
    | "Shared evidence"
    | "Investigation evidence"
    | "Split work"
    | "External evidence"
    | "Repository review",
) {
  return readSkill("dependency-repository", section);
}

function readSkill(skill: string, section?: string) {
  const markdown = readFileSync(
    new URL(`../../docs/${skill}/SKILL.md`, import.meta.url),
    "utf8",
  );
  if (!section) return markdown.trimEnd();
  const block = markdown
    .split(/^## /mu)
    .find((block) => block.split(/\r?\n/u, 1)[0] === section);
  if (!block) throw new Error(`Missing validation skill section: ${section}`);
  return block.slice(section.length).trim();
}
