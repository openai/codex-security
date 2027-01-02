import { appendFileSync } from "node:fs";

export function publishSummary(title, lines) {
  const markdown = [`## ${title}`, "", ...lines].join("\n");
  console.log(markdown);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown + "\n\n");
}
