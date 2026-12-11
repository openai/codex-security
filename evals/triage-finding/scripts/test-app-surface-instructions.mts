import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { parse } from "yaml";

const pluginRoot = path.resolve(
  import.meta.dirname,
  "../../../plugins/codex-security",
);
function readPluginFile(relativePath: string) {
  return fs.readFileSync(path.join(pluginRoot, relativePath), "utf8");
}
const skillRoot = "skills/triage-finding";
const skill = readPluginFile(`${skillRoot}/SKILL.md`);
const ticketIntake = readPluginFile(`${skillRoot}/references/ticket-intake.md`);
const agent = parse(readPluginFile(`${skillRoot}/agents/openai.yaml`));
const plugin = JSON.parse(readPluginFile(".codex-plugin/plugin.json"));

assert.match(skill, /references\/ticket-intake\.md/);
const paragraphs = ticketIntake.split(/\n\s*\n/u);
const paragraphWords = paragraphs.map(
  (paragraph) => new Set(paragraph.match(/\w+/g)),
);
for (const [tool, ...fields] of [
  ["searchJiraIssuesUsingJql", "nextPageToken", "isLast"],
  ["listJiraIssueComments", "startAt", "isLast"],
  ["list_issues", "parentId"],
]) {
  assert.ok(
    paragraphWords.some(
      (words) => words.has(tool) && fields.every((field) => words.has(field)),
    ),
    `Expected the ${tool} instructions to include ${fields.join(", ")}`,
  );
}
const searchArgs =
  ticketIntake.match(/`acli jira workitem search ([^`]+)`/u)?.[1] ?? "";
const viewArgs =
  ticketIntake.match(/`acli jira workitem view ([^`]+)`/u)?.[1] ?? "";
assert.match(searchArgs, /(?:^|\s)--jql\s+"\$jql"(?=\s|$)/u);
assert.match(searchArgs, /(?:^|\s)--paginate(?=\s|$)/u);
assert.match(viewArgs, /(?:^|\s)"\$key"(?=\s|$)/u);
for (const args of [searchArgs, viewArgs]) {
  assert.match(args, /(?:^|\s)--fields\s+"\$fields"(?=\s|$)/u);
  assert.match(args, /(?:^|\s)--json(?=\s|$)/u);
}
// Imports default to reads. Mutation guidance must require a user request.
assert.match(skill, /\bread-only\b/i);
assert.match(
  ticketIntake,
  /\b(?:do not|never)\b[^.]*\b(?:without|unless)\b[^.]*\bexplicit[^.]*\b(?:request|approval)/i,
);
assert.match(agent.interface.default_prompt, /\$triage-finding\b/);
assert.ok(plugin.interface.defaultPrompt.length <= 3);
assert(
  plugin.interface.defaultPrompt.every(
    (prompt: string) => [...prompt].length <= 128,
  ),
);
assert(
  plugin.interface.defaultPrompt.some(
    (prompt: string) =>
      /\btriage\b/i.test(prompt) && /\bfindings?\b/i.test(prompt),
  ),
);
