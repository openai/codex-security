import { createWriteStream } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { pipeline } from "node:stream/promises";
import type { File } from "../types.ts";
import { agentHelp } from "./agent.ts";
import { openRegular } from "./files.ts";
import { guestWork } from "./isolation.ts";
import { retry, type Session } from "./session.ts";

export async function download(
  s: Session,
  root: string,
  sub: string,
  files?: File[],
) {
  if (!files?.length) return "";
  await mkdir(join(root, sub), { recursive: true, mode: 0o700 });
  let text = "";
  const names = new Set<string>();
  for (const file of files) {
    if (
      basename(file.name) !== file.name ||
      ["", ".", ".."].includes(file.name) ||
      names.has(file.name)
    )
      throw new Error(
        "invalid or duplicate filename " + JSON.stringify(file.name),
      );
    names.add(file.name);
    const path = join(sub, file.name);
    await retry(
      s.r,
      s.signal,
      () => s.r.client.get(file, join(root, path), s.signal),
      true,
    );
    text += `- ${path} (sha256 ${file.digest})\n`;
  }
  return text;
}

export async function freeze(
  s: Session,
  privateDir: string,
  pinnedWork: string,
  paths: string[],
) {
  if (!paths.length) return undefined;
  const tmp = await mkdtemp(join(privateDir, "upload-"));
  try {
    const files: File[] = [],
      names = new Set<string>();
    for (const path of paths) {
      s.signal.throwIfAborted();
      const name = basename(path);
      if (names.has(name))
        throw new Error(
          "duplicate attachment filename " + JSON.stringify(name),
        );
      names.add(name);
      const dest = join(tmp, name),
        input = await openRegular(pinnedWork, path);
      try {
        await pipeline(
          input.createReadStream(),
          createWriteStream(dest, { flags: "wx", mode: 0o600 }),
          { signal: s.signal },
        );
      } finally {
        await input.close();
      }
      files.push(
        await retry(s.r, s.signal, () => s.r.client.put(dest, s.signal), true),
      );
    }
    return files;
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

const inline = (text: string) => Buffer.byteLength(text) <= 16 * 1024;
export async function task(s: Session, work: string) {
  const { board, ticket, inputs } = s.claim,
    stage = s.stage(ticket.stage);
  const save = (path: string, text: string) =>
    writeFile(join(work, path), text, {
      mode: 0o400,
      flag: "wx",
      signal: s.signal,
    });
  let prompt = `# Board: ${board.name} (definition ${board.revision})

${board.prompt ?? ""}

# Stage: ${stage.name}

${stage.prompt ?? ""}

# Ticket: ${ticket.title}

${inline(ticket.assignment) ? ticket.assignment : "Read your complete assignment in inputs/ticket/assignment.md."}

## Stages
${board.stages.map((st) => "- " + st.name + (st.final ? " (final)" : "")).join("\n")}

## Inputs and prior reports
`;
  for (const [i, t] of [ticket, ...(inputs ?? [])].entries()) {
    const dir = i ? "inputs/dependency-" + i : "inputs/ticket",
      confidential = i > 0 && t.confidential;
    if (i)
      prompt +=
        "\n### " +
        (confidential
          ? `Confidential handoff ${i} (published output only)`
          : `Closed dependency ${t.id}: ${t.title}`) +
        "\n";
    await mkdir(join(work, dir), { recursive: true, mode: 0o700 });
    if (!confidential) {
      await save(dir + "/assignment.md", t.assignment);
      prompt += `Assignment: ${dir}/assignment.md\n\nTicket ${t.id}, revision ${t.revision}, stage ${t.stage}\n`;
      if (t.parent) prompt += "Created by ticket " + t.parent + "\n";
      if (t.dependencies?.length)
        prompt += "Depends on " + t.dependencies.join(", ") + "\n";
    }
    prompt += await download(s, work, dir + "/files", t.files);
    const reports = t.reports ?? [];
    for (const report of reports) {
      if (!Number.isSafeInteger(report.revision))
        throw new Error("invalid report revision");
      const path = dir + "/report-" + report.revision;
      await save(path + ".md", report.text);
      if (!i && report === reports.at(-1)) {
        prompt += "Latest stage handoff: " + path + ".md\n";
        if (inline(report.text)) prompt += "\n" + report.text + "\n";
      } else prompt += `Report from revision ${report.revision}: ${path}.md\n`;
      prompt += await download(s, work, path, report.files);
    }
  }
  const cli = join(s.r.isolation ? guestWork : work, "kanban");
  return (
    prompt +
    `
## Working on the board

Run ./kanban agent in this workspace. From a subdirectory use the absolute executable ${JSON.stringify(cli)}. Keep your current directory inside this ticket workspace.

${agentHelp}

Prepare a ticket to delegate parallel work. Put attachments under output/. If the destination stage's verifier rejects the proposal, revise it using the feedback and prepare it again. To revise an accepted proposal, discard it first. Finish once before you exit. Your report and prepared tickets become visible together.
`
  );
}
