import { readFileSync, realpathSync } from "node:fs";
import { basename, resolve } from "node:path";
import { emitKeypressEvents, type Key } from "node:readline";
import { PassThrough } from "node:stream";
import { stripVTControlCharacters, styleText } from "node:util";
import ask from "@inquirer/input";
import { createTerminalPrompt, promptOutput } from "./bulk-scan-discovery.js";
import { safePatchText } from "./remediation.js";
import type { Finding, FindingCodeEvidence } from "./models.js";
import {
  atOrAboveSeverity,
  type FailureSeverity,
  type ReportableFinding,
  REPORTABLE_SEVERITIES,
} from "./scan-settings.js";
import { graphemes } from "./terminal-columns.js";
import { isWithin } from "./trusted-executable.js";

const colors = {
  critical: "redBright",
  high: "red",
  medium: "yellow",
  low: "blueBright",
} as const;

export interface PatchSelection {
  severity: FailureSeverity;
  occurrenceIds: string[];
  instructions?: Record<string, string>;
  createPullRequest?: boolean;
}

function numberedCode(
  lines: readonly string[],
  startLine: number,
  location?: Finding["locations"][number],
): string[] {
  const numberWidth = String(startLine + lines.length - 1).length;
  return lines.map((line, index) => {
    const number = startLine + index;
    const highlighted =
      location !== undefined &&
      number >= location.startLine &&
      number <= (location.endLine ?? location.startLine);
    return `${highlighted ? "›" : " "} ${String(number).padStart(numberWidth)} │ ${safePatchText(line)}`;
  });
}

function locationSource(
  repository: string,
  location: Finding["locations"][number],
): string[] {
  try {
    const root = realpathSync(repository);
    const path = realpathSync(resolve(root, location.path));
    if (!isWithin(root, path)) return [];

    const source = readFileSync(path, "utf8").split(/\r?\n/u);
    if (source.at(-1) === "") source.pop();
    const first = Math.max(0, location.startLine - 4);
    const last = Math.min(
      source.length,
      (location.endLine ?? location.startLine) + 3,
    );
    return numberedCode(source.slice(first, last), first + 1, location);
  } catch {
    return [];
  }
}

function details(
  value: unknown,
  evidence: ReadonlyMap<string, FindingCodeEvidence>,
): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((item) => details(item, evidence));
  }
  if (value === null || value === undefined) return [];
  if (typeof value !== "object") return [safePatchText(String(value))];

  return Object.entries(value).flatMap(([key, entry]) => {
    const lines = details(entry, evidence);
    if (!lines.length) return [];
    const label = safePatchText(key).replace(/([a-z])([A-Z])/gu, "$1 $2");
    if (key === "evidenceRefs") {
      return lines.map((id) => {
        const item = evidence.get(id);
        return item
          ? safePatchText(`• ${item.label} · ${item.path}:${item.startLine}`)
          : id;
      });
    }
    if (lines.length === 1) return [`${label}: ${lines[0]}`];
    return [`${label}:`, ...lines.map((line) => "  " + line)];
  });
}

export function findingDetails(repository: string, finding: Finding): string {
  const { title, summary, locations, codeEvidence = [], ...fields } = finding;
  const evidence = new Map(codeEvidence.map((item) => [item.id, item]));
  const lines = [
    safePatchText(title),
    safePatchText(summary),
    ...details(fields, evidence),
  ];
  for (const location of locations) {
    const { path, startLine, endLine, role, ...other } = location;
    lines.push(
      safePatchText(
        `${path}:${startLine}${endLine === undefined ? "" : "–" + endLine}${role ? " · " + role : ""}`,
      ),
    );
    lines.push(
      locationSource(repository, location).join("\n"),
      ...details(other, evidence),
    );
  }
  for (const {
    label,
    path,
    startLine,
    endLine,
    code,
    ...other
  } of codeEvidence) {
    lines.push(
      safePatchText(
        `${label} · ${path}:${startLine}${endLine === undefined ? "" : "–" + endLine}`,
      ),
      numberedCode(code.split(/\r?\n/u), startLine).join("\n"),
      ...details(other, evidence),
    );
  }
  return lines.join("\n");
}

export async function runPatchTui(
  repository: string,
  findings: readonly ReportableFinding[],
  {
    stdin = process.stdin,
    stdout = process.stderr,
    color = process.env["NO_COLOR"] === undefined,
    createPullRequest = false,
  }: {
    stdin?: NodeJS.ReadStream;
    stdout?: NodeJS.WriteStream;
    color?: boolean;
    createPullRequest?: boolean;
  } = {},
): Promise<PatchSelection | null> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive patch selection requires a terminal.");
  }
  if (!findings.length) return null;

  const input = Object.assign(new PassThrough(), { isTTY: true });
  const prompt = createTerminalPrompt(stdout, input);
  const decoder = new PassThrough();
  let editor: { text: string; saved: boolean } | undefined;
  let submitted = false;
  let pendingText = "";
  let paste = false;
  let buffered = false;
  decoder.setEncoding("utf8");
  decoder.on("data", (chunk: string) => {
    buffered = chunk.length > 1;
  });
  decoder.on("end", () => input.end());
  emitKeypressEvents(decoder);
  // Feed readline one printable edit per read. Writing the pasted bytes to
  // the stream would split them back into keys and redraw the entire note
  // after every character.
  function flushText() {
    if (!editor || !pendingText) return;
    const text = stripVTControlCharacters(pendingText);
    pendingText = "";
    editor.text += text;
    const sequence = safePatchText(text);
    if (sequence) input.emit("keypress", sequence, { sequence });
  }
  // Readline treats pasted newlines as Enter. Keep the original note, but give
  // Inquirer only printable text until a separate Enter saves it.
  decoder.on("keypress", (text: string | undefined, key: Key) => {
    if (!key.sequence) return;
    const enter = key.name === "return" || key.name === "enter";
    if (key.name === "paste-start") paste = true;
    else if (key.name === "paste-end") paste = false;
    else if (key.ctrl && key.name === "c") input.write("\x03");
    else if (!editor) {
      // Search settles asynchronously. A paste following Enter can span
      // several reads in the same turn. Only the note editor consumes it.
      if (submitted) pendingText += key.sequence;
      else if (!paste && !key.meta && (!key.ctrl || key.name === "d")) {
        if (enter) {
          pendingText = "";
          submitted = true;
          queueMicrotask(() => {
            submitted = false;
          });
        }
        input.write(key.sequence);
      }
    } else if (!paste && (key.name === "escape" || (!buffered && enter))) {
      flushText();
      editor.saved = enter;
      editor = undefined;
      input.write("\r");
    } else if (!paste && (key.name === "backspace" || key.name === "delete")) {
      flushText();
      const last = graphemes
        .segment(editor.text)
        .containing(editor.text.length - 1);
      if (last) {
        editor.text = editor.text.slice(0, last.index);
        input.write("\x7f".repeat([...safePatchText(last.segment)].length));
      }
    } else if (paste || (text && !key.ctrl && !key.meta)) {
      pendingText += key.sequence;
    }
  });
  decoder.on("data", flushText);

  const wasRaw = stdin.isRaw;
  try {
    stdout.write("\x1b[?2004h");
    stdin.setRawMode(true);
    stdin.pipe(decoder);
    const sorted = [...findings].sort(
      (a, b) =>
        REPORTABLE_SEVERITIES.indexOf(a.severity.level) -
        REPORTABLE_SEVERITIES.indexOf(b.severity.level),
    );
    const preset = await prompt.select(
      `Preselect fixes in ${safePatchText(basename(repository))}`,
      [
        ...REPORTABLE_SEVERITIES.toReversed().map((value) => ({
          value,
          label: `${value} and above (${sorted.filter(atOrAboveSeverity(value)).length})`,
        })),
        { value: "skip" as const, label: "Skip patching" },
      ],
    );
    if (preset === "skip") return null;
    const matches = atOrAboveSeverity(preset);
    const notes = new Map<string, string>();
    const choices = sorted.map(({ title, occurrenceId, severity }, index) => {
      const level = severity.level.toUpperCase();
      const badge = color
        ? styleText(colors[severity.level], level, { validateStream: false })
        : level;
      return {
        label: `${index + 1}. ${badge} ${safePatchText(title)}`,
        value: occurrenceId,
      };
    });

    while (true) {
      const id = await prompt.select("Inspect a finding or add instructions", [
        { label: "Continue to selection", value: "" },
        ...choices,
      ]);
      if (!id) break;
      const finding = sorted.find((item) => item.occurrenceId === id)!;
      prompt.write(findingDetails(repository, finding) + "\n");
      const previous = notes.get(id);
      if (previous)
        prompt.write(`Current instructions: ${safePatchText(previous)}\n`);
      const note = { text: "", saved: false };
      editor = note;
      // Install the prompt before delivering any buffered text. The note
      // and its display must see the same edits, including during startup.
      const answer = ask(
        { message: "Instructions (optional, Enter to save, Esc to discard)" },
        { input, output: promptOutput(stdout), keepKeypressBuffer: true },
      );
      flushText();
      await answer;
      if (note.saved) notes.set(id, note.text.trim());
    }
    const ids = await prompt.checkbox(
      "Findings to patch (none to skip)",
      choices.map((choice, index) => ({
        ...choice,
        label: choice.label + (notes.get(choice.value) ? " ✎" : ""),
        checked: matches(sorted[index]!),
      })),
    );
    if (!ids.length) return null;
    const publish = await prompt.confirm(
      "Create a draft pull or merge request after patching?",
      createPullRequest,
    );
    const count = ids.length === 1 ? "1 finding" : `${ids.length} findings`;
    const action = publish ? " and create a draft PR/MR" : " locally";
    if (!(await prompt.confirm(`Patch ${count}${action}?`, false))) return null;

    const selected = new Set(ids);
    const last = sorted.findLast((finding) =>
      selected.has(finding.occurrenceId),
    )!;
    const instructions = [...notes].filter(
      ([id, text]) => text && selected.has(id),
    );
    return {
      severity: last.severity.level,
      occurrenceIds: ids,
      ...(instructions.length && {
        instructions: Object.fromEntries(instructions),
      }),
      ...(publish && { createPullRequest: true }),
    };
  } finally {
    stdin.unpipe(decoder);
    stdin.pause();
    stdin.setRawMode(wasRaw);
    stdout.write("\x1b[?2004l");
    decoder.destroy();
    input.destroy();
  }
}
