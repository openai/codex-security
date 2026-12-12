import { readFileSync, realpathSync } from "node:fs";
import { basename, resolve } from "node:path";
import { isWithin } from "./trusted-executable.js";
import { stripVTControlCharacters } from "node:util";
import {
  Box,
  Text,
  render,
  useApp,
  useInput,
  usePaste,
  useStdout,
  type Key,
} from "ink";
import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import stringWidth from "string-width";
import type { Finding, FindingCodeEvidence } from "./models.js";
import {
  meetsSeverity,
  REPORTABLE_SEVERITIES,
  SCAN_SEVERITIES,
} from "./scan-settings.js";
import { graphemes } from "./terminal-columns.js";

const SEVERITY_COLORS = {
  critical: "redBright",
  high: "red",
  medium: "yellow",
  low: "blueBright",
} as const;

type PatchSeverity = keyof typeof SEVERITY_COLORS;

const SOURCE_LINE = /^([› ]\s*\d* │ )(.*)$/u;

const DETAIL_ORDER = [
  "summary",
  "severity",
  "confidence",
  "rootCause",
  "validation",
  "attackPath",
  "impact",
  "likelihood",
  "reachability",
  "prerequisites",
  "counterevidence",
  "limitations",
  "locations",
  "codeEvidence",
  "remediation",
  "remediationTests",
  "preventiveControls",
  "taxonomy",
  "findingId",
  "occurrenceId",
] as const;

export interface PatchSelection {
  severity: PatchSeverity;
  occurrenceIds: string[];
  instructions?: Record<string, string>;
  createPullRequest?: boolean;
}

interface PatchTuiProps {
  repository: string;
  findings: readonly Finding[];
  onComplete(selection: PatchSelection | null): void;
  color?: boolean;
  createPullRequest?: boolean;
}

function safeText(value: unknown): string {
  return stripVTControlCharacters(String(value))
    .replaceAll(/\r\n?/gu, "\n")
    .replaceAll(/[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u2028\u2029]/gu, " ");
}

function safeLine(value: unknown): string {
  return safeText(value).replaceAll("\n", " ");
}

function fieldLabel(value: string): string {
  return safeLine(value)
    .replaceAll(/([a-z\d])([A-Z])/gu, "$1 $2")
    .replaceAll("_", " ")
    .replaceAll(/\b(cwe|id)\b/giu, (match) => match.toUpperCase())
    .replace(/^./u, (match) => match.toUpperCase());
}

function detailLines(
  value: unknown,
  indent = "",
  evidence?: ReadonlyMap<string, FindingCodeEvidence>,
): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => {
      const lines = detailLines(entry, `${indent}  `, evidence);
      return lines.length === 0
        ? []
        : [`${indent}• ${lines[0]!.trimStart()}`, ...lines.slice(1)];
    });
  }
  if (typeof value !== "object" || value === null) {
    return safeText(value)
      .split("\n")
      .map((line) => `${indent}${line}`);
  }

  return Object.entries(value).flatMap(([key, entry]) => {
    if (
      entry === null ||
      entry === undefined ||
      (Array.isArray(entry) && entry.length === 0)
    ) {
      return [];
    }
    if (key === "level") {
      return [
        `${indent}${safeLine(entry).replace(/^./u, (match) => match.toUpperCase())}`,
      ];
    }
    if (
      (key === "summary" || key === "rationale") &&
      typeof entry === "string"
    ) {
      return detailLines(entry, indent, evidence);
    }
    if (key === "evidenceRefs" && Array.isArray(entry)) {
      return [
        `${indent}Evidence:`,
        ...entry.map((reference) => {
          const item = evidence?.get(String(reference));
          return item === undefined
            ? `${indent}  • ${safeLine(reference)}`
            : `${indent}  • ${safeLine(item.label)} · ${safeLine(item.path)}:${item.startLine}`;
        }),
      ];
    }
    if (key === "cwe" && Array.isArray(entry)) {
      return [`${indent}CWE: ${entry.map(safeLine).join(", ")}`];
    }
    if (
      typeof entry === "object" ||
      (typeof entry === "string" && entry.includes("\n"))
    ) {
      return [
        `${indent}${fieldLabel(key)}:`,
        ...detailLines(entry, `${indent}  `, evidence),
      ];
    }
    return [`${indent}${fieldLabel(key)}: ${safeLine(entry)}`];
  });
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
    return `${highlighted ? "›" : " "} ${String(number).padStart(numberWidth)} │ ${safeLine(line)}`;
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

type DetailRow = { line: string; section?: string };

function findingLines(finding: Finding, repository: string): DetailRow[] {
  const evidenceById = new Map(
    (finding.codeEvidence ?? []).map((item) => [item.id, item]),
  );
  const fields = [
    ...DETAIL_ORDER.map((key) => [key, finding[key]] as const),
    ...Object.entries(finding).filter(
      ([key]) =>
        key !== "title" &&
        !DETAIL_ORDER.includes(key as (typeof DETAIL_ORDER)[number]),
    ),
  ];

  const rows: DetailRow[] = [{ line: safeLine(finding.title) }, { line: "" }];
  for (const [key, value] of fields) {
    if (
      value === null ||
      value === undefined ||
      (Array.isArray(value) && value.length === 0)
    ) {
      continue;
    }
    rows.push({ line: fieldLabel(key).toUpperCase() });
    const parts: (string | string[])[] = [];
    if (key === "codeEvidence" && Array.isArray(value)) {
      for (const evidence of value as FindingCodeEvidence[]) {
        const { label, path, startLine, endLine, code, explanation, ...other } =
          evidence;
        const location = `${safeLine(path)}:${startLine}${
          endLine === undefined ? "" : `–${endLine}`
        }`;
        parts.push(
          label ? `${safeLine(label)} · ${location}` : location,
          numberedCode(safeText(code).split("\n"), startLine),
          safeText(explanation).split("\n"),
          detailLines(other, "  ", evidenceById),
        );
      }
    } else if (key === "locations" && Array.isArray(value)) {
      for (const location of value as Finding["locations"]) {
        const { path, startLine, endLine, role, ...other } = location;
        parts.push(
          `${safeLine(path)}:${startLine}${endLine === undefined ? "" : `–${endLine}`}${
            role === undefined ? "" : ` · ${safeLine(role)}`
          }`,
          locationSource(repository, location),
          detailLines(other, "  ", evidenceById),
        );
      }
    } else {
      parts.push(detailLines(value, "", evidenceById));
    }
    for (const line of parts.flat()) rows.push({ line, section: key });
    rows.push({ line: "" });
  }
  return rows;
}

function wrapFindingLines(
  lines: readonly DetailRow[],
  width: number,
): DetailRow[] {
  return lines.flatMap((row) => {
    const { line } = row;
    const source = SOURCE_LINE.exec(line);
    const prefix = source?.[1] ?? "";
    const continuation = source
      ? `${prefix[0]}${" ".repeat(prefix.length - 3)}│ `
      : "";
    const available = Math.max(2, width - prefix.length);
    const wrapped: DetailRow[] = [];
    const text = source?.[2] ?? line;
    const segments = /^[\x20-\x7e]*$/u.test(text)
      ? null
      : graphemes.segment(text);
    let remaining = text;
    do {
      let end = available;
      if (segments) {
        // Segment a long line once, even when it wraps across many rows.
        const start = text.length - remaining.length;
        let columns = 0;
        end = 0;
        while (end < remaining.length) {
          const { index, segment } = segments.containing(start + end)!;
          const nextEnd = index + segment.length - start;
          columns += stringWidth(remaining.slice(end, nextEnd));
          if (end > 0 && columns > available) break;
          end = nextEnd;
        }
      }
      if (!wrapped.length && remaining.length <= end) return row;
      const boundary =
        remaining.length <= end ? -1 : remaining.lastIndexOf(" ", end);
      const split =
        boundary > 0 && remaining.slice(0, boundary).trim().length > 0
          ? boundary
          : end;
      wrapped.push({
        ...row,
        line: `${wrapped.length === 0 ? prefix : continuation}${remaining.slice(0, split)}`,
      });
      remaining = remaining.slice(split);
      if (source === null) remaining = remaining.trimStart();
    } while (remaining.length > 0);
    return wrapped;
  });
}

function FindingDetailLine({
  line,
  section,
  severity,
  color,
}: DetailRow & {
  severity: PatchSeverity;
  color: boolean;
}): React.JSX.Element {
  const accent = color ? "cyan" : undefined;
  const muted = color ? "gray" : undefined;
  const severityColor = color ? SEVERITY_COLORS[severity] : undefined;

  if (section === undefined && line) {
    return (
      <Text bold wrap="truncate-end">
        {line}
      </Text>
    );
  }

  if (
    (section === "severity" && line.toLowerCase() === severity) ||
    (section === "confidence" && /^(high|medium|low)$/iu.test(line))
  ) {
    return (
      <Text
        bold
        color={section === "severity" ? severityColor : undefined}
        wrap="truncate-end"
      >
        ● {line}
      </Text>
    );
  }

  const source = SOURCE_LINE.exec(line);
  if (source !== null) {
    return (
      <Text wrap="truncate-end">
        <Text color={line.startsWith("›") ? severityColor : muted}>
          {source[1]}
        </Text>
        <Text bold={line.startsWith("›")}>{source[2]}</Text>
      </Text>
    );
  }

  const location = /^(.*?)(\S+:\d+(?:–\d+)?)(.*)$/u.exec(line);
  if (
    location !== null &&
    (section === "locations" || section === "codeEvidence")
  ) {
    return (
      <Text wrap="truncate-end">
        <Text>{location[1]}</Text>
        <Text color={accent}>{location[2]}</Text>
        <Text color={muted}>{location[3]}</Text>
      </Text>
    );
  }

  const labeled = /^(\s*(?:• |[A-Za-z][\w ]*:))(.*)$/u.exec(line);
  if (labeled !== null) {
    return (
      <Text wrap="truncate-end">
        <Text color={muted}>{labeled[1]}</Text>
        {labeled[2]}
      </Text>
    );
  }

  return <Text wrap="truncate-end">{line || " "}</Text>;
}

export function PatchTui({
  repository,
  findings: inputFindings,
  onComplete,
  createPullRequest: initialCreatePullRequest = false,
  color = process.env["NO_COLOR"] === undefined,
}: PatchTuiProps): React.JSX.Element {
  const { exit } = useApp();
  const { stdout } = useStdout();
  const findings = useMemo(
    () =>
      [...inputFindings].sort(
        (left, right) =>
          SCAN_SEVERITIES.indexOf(left.severity.level) -
          SCAN_SEVERITIES.indexOf(right.severity.level),
      ),
    [inputFindings],
  );
  const [state, setState] = useState(() => ({
    detailsActive: false,
    focused: 0,
    offset: 0,
    preset: "low" as PatchSeverity,
    instructions: {} as Record<string, string>,
    createPullRequest: initialCreatePullRequest,
    draft: null as string | null,
    selected: new Set(findings.map(({ occurrenceId }) => occurrenceId)),
  }));
  // Ink can deliver several keys before React commits the next frame.
  // Every key, including submission, must see the preceding key's changes.
  const latest = useRef(state);
  const finished = useRef(false);
  const update = (change: Partial<typeof state>) => {
    latest.current = { ...latest.current, ...change };
    setState(latest.current);
  };
  const {
    detailsActive,
    focused,
    preset,
    instructions,
    createPullRequest,
    draft,
    selected,
  } = state;
  const terminal = stdout as NodeJS.WritableStream & {
    rows?: number;
    columns?: number;
  };
  const viewportFor = useMemo(() => {
    let cached:
      | {
          finding: Finding;
          lines: DetailRow[];
          width: number;
          details: DetailRow[];
        }
      | undefined;
    return (finding: Finding) => {
      const rows = terminal.rows ?? 28;
      const columns = terminal.columns ?? 100;
      const compact = rows < 19 || columns < 74;
      const single = columns < 48;
      const width = Math.max(
        2,
        single ? columns - 2 : Math.floor(columns * 0.58) - 7,
      );
      if (cached?.finding !== finding || cached.width !== width) {
        const lines =
          cached?.finding === finding
            ? cached.lines
            : findingLines(finding, repository);
        cached = {
          finding,
          lines,
          width,
          details: wrapFindingLines(lines, width),
        };
      }
      const visibleRows = Math.max(1, rows - (compact ? (single ? 7 : 9) : 15));
      return {
        rows,
        compact,
        single,
        visibleRows,
        details: cached.details,
        maximumOffset: Math.max(0, cached.details.length - visibleRows),
      };
    };
  }, [repository, terminal]);
  const current = findings[focused]!;
  const { rows, compact, single, visibleRows, details, maximumOffset } =
    viewportFor(current);
  const offset = Math.min(state.offset, maximumOffset);
  const listStart = Math.max(0, focused - visibleRows + 1);
  const scroll = (direction: number, page = false) => {
    try {
      const { maximumOffset, visibleRows } = viewportFor(
        findings[latest.current.focused]!,
      );
      const previous = Math.min(latest.current.offset, maximumOffset);
      const next = previous + direction * (page ? visibleRows : 1);
      const offset = Math.max(0, Math.min(maximumOffset, next));
      // A resize must repaint even if the same row stays at the top.
      if (direction === 0 || offset !== latest.current.offset)
        update({ offset });
    } catch (error) {
      exit(error instanceof Error ? error : new Error(String(error)));
    }
  };
  const resize = useEffectEvent(() => scroll(0));
  useEffect(() => {
    terminal.on("resize", resize);
    return () => {
      terminal.off("resize", resize);
    };
  }, [terminal]);
  const accent = color ? "cyan" : undefined;
  const muted = color ? "gray" : undefined;
  const instructionColor = color ? "magentaBright" : undefined;
  const success = color ? "green" : undefined;
  const severityColor = (severity: PatchSeverity) =>
    color ? SEVERITY_COLORS[severity] : undefined;
  const findingsColor = !detailsActive && draft === null ? accent : muted;
  const detailsColor = detailsActive && draft === null ? accent : muted;
  const currentInstructions = instructions[current.occurrenceId];
  const presetMatches = useMemo(
    () =>
      findings.every(
        (finding) =>
          selected.has(finding.occurrenceId) === meetsSeverity(finding, preset),
      ),
    [findings, selected, preset],
  );

  function complete(selection: PatchSelection | null, error?: Error) {
    finished.current = true;
    onComplete(selection);
    exit(error);
  }

  function handleKey(input: string, key: Key) {
    const {
      draft,
      instructions,
      selected,
      createPullRequest,
      focused,
      detailsActive,
    } = latest.current;
    const { occurrenceId } = findings[focused]!;
    if (draft !== null) {
      if (key.escape) {
        update({ draft: null });
      } else if (key.return) {
        const next = { ...instructions };
        const text = draft.trim();
        if (text) next[occurrenceId] = text;
        else delete next[occurrenceId];
        update({ instructions: next, draft: null });
      } else if (key.backspace || key.delete) {
        const last = graphemes.segment(draft).containing(draft.length - 1);
        update({ draft: draft.slice(0, last?.index ?? 0) });
      } else if (input.length > 0) {
        update({ draft: draft + input });
      }
      return;
    }
    if (key.escape || input === "q") {
      complete(null);
    } else if (key.return || input === "p") {
      const chosen = findings.filter((finding) =>
        selected.has(finding.occurrenceId),
      );
      // The findings are sorted from highest to lowest severity.
      const last = chosen.at(-1);
      if (!last) return complete(null);
      const notes = Object.entries(instructions).filter(([id]) =>
        selected.has(id),
      );
      complete({
        severity: last.severity.level as PatchSeverity,
        occurrenceIds: chosen.map((finding) => finding.occurrenceId),
        ...(notes.length && { instructions: Object.fromEntries(notes) }),
        ...(createPullRequest && { createPullRequest }),
      });
    } else if (input === "r") {
      update({ createPullRequest: !createPullRequest });
    } else if (input === "i") {
      update({ draft: instructions[occurrenceId] ?? "" });
    } else if (key.tab || key.leftArrow || key.rightArrow || input === "d") {
      update({ detailsActive: !detailsActive });
    } else if (key.upArrow || key.downArrow || input === "j" || input === "k") {
      const direction = key.downArrow || input === "j" ? 1 : -1;
      if (detailsActive) return scroll(direction);
      const next = focused + direction;
      if (findings[next]) update({ focused: next, offset: 0 });
    } else if (key.pageUp || key.pageDown) {
      scroll(key.pageDown ? 1 : -1, true);
    } else if (input === " ") {
      const next = new Set(selected);
      if (next.has(occurrenceId)) next.delete(occurrenceId);
      else next.add(occurrenceId);
      update({ selected: next });
    } else if (input === "a" || input === "n") {
      update({
        selected: new Set(
          input === "a" ? findings.map(({ occurrenceId }) => occurrenceId) : [],
        ),
      });
    } else {
      const severity = REPORTABLE_SEVERITIES[Number(input) - 1];
      if (severity !== undefined) {
        update({
          preset: severity,
          selected: new Set(
            findings
              .filter((finding) => meetsSeverity(finding, severity))
              .map(({ occurrenceId }) => occurrenceId),
          ),
        });
      }
    }
  }

  usePaste((text) => {
    if (!finished.current && latest.current.draft !== null)
      update({ draft: latest.current.draft + text });
  });

  useInput((input, key) => {
    if (finished.current || key.eventType === "release") return;
    if (key.ctrl && input === "c") {
      const error = new Error("Patch review canceled by Ctrl-C.");
      error.name = "ExitPromptError";
      return complete(null, error);
    }
    if (key.ctrl || key.meta || key.super || key.hyper) return;
    if (key.shift && !key.tab && latest.current.draft === null) return;
    if (input.length <= 1) return handleKey(input, key);

    // Ink can deliver shortcuts, editor text and Enter in one read.
    // Bracketed paste reaches usePaste only. Keep "p" a standalone shortcut.
    for (let i = 0; i < input.length && !finished.current;) {
      const shortcut = input[i]!;
      if (shortcut === "\r") {
        handleKey("", { ...key, return: true });
      } else if (latest.current.draft !== null) {
        const enter = input.indexOf("\r", i);
        const end = enter === -1 ? input.length : enter;
        handleKey(input.slice(i, end), key);
        i = end;
        continue;
      } else if (shortcut === "\t") {
        handleKey("", { ...key, tab: true });
      } else {
        if (!" an1234dijkrq".includes(shortcut)) break;
        handleKey(shortcut, key);
      }
      i++;
    }
  });

  return (
    <Box flexDirection="column" height={rows - 1} paddingX={1}>
      {compact ? (
        <Text bold wrap="truncate-end">
          {selected.size}/{findings.length} selected ·{" "}
          {safeLine(basename(repository))}
        </Text>
      ) : (
        <Box justifyContent="space-between" marginBottom={1}>
          <Text bold wrap="truncate-end">
            <Text color={accent}>CODEX SECURITY</Text>
            {"  "}
            {safeLine(basename(repository))}
          </Text>
          <Text>
            <Text bold color={selected.size === 0 ? muted : success}>
              {selected.size}/{findings.length}
            </Text>
            <Text dimColor> selected · </Text>
            <Text color={presetMatches ? severityColor(preset) : accent}>
              {presetMatches ? `${preset} and above` : "custom"}
            </Text>
          </Text>
        </Box>
      )}

      <Box height={visibleRows + (single ? 1 : 3)}>
        {(!single || !detailsActive) && (
          <Box
            borderStyle={single ? undefined : "round"}
            borderColor={findingsColor}
            flexDirection="column"
            overflow="hidden"
            paddingX={single ? 0 : 1}
            width={single ? "100%" : "40%"}
          >
            <Text bold color={findingsColor}>
              FINDINGS
            </Text>
            {findings
              .slice(listStart, listStart + visibleRows)
              .map((finding, index) => {
                const active = listStart + index === focused;
                const checked = selected.has(finding.occurrenceId);
                return (
                  <Text key={finding.occurrenceId} wrap="truncate-end">
                    <Text color={active ? accent : muted}>
                      {active ? "› " : "  "}
                    </Text>
                    <Text color={checked ? success : muted}>
                      {checked ? "[✓] " : "[ ] "}
                    </Text>
                    <Text
                      bold
                      color={severityColor(
                        finding.severity.level as PatchSeverity,
                      )}
                    >
                      {finding.severity.level.toUpperCase()}
                    </Text>{" "}
                    {instructions[finding.occurrenceId] !== undefined ? (
                      <Text color={instructionColor}>✎ </Text>
                    ) : null}
                    <Text bold={active && color}>
                      {safeLine(finding.title)}
                    </Text>
                  </Text>
                );
              })}
          </Box>
        )}

        {(!single || detailsActive) && (
          <Box
            borderStyle={single ? undefined : "round"}
            borderColor={detailsColor}
            flexDirection="column"
            flexGrow={1}
            marginLeft={single ? 0 : 1}
            overflow="hidden"
            paddingX={single ? 0 : 1}
          >
            <Text bold color={detailsColor} wrap="truncate-end">
              DETAILS
              {details.length > visibleRows
                ? `  ${offset + 1}–${Math.min(details.length, offset + visibleRows)}/${details.length}`
                : ""}
            </Text>
            {details.slice(offset, offset + visibleRows).map((row, index) => (
              <FindingDetailLine
                key={offset + index}
                {...row}
                severity={current.severity.level as PatchSeverity}
                color={color}
              />
            ))}
          </Box>
        )}
      </Box>

      <Box
        borderStyle={compact ? undefined : "round"}
        borderColor={draft === null ? muted : instructionColor}
        flexDirection="column"
        height={compact ? 1 : 5}
        paddingX={compact ? 0 : 1}
        overflow="hidden"
      >
        {!compact && (
          <Box justifyContent="space-between">
            <Text bold color={instructionColor}>
              PATCH INSTRUCTIONS
            </Text>
            {draft === null && <Text dimColor>i edit</Text>}
          </Box>
        )}
        {draft !== null ? (
          <Text wrap="truncate-start">
            <Text color={instructionColor}>{safeLine(draft)}</Text>
            <Text inverse> </Text>
          </Text>
        ) : compact ? (
          <Text wrap="truncate-end">
            i edit · {safeLine(currentInstructions ?? "Patch instructions")}
          </Text>
        ) : (
          <Text color={currentInstructions ? instructionColor : muted}>
            {safeText(
              currentInstructions ?? "Add instructions for this finding.",
            )}
          </Text>
        )}
      </Box>

      <Text wrap="truncate-end">
        <Text color={createPullRequest ? success : muted}>
          {createPullRequest ? "[✓]" : "[ ]"}
        </Text>
        {compact
          ? " Draft PR/MR"
          : " Create draft pull request or merge request after patching"}
        {draft === null && <Text dimColor> (r toggle)</Text>}
      </Text>

      {draft !== null ? (
        <>
          <Text wrap="truncate-end">Enter save · Esc cancel</Text>
          <Text wrap="truncate-end">Ctrl+C interrupt</Text>
        </>
      ) : compact ? (
        <>
          <Text wrap="truncate-end">
            {single
              ? "Tab view · Space toggle · a/n"
              : "Tab details · Space toggle · a/n all/none"}
          </Text>
          <Text wrap="truncate-end">
            {single
              ? "Enter patch · q skip · 1–4"
              : "Enter patch · q skip · 1–4 critical to low"}
          </Text>
        </>
      ) : (
        <>
          <Text dimColor wrap="truncate-end">
            <Text color={accent}>↑↓</Text> browse ·{" "}
            <Text color={accent}>Tab</Text> details ·{" "}
            <Text color={accent}>Space</Text> select ·{" "}
            <Text color={instructionColor}>i</Text> instructions · a/n all/none
          </Text>
          <Text dimColor wrap="truncate-end">
            <Text color={severityColor("critical")}>1</Text> critical ·{" "}
            <Text color={severityColor("high")}>2</Text> high ·{" "}
            <Text color={severityColor("medium")}>3</Text> medium ·{" "}
            <Text color={severityColor("low")}>4</Text> low ·{" "}
            <Text color={success}>Enter</Text> patch · q skip
          </Text>
        </>
      )}
    </Box>
  );
}

export async function runPatchTui(
  repository: string,
  findings: readonly Finding[],
  {
    stdin = process.stdin,
    stdout = process.stderr,
    color,
    createPullRequest,
  }: {
    stdin?: NodeJS.ReadStream;
    stdout?: NodeJS.WriteStream;
    createPullRequest?: boolean;
    color?: boolean;
  } = {},
): Promise<PatchSelection | null> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive patch selection requires a terminal.");
  }

  let selection: PatchSelection | null = null;
  stdin.resume();
  const instance = render(
    <PatchTui
      repository={repository}
      findings={findings}
      createPullRequest={createPullRequest}
      color={color}
      onComplete={(value) => {
        selection = value;
      }}
    />,
    {
      stdin,
      stdout,
      alternateScreen: true,
      exitOnCtrlC: false,
      patchConsole: false,
    },
  );
  await instance.waitUntilExit();
  return selection;
}
