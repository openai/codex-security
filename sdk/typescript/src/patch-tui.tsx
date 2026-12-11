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
import { SCAN_SEVERITIES } from "./scan-settings.js";
import { graphemes } from "./terminal-columns.js";

const SEVERITY_COLORS = {
  critical: "redBright",
  high: "red",
  medium: "yellow",
  low: "blueBright",
} as const;

type PatchSeverity = keyof typeof SEVERITY_COLORS;

const SEVERITIES = Object.keys(SEVERITY_COLORS) as PatchSeverity[];
const HEADING = /^[A-Z][A-Z ]+$/u;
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

function matchesSeverity(finding: Finding, severity: PatchSeverity): boolean {
  return (
    SEVERITIES.indexOf(finding.severity.level as PatchSeverity) <=
    SEVERITIES.indexOf(severity)
  );
}

function findingLines(finding: Finding, repository: string): string[] {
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

  const parts: (string | string[])[] = [safeLine(finding.title), ""];
  for (const [key, value] of fields) {
    if (
      value === null ||
      value === undefined ||
      (Array.isArray(value) && value.length === 0)
    ) {
      continue;
    }
    parts.push(fieldLabel(key).toUpperCase());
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
    parts.push("");
  }
  return parts.flat();
}

function wrapFindingLines(lines: readonly string[], width: number): string[] {
  return lines.flatMap((line) => {
    if (line.length === 0) return [""];
    const source = SOURCE_LINE.exec(line);
    const prefix = source?.[1] ?? "";
    const continuation = source
      ? `${prefix[0]}${" ".repeat(prefix.length - 3)}│ `
      : "";
    const available = Math.max(2, width - prefix.length);
    const wrapped: string[] = [];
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
      const boundary =
        remaining.length <= end ? -1 : remaining.lastIndexOf(" ", end);
      const split =
        boundary > 0 && remaining.slice(0, boundary).trim().length > 0
          ? boundary
          : end;
      wrapped.push(
        `${wrapped.length === 0 ? prefix : continuation}${remaining.slice(0, split)}`,
      );
      remaining = remaining.slice(split);
      if (source === null) remaining = remaining.trimStart();
    } while (remaining.length > 0);
    return wrapped;
  });
}

function FindingDetailLine({
  line,
  section,
  title,
  severity,
  color,
}: {
  line: string;
  section: string | undefined;
  title: boolean;
  severity: PatchSeverity;
  color: boolean;
}): React.JSX.Element {
  const heading = HEADING.test(line);
  const accent = color ? "cyan" : undefined;
  const muted = color ? "gray" : undefined;
  const severityColor = color ? SEVERITY_COLORS[severity] : undefined;

  if (title || heading) {
    return (
      <Text bold wrap="truncate-end">
        {line}
      </Text>
    );
  }

  if (
    (section === "SEVERITY" && line.toLowerCase() === severity) ||
    (section === "CONFIDENCE" && /^(high|medium|low)$/iu.test(line))
  ) {
    return (
      <Text
        bold
        color={section === "SEVERITY" ? severityColor : undefined}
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
    (section === "LOCATIONS" || section === "CODE EVIDENCE")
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
    editing: null as string | null,
    draft: "",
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
    editing,
    draft,
    selected,
  } = state;
  const terminal = stdout as NodeJS.WritableStream & {
    rows?: number;
    columns?: number;
  };
  const viewportFor = useMemo(() => {
    let cached:
      | { finding: Finding; lines: string[]; width: number; details: string[] }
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
  const listStart = Math.max(
    0,
    Math.min(focused - visibleRows + 1, findings.length - visibleRows),
  );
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
  const findingsColor = !detailsActive && editing === null ? accent : muted;
  const detailsColor = detailsActive && editing === null ? accent : muted;
  const currentInstructions = instructions[current.occurrenceId];
  const presetMatches = findings.every(
    (finding) =>
      selected.has(finding.occurrenceId) === matchesSeverity(finding, preset),
  );

  function handleKey(input: string, key: Key) {
    if (finished.current) return;
    const {
      editing,
      draft,
      instructions,
      selected,
      createPullRequest,
      focused,
      detailsActive,
    } = latest.current;
    if (
      (key.ctrl && input === "c") ||
      (editing === null && (key.escape || input === "q"))
    ) {
      finished.current = true;
      onComplete(null);
      exit();
      return;
    }
    if (editing !== null) {
      if (key.escape) {
        update({ editing: null });
      } else if (key.return) {
        const next = { ...instructions };
        if (draft.trim().length === 0) delete next[editing];
        else next[editing] = draft.trim();
        update({ instructions: next, editing: null });
      } else if (key.backspace || key.delete) {
        const last = graphemes.segment(draft).containing(draft.length - 1);
        update({ draft: draft.slice(0, last?.index ?? 0) });
      } else if (!key.ctrl && !key.meta && input.length > 0) {
        update({ draft: draft + input });
      }
      return;
    }
    if (key.return || input === "p") {
      finished.current = true;
      const selectedFindings = findings.filter(({ occurrenceId }) =>
        selected.has(occurrenceId),
      );
      if (selectedFindings.length === 0) {
        onComplete(null);
      } else {
        const severity = selectedFindings.reduce<PatchSeverity>(
          (lowest, finding) =>
            matchesSeverity(finding, lowest)
              ? lowest
              : (finding.severity.level as PatchSeverity),
          "critical",
        );
        const findingInstructions = Object.fromEntries(
          Object.entries(instructions).filter(([occurrenceId]) =>
            selected.has(occurrenceId),
          ),
        );
        onComplete({
          severity,
          occurrenceIds: selectedFindings.map(
            ({ occurrenceId }) => occurrenceId,
          ),
          ...(Object.keys(findingInstructions).length === 0
            ? {}
            : { instructions: findingInstructions }),
          ...(createPullRequest ? { createPullRequest: true } : {}),
        });
      }
      exit();
    } else if (input === "r") {
      update({ createPullRequest: !createPullRequest });
    } else if (input === "i") {
      const occurrenceId = findings[focused]!.occurrenceId;
      update({
        draft: instructions[occurrenceId] ?? "",
        editing: occurrenceId,
      });
    } else if (key.tab || key.leftArrow || key.rightArrow || input === "d") {
      update({ detailsActive: !detailsActive });
    } else if (key.upArrow || key.downArrow || input === "j" || input === "k") {
      const direction = key.downArrow || input === "j" ? 1 : -1;
      if (!detailsActive) {
        const next = Math.max(
          0,
          Math.min(findings.length - 1, focused + direction),
        );
        if (next !== focused || latest.current.offset !== 0) {
          update({ focused: next, offset: 0 });
        }
      } else scroll(direction);
    } else if (key.pageUp || key.pageDown) {
      scroll(key.pageDown ? 1 : -1, true);
    } else if (input === " ") {
      const next = new Set(selected);
      const occurrenceId = findings[focused]!.occurrenceId;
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
      const severity = SEVERITIES[Number(input) - 1];
      if (severity !== undefined) {
        update({
          preset: severity,
          selected: new Set(
            findings
              .filter((finding) => matchesSeverity(finding, severity))
              .map(({ occurrenceId }) => occurrenceId),
          ),
        });
      }
    }
  }

  usePaste((text) => {
    if (!finished.current && latest.current.editing !== null)
      update({ draft: latest.current.draft + text });
  });

  useInput((input, key) => {
    if (
      input.length <= 1 ||
      key.ctrl ||
      key.meta ||
      latest.current.editing !== null
    ) {
      handleKey(input, key);
      return;
    }
    // Ink can also group printable shortcuts in a single event. Apply
    // selection changes in order, but require a separate key to submit.
    for (let i = 0; i < input.length && !finished.current; i++) {
      if (latest.current.editing !== null) {
        update({ draft: latest.current.draft + input.slice(i) });
        break;
      }
      const shortcut = input[i]!;
      if (!" an1234dijkrq".includes(shortcut)) break;
      handleKey(shortcut, key);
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
                    <Text color={active && color ? "whiteBright" : undefined}>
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
            {details.slice(offset, offset + visibleRows).map((line, index) => (
              <FindingDetailLine
                key={offset + index}
                line={line}
                section={details
                  .slice(0, offset + index + 1)
                  .findLast((entry) => HEADING.test(entry))}
                title={offset + index === 0}
                severity={current.severity.level as PatchSeverity}
                color={color}
              />
            ))}
          </Box>
        )}
      </Box>

      {compact ? (
        <>
          {editing === null ? (
            <Text wrap="truncate-end">
              i edit · {safeLine(currentInstructions ?? "Patch instructions")}
            </Text>
          ) : (
            <Text wrap="truncate-start">
              {safeLine(draft)}
              <Text inverse> </Text>
            </Text>
          )}
          <Text color={createPullRequest ? success : muted} wrap="truncate-end">
            {createPullRequest ? "[✓]" : "[ ]"} Draft PR/MR (r toggle)
          </Text>
          <Text wrap="truncate-end">
            {editing !== null
              ? "Enter save · Esc cancel"
              : single
                ? "Tab view · Space toggle · a/n"
                : "Tab details · Space toggle · a/n all/none"}
          </Text>
          <Text wrap="truncate-end">
            {editing !== null
              ? "Ctrl+C skip"
              : single
                ? "Enter patch · q skip · 1–4"
                : "Enter patch · q skip · 1–4 critical to low"}
          </Text>
        </>
      ) : (
        <>
          <Box
            borderStyle="round"
            borderColor={editing === null ? muted : instructionColor}
            flexDirection="column"
            height={5}
            overflow="hidden"
            paddingX={1}
          >
            <Box justifyContent="space-between">
              <Text bold color={instructionColor}>
                PATCH INSTRUCTIONS
              </Text>
              <Text dimColor>
                {editing === null ? "i edit" : "Enter save · Esc cancel"}
              </Text>
            </Box>
            {editing === null ? (
              <Text
                color={currentInstructions ? instructionColor : muted}
                wrap="wrap"
              >
                {currentInstructions === undefined
                  ? "Add instructions for this finding."
                  : safeText(currentInstructions)}
              </Text>
            ) : (
              <Text wrap="truncate-start">
                <Text color={instructionColor}>{safeLine(draft)}</Text>
                <Text inverse> </Text>
              </Text>
            )}
          </Box>

          <Text wrap="truncate-end">
            <Text color={createPullRequest ? success : muted}>
              {createPullRequest ? "[✓]" : "[ ]"}
            </Text>
            {" Create draft pull request or merge request after patching "}
            <Text dimColor>(r toggle)</Text>
          </Text>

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
  stdout.write("\u001B[?1049h");
  try {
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
      { stdin, stdout, exitOnCtrlC: false, patchConsole: false },
    );
    await instance.waitUntilExit();
    return selection;
  } finally {
    stdout.write("\u001B[?1049l");
  }
}
