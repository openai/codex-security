import { EventEmitter } from "node:events";
import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import {
  type CodexSecurityConfig,
  mergedCodexConfig,
  scanModelConfiguration,
} from "../src/config.js";
import { AuthenticationRequiredError } from "../src/errors.js";
import {
  readScanModels,
  scanModelAdvice,
  type CatalogModel,
} from "../src/scan-model-advice.js";
import { capture, dependencies } from "./cli-fixtures.js";

function model(
  name: string,
  options: Partial<CatalogModel> = {},
): CatalogModel {
  return {
    id: name,
    model: name,
    hidden: false,
    supportedReasoningEfforts: ["high", "xhigh"].map((reasoningEffort) => ({
      reasoningEffort,
    })),
    ...options,
  };
}
const models = [model("scan-old", { upgrade: "scan-new" }), model("scan-new")];

async function run(
  args: string[] = [],
  options: {
    tty?: boolean;
    input?: boolean;
    environment?: NodeJS.ProcessEnv;
    confirm?: () => Promise<boolean>;
    catalog?: () => Promise<CatalogModel[] | undefined>;
  } = {},
) {
  const stderr = capture(options.tty ?? true);
  const stdout = capture();
  let saved: CodexSecurityConfig | undefined;
  const deps = dependencies({
    environment: options.environment,
    onConfig: (config) => {
      saved = config;
    },
  });
  deps.scanInput = Object.assign(new EventEmitter(), {
    isTTY: options.input ?? true,
    isRaw: false,
    setRawMode(value: boolean) {
      this.isRaw = value;
    },
  });
  const scanModels = mock(options.catalog ?? (async () => models));
  const confirm = mock(async (_question: string, defaultValue?: boolean) => {
    expect(defaultValue).toBe(false);
    expect(stderr.text()).not.toContain("\x1b[?1049h");
    return options.confirm ? options.confirm() : true;
  });
  deps.scanModels = scanModels;
  deps.scanModelPrompt = { isInteractive: () => true, confirm };
  const code = await main(
    ["scan", "--model", "scan-old", "--effort", "high", ...args],
    stdout.stream,
    stderr.stream,
    deps,
  );
  return {
    code,
    confirm,
    scanModels,
    stderr: stderr.text(),
    stdout: stdout.text(),
    settings: saved && scanModelConfiguration(await mergedCodexConfig(saved)),
  };
}

test("offers a single default-no change before the dashboard, scoped to this command", async () => {
  for (const accepted of [true, false]) {
    const result = await run([], { confirm: async () => accepted });
    expect(result.code, result.stderr).toBe(0);
    expect(result.scanModels).toHaveBeenCalledTimes(1);
    expect(result.confirm).toHaveBeenCalledTimes(1);
    expect(result.confirm.mock.calls[0]![0]).toContain("scan-new with xhigh");
    expect(result.settings).toEqual(
      accepted
        ? { model: "scan-new", reasoningEffort: "xhigh" }
        : { model: "scan-old", reasoningEffort: "high" },
    );
    expect(result.stderr.match(/available as an upgrade/g)).toHaveLength(1);
  }
});

test("automation and piped terminals only warn", async () => {
  for (const { args, options } of [
    { args: ["--headless"] },
    { args: ["--json"] },
    { args: ["--format", "jsonl"] },
    { options: { input: false } },
    { options: { tty: false } },
    { options: { environment: { CI: "true" } } },
    { options: { environment: { TERM: "dumb" } } },
  ]) {
    const result = await run(args, options);
    expect(result.code, result.stderr).toBe(0);
    expect(result.confirm).not.toHaveBeenCalled();
    expect(result.settings).toEqual({
      model: "scan-old",
      reasoningEffort: "high",
    });
    expect(result.stderr).toContain("scan-new");
    expect(result.stdout).not.toContain("upgrade to");
  }
});

test("dry runs skip catalog access and confirmation", async () => {
  const result = await run(["--dry-run"]);
  expect(result.code, result.stderr).toBe(0);
  expect(result.scanModels).not.toHaveBeenCalled();
  expect(result.confirm).not.toHaveBeenCalled();
});

test("unavailable catalogs qualify the effort advice", async () => {
  for (const data of [
    [null],
    [{ model: "invalid" }],
    [{ ...model("scan-old"), supportedReasoningEfforts: [null] }],
  ]) {
    const result = await run([], {
      catalog: () => readScanModels(async () => ({ data })),
      confirm: async () => false,
    });
    expect(result.code, result.stderr).toBe(0);
    expect(result.stderr).toContain("if your model supports it");
    expect(result.stderr).not.toContain("scan-new");
    expect(result.settings?.reasoningEffort).toBe("high");
  }
});

test("a failed sign-in or canceled confirmation cannot start a scan or poison the next attempt", async () => {
  const failed = await run([], {
    catalog: async () => {
      throw new AuthenticationRequiredError("sign-in required");
    },
  });
  expect(failed.settings).toBeUndefined();
  expect(failed.confirm).not.toHaveBeenCalled();
  expect(failed.stderr).toContain("sign-in required");
  const canceled = await run([], {
    confirm: async () => {
      throw Object.assign(new Error("cancel"), { name: "ExitPromptError" });
    },
  });
  expect(canceled.code).toBe(130);
  expect(canceled.settings).toBeUndefined();
  expect((await run()).settings?.model).toBe("scan-new");
});

test("automatic scans skip incompatible upgrades", async () => {
  for (const availableAccessPrograms of [
    { cyber: ["daybreakRed"] },
    { cyber: ["daybreakBlue"], daybreakAvailability: "enrollmentRequired" },
    {
      cyber: ["daybreakBlue", "standard"],
      daybreakAvailability: "unavailableForModel",
    },
  ]) {
    const result = await run([], {
      catalog: () =>
        readScanModels(async () => ({
          data: [models[0]!, model("scan-new", { availableAccessPrograms })],
        })),
    });
    expect(result.code, result.stderr).toBe(0);
    expect(result.settings).toEqual({
      model: "scan-old",
      reasoningEffort: "xhigh",
    });
    expect(result.stderr).not.toContain("scan-new");
  }
});

test("keep the model for explicit access and scan-relative catalogs", async () => {
  for (const args of [
    ["--cyber-access-program", "daybreak_blue"],
    ["--codex", 'model_catalog_json="catalog.json"'],
  ]) {
    const result = await run(args);
    expect(result.scanModels).not.toHaveBeenCalled();
    expect(result.settings?.model).toBe("scan-old");
  }
});

test("an unsupported effort is never offered", async () => {
  const unsupported = await run([], {
    catalog: async () => [
      model("scan-old", {
        supportedReasoningEfforts: [{ reasoningEffort: "high" }],
      }),
    ],
  });
  expect(unsupported.confirm).not.toHaveBeenCalled();
  expect(unsupported.settings?.reasoningEffort).toBe("high");
});

test("a cost limit prevents unpriced upgrades", async () => {
  const result = await run(["--max-cost", "1"]);
  expect(result.code, result.stderr).toBe(0);
  expect(result.settings?.model).toBe("scan-old");
  expect(result.stderr).toContain("cost limit");
});

test("only suggest compatible, visible upgrades and keep a selected non-cyber path", async () => {
  const source = model("example-cyber", {
    id: "old",
    hidden: true,
    upgrade: "specialist",
  });
  const other = model("other", { isDefault: true });
  const current = { model: "old", reasoningEffort: "high" };
  const catalog = [
    other,
    source,
    model("specialist", { upgradeInfo: { model: "astra-cyber" } }),
    model("astra-cyber"),
  ];
  const combined = scanModelAdvice(current, catalog);
  expect(combined.warning).toContain("specialist");
  expect(combined.upgrade).toBe("astra-cyber");
  expect(combined.xhigh).toBe(true);
  expect(
    scanModelAdvice({ ...current, reasoningEffort: "max" }, catalog).upgrade,
  ).toBeUndefined();
  expect(
    scanModelAdvice(current, [source, model("specialist", { upgrade: "old" })])
      .upgrade,
  ).toBeUndefined();
  expect(
    scanModelAdvice(current, [source, model("specialist", { hidden: true })])
      .upgrade,
  ).toBeUndefined();
  expect(
    scanModelAdvice({ model: "astra-cyber", reasoningEffort: "unknown" })
      .warning,
  ).toBeUndefined();
  expect(
    scanModelAdvice({ model: "custom", reasoningEffort: "unknown" }).xhigh,
  ).toBe(false);
});
