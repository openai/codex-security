import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import type { CatalogModel } from "../src/scan-model-advice.ts";

const { scanModelGuidance } = await importSource("src/model-guidance.ts");
const { readScanModels } = await importSource("src/scan-model-advice.ts");
function row(model: string, options: Partial<CatalogModel> = {}): CatalogModel {
  return {
    model,
    id: model,
    hidden: false,
    supportedReasoningEfforts: ["high", "xhigh", "max"].map(
      (reasoningEffort) => ({ reasoningEffort }),
    ),
    ...options,
  };
}

test("combines one question and a declarative alternative from explicit upgrade links", () => {
  const catalog = [
    row("default", { isDefault: true }),
    row("provider/cyber", { id: "old", hidden: true, upgrade: "hidden" }),
    row("hidden", {
      hidden: true,
      upgrade: "default",
      upgradeInfo: { model: "scan" },
    }),
    row("scan", { upgrade: "astra-cyber" }),
    row("astra-cyber"),
  ];
  const guidance = scanModelGuidance(
    { model: "old", reasoningEffort: "high" },
    catalog,
  );
  assert.match(guidance, /better vulnerability scanning results with scan\./);
  assert.match(guidance, /use astra-cyber with xhigh reasoning\?/);
  assert.match(guidance, /consider using astra-cyber with xhigh reasoning\./);
  assert.equal(guidance.split("?").length, 2);
  assert.doesNotMatch(guidance, /default/);
});

test("does not infer upgrades from defaults, cycles, names or hidden targets", () => {
  const current = row("cyber", { upgrade: "hidden" });
  const catalog = [
    current,
    row("hidden", { hidden: true }),
    row("other-cyber", { isDefault: true, upgrade: "scan-99" }),
    row("scan-99"),
  ];
  const text = scanModelGuidance(
    { model: "cyber", reasoningEffort: "xhigh" },
    catalog,
  );
  assert.match(text, /results with scan-99/);
  assert.doesNotMatch(text, /newer|\?/);
  const cycle = [current, row("hidden", { upgrade: "cyber" })];
  assert.doesNotMatch(scanModelGuidance({ model: "cyber" }, cycle), /newer/);
});

test("checks effort compatibility without ranking unknown efforts", () => {
  const source = row("source", { upgrade: "new" });
  const limited = row("new", {
    supportedReasoningEfforts: [{ reasoningEffort: "high" }],
  });
  const settings = { model: "source", reasoningEffort: "max" };
  assert.match(scanModelGuidance(settings, [source, row("new")]), /use new\?/);
  assert.doesNotMatch(
    scanModelGuidance(settings, [source, limited]),
    /newer|\?/,
  );
  const advice = scanModelGuidance({ ...settings, reasoningEffort: "high" }, [
    source,
    limited,
  ]);
  assert.match(advice, /use new\?/);
  assert.doesNotMatch(advice, /xhigh/);
  assert.doesNotMatch(
    scanModelGuidance({ model: "new", reasoningEffort: "high" }, [limited]),
    /\?/,
  );
});

test("rejects repeated cursors and malformed picker metadata", async () => {
  await assert.rejects(
    readScanModels(async () => ({ data: [], nextCursor: "same" })),
    /repeated/,
  );
  for (const item of [
    { model: "missing" },
    { ...row("bad"), supportedReasoningEfforts: [null] },
    { ...row("bad"), upgradeInfo: { model: 3 } },
  ])
    await assert.rejects(readScanModels(async () => ({ data: [item] })));
});

test("upgrade advice keeps the selected access and follows links through incompatible models", async () => {
  const data = [
    row("old", { upgrade: "standard" }),
    row("standard", {
      availableAccessPrograms: { cyber: ["standard"] },
      upgrade: "blue",
    }),
    row("blue", { availableAccessPrograms: { cyber: ["daybreakBlue"] } }),
  ];
  for (const daybreak of [false, true]) {
    const models = await readScanModels(async () => ({ data }), daybreak);
    const advice = scanModelGuidance({ model: "old" }, models);
    assert.match(advice, daybreak ? /use blue\?/ : /use standard\?/);
  }
});
