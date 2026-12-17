import { describe, expect, test } from "bun:test";
import type { ThreadEvent } from "@openai/codex-sdk";
import type { ScanCost, ScanUsageMeasurement } from "../src/cost.js";
import { ScanInterruptedError } from "../src/errors.js";
import {
  type OperationTelemetryEvent,
  readOperationTelemetry,
} from "../src/operation-telemetry.js";
import { createValidationFixtures } from "./support/validation.js";
import { writeSession } from "./support/usage-rollout.js";

const parentUsage = {
  input_tokens: 10,
  cached_input_tokens: 0,
  cache_write_input_tokens: 0,
  output_tokens: 3,
  reasoning_output_tokens: 0,
};
const childUsage = { ...parentUsage, input_tokens: 90, output_tokens: 7 };
describe("standalone validation usage", () => {
  const { validationClient, assessment } = createValidationFixtures();
  type ValidationEnding = "completed" | "failed" | "canceled" | "invalid";

  async function validationFixture({
    ending = "completed",
    child = childUsage,
    model = "gpt-5.6-sol",
  }: {
    model?: string;
    ending?: ValidationEnding;
    child?: Record<string, number>;
  } = {}) {
    const controller = new AbortController();
    const observedParent = Promise.withResolvers<void>();
    const telemetry: Readonly<OperationTelemetryEvent>[] = [];
    async function* events(): AsyncGenerator<ThreadEvent> {
      const { codexHome } = fixture;
      await writeSession(codexHome, "validation-parent", parentUsage);
      yield { type: "thread.started", thread_id: "validation-parent" };
      // The parent alone initially looks complete, even if the child has no usage.
      await observedParent.promise;
      await writeSession(codexHome, "validation-child", child, {
        parent: "validation-parent",
      });
      if (ending === "canceled") {
        controller.abort();
        throw controller.signal.reason;
      }
      if (ending === "failed") {
        yield {
          type: "turn.failed",
          error: { message: "Synthetic validation failure." },
        };
        return;
      }
      yield {
        type: "item.completed",
        item: {
          id: "assessment",
          type: "agent_message",
          text: ending === "invalid" ? "not JSON" : JSON.stringify(assessment),
        },
      };
      yield { type: "turn.completed", usage: parentUsage };
    }
    const fixture = await validationClient(events);
    fixture.client.config.codexOverrides!["model"] = model;
    fixture.enableTelemetry();
    const costs: ScanCost[] = [];
    let latest: ScanUsageMeasurement | undefined;
    return {
      client: fixture.client,
      stateDirectory: fixture.stateDirectory,
      options: {
        ...fixture.options,
        // Mutations by either observer must stay out of the other and the journal.
        onMeasurement(value: Readonly<ScanUsageMeasurement>) {
          latest = structuredClone(value);
          if (value.coverage === "complete") observedParent.resolve();
          if (value.cost?.estimatedUsdRange)
            value.cost.estimatedUsdRange.min = -1;
        },
        onCost(cost: Readonly<ScanCost>) {
          costs.push(structuredClone(cost));
          cost.estimatedUsdRange!.min = -2;
        },
        signal: controller.signal,
        auth: "api-key" as const,
        onTelemetry: (event: Readonly<OperationTelemetryEvent>) =>
          telemetry.push(event),
      },
      terminal() {
        expect(telemetry.map((event) => event.type)).toEqual([
          "attempt_started",
          "attempt_finished",
        ]);
        const terminal = telemetry.at(-1)!;
        expect(latest).toEqual(terminal.measurement);
        const cost = latest?.coverage === "complete" ? latest.cost : null;
        expect(costs).toEqual(cost ? [cost] : []);
        return terminal;
      },
    };
  }

  test("reports complete usage without a cost for an unpriced model", async () => {
    const fixture = await validationFixture({ model: "unpriced" });
    await using client = fixture.client;
    await client.validate(fixture.options);
    expect(fixture.terminal().measurement).toMatchObject({
      coverage: "complete",
      cost: null,
    });
  });

  test("keeps the final parent and child cost isolated from observers", async () => {
    const fixture = await validationFixture();
    await using client = fixture.client;
    expect(await client.validate(fixture.options)).toMatchObject(assessment);
    const terminal = fixture.terminal();
    const { events } = await readOperationTelemetry(fixture.stateDirectory);
    expect(
      terminal.measurement?.cost?.estimatedUsdRange?.min,
    ).toBeGreaterThanOrEqual(0);
    expect(events.at(-1)?.measurement).toEqual(terminal.measurement);
    expect(terminal).toMatchObject({
      outcome: "completed",
      measurement: {
        cost: { model: "gpt-5.6-sol" },
        coverage: "complete",
        threadCount: 2,
        missingThreadCount: 0,
        usage: { input_tokens: 100, output_tokens: 10, total_tokens: 110 },
      },
    });
  });

  test("keeps parent usage partial when a known child has no usage", async () => {
    const fixture = await validationFixture({ child: {} });
    await using client = fixture.client;
    expect(await client.validate(fixture.options)).toMatchObject(assessment);
    expect(fixture.terminal()).toMatchObject({
      outcome: "completed",
      measurement: {
        coverage: "partial",
        threadCount: 1,
        missingThreadCount: 1,
        usage: { input_tokens: 10, output_tokens: 3, total_tokens: 13 },
      },
    });
  });

  test.each(["failed", "canceled", "invalid"] as const)(
    "retains native parent and child usage after a %s validation",
    async (ending) => {
      const fixture = await validationFixture({ ending });
      await using client = fixture.client;
      await expect(client.validate(fixture.options)).rejects.toThrow(
        ending === "canceled"
          ? ScanInterruptedError
          : ending === "failed"
            ? "Synthetic validation failure."
            : "Finding validation returned an invalid result.",
      );
      expect(fixture.terminal()).toMatchObject({
        outcome: ending === "canceled" ? "canceled" : "failed",
        measurement: {
          coverage: "complete",
          cost: { model: "gpt-5.6-sol" },
          threadCount: 2,
          missingThreadCount: 0,
          usage: { input_tokens: 100, output_tokens: 10, total_tokens: 110 },
        },
      });
    },
  );
});
