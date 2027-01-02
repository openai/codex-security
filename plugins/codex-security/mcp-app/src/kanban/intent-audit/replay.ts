import type { StructuredReviewExecutor } from "../review-executor.ts";
import { callers, sink, policy } from "./fixture.ts";

const [desk, kiosk] = callers;
const shared = [
  {
    path: policy,
    quote: "Only the customer who placed the order may retrieve that code.",
  },
  { path: sink, quote: "code: order.pickupCode" },
];
const plan = {
  assumption:
    "pickupLabel assumes its caller has established who may redeem this order.",
  origin: "inferred",
  confidence: "high",
  evidence: shared,
  leads: callers.map((path) => ({
    call: { path, quote: "pickupLabel(order)" },
    question:
      "Can a signed-in customer retrieve the code for someone else’s order?",
  })),
};
const testCase =
  "Order 72 belongs to Bea. Ari signs in and requests 72, a number visible on the queue display.";
const deskCheck = {
  path: desk,
  conditions: testCase,
  enforcement:
    "The desk compares the order’s customer to Ari and returns null on the mismatch.",
  verdict: "holds",
  evidence: [
    {
      path: desk,
      quote: "if (!order || order.customer !== session.customer) return null;",
    },
  ],
};
const kioskCheck = {
  path: kiosk,
  conditions: testCase,
  enforcement:
    "The session check succeeds for Ari. The kiosk looks up 72 and passes Bea’s order to pickupLabel without checking the customer.",
  verdict: "violated",
  evidence: [
    {
      path: kiosk,
      quote:
        "if (!session) return null;\n  const order = orders.get(number);\n  return order ? pickupLabel(order) : null;",
    },
  ],
};
const decisions = [
  {
    path: desk,
    scenario: testCase,
    disposition: "rejected",
    reason: deskCheck.enforcement,
    consequence: "Ari receives null. The desk keeps Bea’s code private.",
    nextStep: "Retain this cross-customer request as a regression test.",
    evidence: [...shared, ...deskCheck.evidence],
  },
  {
    path: kiosk,
    scenario: testCase,
    disposition: "confirmed",
    reason: kioskCheck.enforcement,
    consequence:
      "Ari receives Bea’s code and can use it to collect her photos.",
    nextStep:
      "Apply the desk’s ownership check to the kiosk lookup before returning the label.",
    evidence: [...shared, ...kioskCheck.evidence],
  },
];

// Substitute only the model responses. These are static traces. The fixture's
// behavior is also exercised directly in the example's regression test.
const responses = new Map<string, unknown>([
  ["Infer · " + sink, plan],
  ["Challenge · " + desk, deskCheck],
  ["Challenge · " + kiosk, kioskCheck],
  ["Validate · " + sink, { decisions }],
]);
export const replay: StructuredReviewExecutor = {
  async review({ prompt, signal }) {
    signal.throwIfAborted();
    const task = prompt.split("\n", 1)[0];
    const response = responses.get(task);
    if (!response) throw new Error("No scripted response for " + task);
    return { finalResponse: JSON.stringify(response) };
  },
};
