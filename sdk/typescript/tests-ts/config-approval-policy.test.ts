import { describe, expect, mock, test } from "bun:test";
import { scanApprovalPolicy, type JsonValue } from "../src/config.js";

describe("scan approval policy", () => {
  test.each([
    ["never", "never"],
    ["on-request", "on-request"],
    ["on-failure", "on-request"],
    ["untrusted", "on-request"],
    [{ granular: { sandbox_approval: true } }, "on-request"],
    [null, "on-request"],
  ] satisfies [JsonValue, "never" | "on-request"][])(
    "keeps the effective policy for %p without a warning",
    (configured, expected) => {
      const onWarning = mock<(warning: string) => void>();
      expect(
        scanApprovalPolicy({ approval_policy: configured }, onWarning),
      ).toBe(expected);
      expect(onWarning).not.toHaveBeenCalled();
    },
  );

  test("warns without changing the fallback for an unrecognized policy", () => {
    const config = { approval_policy: "synthetic-invalid" };
    const onWarning = mock<(warning: string) => void>();
    expect(scanApprovalPolicy(config)).toBe("on-request");
    expect(scanApprovalPolicy(config, onWarning)).toBe("on-request");
    expect(onWarning).toHaveBeenCalledTimes(1);
  });

  test("lets the selected profile override the root approval policy", () => {
    expect(
      scanApprovalPolicy({
        approval_policy: "never",
        profile: "review",
        profiles: {
          review: { approval_policy: "on-request" },
        },
      }),
    ).toBe("on-request");

    expect(
      scanApprovalPolicy({
        approval_policy: "on-request",
        profile: "unattended",
        profiles: {
          unattended: { approval_policy: "never" },
        },
      }),
    ).toBe("never");
  });

  test.each([undefined, null])(
    "falls back to the root policy when the profile policy is %p",
    (policy) => {
      expect(
        scanApprovalPolicy({
          approval_policy: "never",
          profile: "review",
          profiles: {
            review: policy === undefined ? {} : { approval_policy: policy },
          },
        }),
      ).toBe("never");
    },
  );

  test("ignores unselected profiles and preserves the default policy", () => {
    const onWarning = mock<(warning: string) => void>();
    expect(
      scanApprovalPolicy(
        {
          profiles: { unattended: { approval_policy: "synthetic-invalid" } },
        },
        onWarning,
      ),
    ).toBe("on-request");
    expect(onWarning).not.toHaveBeenCalled();
  });

  test("does not warn about a root policy shadowed by the selected profile", () => {
    const onWarning = mock<(warning: string) => void>();
    expect(
      scanApprovalPolicy(
        {
          approval_policy: "synthetic-invalid",
          profile: "review",
          profiles: { review: { approval_policy: "never" } },
        },
        onWarning,
      ),
    ).toBe("never");
    expect(onWarning).not.toHaveBeenCalled();
  });
});
