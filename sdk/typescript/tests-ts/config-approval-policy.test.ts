import { describe, expect, mock, test } from "bun:test";
import { scanApprovalPolicy } from "../src/config.js";

describe("scan approval policy", () => {
  test.each(["on-request", null])(
    "uses the default for %p without a warning",
    (approval_policy) => {
      const warn = mock();
      expect(scanApprovalPolicy({ approval_policy }, warn)).toBe("on-request");
      expect(warn).not.toHaveBeenCalled();
    },
  );

  test.each([
    "on-failure",
    "untrusted",
    { granular: { sandbox_approval: false } },
  ])("reports the fallback when a scan would ignore %p", (approval_policy) => {
    const warn = mock();
    expect(scanApprovalPolicy({ approval_policy }, warn)).toBe("on-request");
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining(JSON.stringify(approval_policy)),
    );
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

  test("ignores unselected profiles and shadowed root policies without a warning", () => {
    const warn = mock();
    const profiles = {
      unattended: { approval_policy: "synthetic-invalid" },
      review: { approval_policy: "never" },
    };
    expect(scanApprovalPolicy({ profiles }, warn)).toBe("on-request");
    expect(
      scanApprovalPolicy(
        { profiles, profile: "review", approval_policy: "synthetic-invalid" },
        warn,
      ),
    ).toBe("never");
    expect(warn).not.toHaveBeenCalled();
  });
});
