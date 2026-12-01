import { describe, expect, mock, test } from "bun:test";
import { scanApprovalPolicy } from "../src/config.js";

describe("scan approval policy", () => {
  test.each(["on-request", "on-failure", "untrusted", null])(
    "uses the default for %p without a warning",
    (approval_policy) => {
      const warn = mock();
      expect(scanApprovalPolicy({ approval_policy }, warn)).toBe("on-request");
      expect(warn).not.toHaveBeenCalled();
    },
  );

  test("warns even for a valid granular policy because scans ignore its restrictions", () => {
    const granular = {
      sandbox_approval: false,
      rules: false,
      skill_approval: false,
      request_permissions: false,
      mcp_elicitations: false,
    };
    const warn = mock();
    expect(scanApprovalPolicy({ approval_policy: { granular } }, warn)).toBe(
      "on-request",
    );
    expect(warn).toHaveBeenCalledTimes(1);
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
