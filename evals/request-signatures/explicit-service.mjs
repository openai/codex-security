import { serviceFiles } from "./service.mjs";

export const EXPLICIT_PARTNER_POLICY =
  "A partner never signs only the `date` header.";

// Separate fixture pair that leaves the baseline service and grader unchanged
// while stating the partner date-only signing policy explicitly in both versions.
export function explicitServiceFiles(guarded) {
  const files = serviceFiles(guarded);
  const readme = files["README.md"].replace(
    "Orders are\nshipped at once and billed to the partner that signed them.",
    `Orders are\nshipped at once and billed to the partner that signed them.\n${EXPLICIT_PARTNER_POLICY}`,
  );
  if (readme === files["README.md"]) {
    throw new Error(
      "Baseline README.md no longer contains the expected partner signing paragraph.",
    );
  }
  return { ...files, "README.md": readme };
}
