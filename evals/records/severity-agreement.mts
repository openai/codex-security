import {
  classifySeverityRecords,
  type ClassifySeverityRecordsInput,
  type ClassifySeverityRecordsOptions,
} from "../../sdk/typescript/dist/index.js";

// A pair can agree even if a later vote fails. Keep the final status separately.
export function measureAgreement(
  input: ClassifySeverityRecordsInput,
  options: Omit<ClassifySeverityRecordsOptions, "onDiagnostic">,
  observe: (agreed: boolean) => void,
) {
  let pending: unknown;
  let first: unknown;
  return classifySeverityRecords(input, {
    ...options,
    reviewRunner: {
      async run(request, context) {
        const response = await options.reviewRunner.run(request, context);
        pending =
          response && typeof response === "object" && "level" in response
            ? response.level
            : undefined;
        return response;
      },
    },
    onDiagnostic(code, ordinal) {
      if (code !== "review_accepted") return;
      if (ordinal === 1) first = pending;
      if (ordinal === 2) observe(first === pending);
    },
  });
}
