import * as z from "zod/v4";

export function threatModelSchemas(
  textList: z.ZodArray<z.ZodString>,
  // Authored Markdown follows the scan manifest's \S rule, including for drafts.
  content = z.string().regex(/\S/u),
  scopeTextList = z.array(z.string().min(1)),
) {
  const scope = z
    .looseObject({
      includePaths: scopeTextList,
      excludePaths: scopeTextList.optional(),
      summary: scopeTextList.element.optional(),
    })
    .describe(
      "The modeled source scope, which may differ from the scan scope. Omit when unknown.",
    );
  const markdown = z.looseObject({
    format: z.literal("markdown"),
    content,
    scope: scope.optional(),
    origin: z
      .enum(["generated", "provided", "reconciled", "recovered"])
      .optional(),
  });
  const structured = z.looseObject({
    summary: textList.element,
    assets: textList.optional(),
    trustBoundaries: textList.optional(),
    attackerCapabilities: textList.optional(),
    securityObjectives: textList.optional(),
    assumptions: textList.optional(),
  });
  const schema = z
    .union([structured, markdown])
    .describe(
      "Retained threat-model content. Existing structured models remain supported; Markdown documents preserve their complete original body.",
    );
  return { schema, structured, markdown, scope };
}
