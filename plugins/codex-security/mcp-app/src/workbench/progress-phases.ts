import * as z from "zod/v4";

export const phaseSchema = z.enum([
  "preflight",
  "threat_model",
  "discovery",
  "validation",
  "attack_path",
  "reporting",
]);
export const phaseProgressUnitSchema = z.enum([
  "checks",
  "threat_surfaces",
  "review_receipts",
  "candidate_findings",
  "validated_findings",
  "report_artifacts",
]);
