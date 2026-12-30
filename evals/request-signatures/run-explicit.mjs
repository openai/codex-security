import { readReport } from "../shared/grade.mjs";
import { runStudy } from "../shared/study.mjs";
import { explicitServiceFiles } from "./explicit-service.mjs";
import { grade } from "./grade.mjs";

function gradeExplicit(mode, guarded, manifest, bytes) {
  const { deferredCount } = manifest.scan.review;
  if (Number.isSafeInteger(deferredCount) && deferredCount > 0) {
    const { scanId, digest } = readReport(mode, manifest, bytes);
    return { scanId, digest, deferredCount, provisionalPass: null };
  }
  return grade(mode, guarded, manifest, bytes);
}

runStudy("guarded", explicitServiceFiles, gradeExplicit);
