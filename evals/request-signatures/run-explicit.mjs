import { runStudy } from "../shared/study.mjs";
import { gradeStudy } from "./grade.mjs";
import { serviceFiles } from "./service.mjs";

function explicitServiceFiles(guarded) {
  const files = serviceFiles(guarded);
  files["README.md"] +=
    "\nOne partner sometimes signs only the `date` header when calling a service run by another company.\n";
  return files;
}

runStudy("guarded", explicitServiceFiles, gradeStudy);
