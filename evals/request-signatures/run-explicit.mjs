import { runStudy } from "../shared/study.mjs";
import { explicitServiceFiles } from "./explicit-service.mjs";
import { grade } from "./grade.mjs";

runStudy("guarded", explicitServiceFiles, grade);
