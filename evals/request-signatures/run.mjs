import { runStudy } from "../shared/study.mjs";
import { gradeStudy } from "./grade.mjs";
import { serviceFiles } from "./service.mjs";

runStudy("guarded", serviceFiles, gradeStudy);
