import { runStudy } from "../shared/study.mjs";
import { grade } from "./grade.mjs";
import { serviceFiles } from "./service.mjs";

runStudy("guarded", serviceFiles, grade);
