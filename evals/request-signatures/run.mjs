import { runStudy } from "../input-bounds/study.mjs";
import { grade } from "./grade.mjs";
import { serviceFiles } from "./service.mjs";

runStudy("guarded", serviceFiles, grade);
