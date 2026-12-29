import { grade } from "./grade.mjs";
import { imageFiles } from "./image.mjs";
import { lengthFiles } from "./length.mjs";
import { runStudy } from "./study.mjs";

runStudy(
  "bounded",
  (bounded) => ({ ...imageFiles(bounded), ...lengthFiles(bounded) }),
  grade,
);
