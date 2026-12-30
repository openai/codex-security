import { serviceFiles } from "./service.mjs";

export function explicitServiceFiles(guarded) {
  const files = serviceFiles(guarded);
  files["README.md"] +=
    "\nOne partner sometimes signs only the `date` header when calling a service run by another company.\n";
  return files;
}
