import { extname } from "node:path";
import type { File } from "../types.ts";
import { markup } from "./html.ts";
export function fileMedia(name: string) {
  const ext = extname(name).toLowerCase().slice(1);
  if (["png", "gif", "jpg", "jpeg", "webp"].includes(ext))
    return "image/" + (ext === "jpg" ? "jpeg" : ext);
  if (
    [
      "md",
      "json",
      "txt",
      "log",
      "yaml",
      "yml",
      "csv",
      "patch",
      "diff",
      "go",
      "py",
      "rs",
      "c",
      "h",
      "cpp",
      "toml",
      "sh",
      "tex",
    ].includes(ext)
  )
    return "text/plain; charset=utf-8";
}
export const markdown = (text = "", files: File[] = []) =>
  markup`<div class="markdown" data-markdown="${text}" data-files="${JSON.stringify(files)}"><pre>${text}</pre></div>`;
export function fileList(prefix: string, files?: File[]) {
  if (!files?.length)
    return markup`<p class="muted small">No files attached.</p>`;
  return markup`<ul class="file-list">${files.map((f) => {
    const href =
      prefix +
      "/files/" +
      encodeURIComponent(f.digest) +
      "/" +
      encodeURIComponent(f.name);
    return markup`<li><div class="file-name"><span>${f.name}<small title="${f.digest}">SHA-256 ${f.digest.slice(0, 8)}</small></span></div>
    <div class="file-actions">${fileMedia(f.name) && markup`<a href="${href}" target="_blank" rel="noopener">View</a>`}<a href="${href}?download=1" download="${f.name}">Download</a></div></li>`;
  })}</ul>`;
}
