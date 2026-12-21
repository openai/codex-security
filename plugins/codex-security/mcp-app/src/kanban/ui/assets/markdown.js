(function (global) {
  "use strict";

  const hydrated = new WeakSet();
  let parser;

  function escapeHTML(value) {
    return String(value).replace(
      /[&<>"']/g,
      (character) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[character],
    );
  }

  function fallback(text) {
    return `<pre class="markdown-fallback">${escapeHTML(text)}</pre>`;
  }

  function math(text, displayMode) {
    try {
      return global.katex.renderToString(text, {
        output: "mathml",
        displayMode,
        throwOnError: false,
        trust: false,
        strict: "error",
        maxSize: 20,
        maxExpand: 1000,
      });
    } catch (_) {
      return `<code class="math-error">${escapeHTML(text)}</code>`;
    }
  }

  function markdownParser() {
    if (parser) return parser;
    parser = new global.marked.Marked({
      gfm: true,
      breaks: false,
      async: false,
      renderer: {
        // Raw HTML is displayed as text. Only KaTeX may supply inline styles.
        html({ text }) {
          return escapeHTML(text);
        },
        text(token) {
          return token.escaped ? escapeHTML(token.text) : false;
        },
        image({ href, title, text }) {
          return `<img data-markdown-src="${escapeHTML(href)}" alt="${escapeHTML(text)}"${title ? ` title="${escapeHTML(title)}"` : ""}>`;
        },
        link({ href, title, tokens }) {
          return `<a data-markdown-href="${escapeHTML(href)}"${title ? ` title="${escapeHTML(title)}"` : ""}>${this.parser.parseInline(tokens)}</a>`;
        },
      },
      extensions: [
        {
          name: "kanbanBlockMath",
          level: "block",
          start(source) {
            const match = /(?:^|\n) {0,3}\$\$/.exec(source);
            return match
              ? match.index + (match[0].startsWith("\n") ? 1 : 0)
              : undefined;
          },
          tokenizer(source) {
            const match =
              /^ {0,3}\$\$[ \t]*\n?([\s\S]+?)\n?\$\$[ \t]*(?:\n|$)/.exec(
                source,
              );
            if (match)
              return { type: "kanbanBlockMath", raw: match[0], text: match[1] };
          },
          renderer(token) {
            return `<div class="math-block">${math(token.text, true)}</div>`;
          },
        },
        {
          name: "kanbanInlineMath",
          level: "inline",
          start(source) {
            const at = source.indexOf("$");
            return at < 0 ? undefined : at;
          },
          tokenizer(source) {
            const match =
              /^\$(?![\s$])((?:\\.|[^\\\n$])+?)(?<!\s)\$(?!\$)/.exec(source);
            if (match)
              return {
                type: "kanbanInlineMath",
                raw: match[0],
                text: match[1],
              };
          },
          renderer(token) {
            return math(token.text, false);
          },
        },
      ],
    });
    return parser;
  }

  function filePath(value) {
    if (
      typeof value !== "string" ||
      !value ||
      value.startsWith("/") ||
      /[\\\u0000-\u001f\u007f]/.test(value)
    )
      return null;
    const parts = [];
    for (const part of value.split("/")) {
      if (!part || part === "..") return null;
      if (part !== ".") parts.push(part);
    }
    return parts.length ? parts.join("/") : null;
  }

  function fileIndex(files) {
    const index = new Map();
    if (!Array.isArray(files)) return index;
    for (const file of files) {
      const path = filePath(file && file.name);
      const digest = file && file.digest;
      if (
        !path ||
        typeof digest !== "string" ||
        !digest ||
        digest === "." ||
        digest === ".." ||
        /[\u0000-\u001f\u007f]/.test(digest)
      )
        continue;
      try {
        const reference = {
          name: file.name,
          digest,
          url: `${global.document.body?.dataset.filePrefix || ""}/files/${encodeURIComponent(digest)}/${encodeURIComponent(file.name)}`,
        };
        index.set(path, index.has(path) ? null : reference);
      } catch (_) {
        // Invalid Unicode cannot form a URL path segment.
      }
    }
    return index;
  }

  function resolveFile(value, index, documentPath) {
    if (typeof value !== "string") return null;
    const source = value.trim();
    if (
      !source ||
      /^(?:[a-z][a-z0-9+.-]*:|[\\/#?])/i.test(source) ||
      /[\\\u0000-\u001f\u007f]/.test(source)
    )
      return null;
    const document = documentPath ? filePath(documentPath) : "";
    if (document === null) return null;
    const parts = document ? document.split("/").slice(0, -1) : [];
    const path = source.split(/[?#]/, 1)[0];
    for (const encoded of path.split("/")) {
      if (!encoded) return null;
      let part;
      try {
        part = decodeURIComponent(encoded);
      } catch (_) {
        return null;
      }
      if (!part || /[\\/\u0000-\u001f\u007f]/.test(part)) return null;
      if (part === "." || part === "..") {
        if (part !== encoded) return null;
        if (part === "..") {
          if (!parts.length) return null;
          parts.pop();
        }
      } else {
        parts.push(part);
      }
    }
    return index.get(parts.join("/")) || null;
  }

  function safeLink(value) {
    if (typeof value !== "string") return null;
    const source = value.trim();
    if (!source || /[\\\u0000-\u001f\u007f]/.test(source)) return null;
    if (source.startsWith("#")) {
      // Match browser navigation for lone UTF-16 surrogates.
      const name = source.slice(1).replace(/\p{Surrogate}/gu, "\uFFFD");
      // Leave existing percent escapes and passage markers (:~:text=) intact.
      const fragment = encodeURI(name).replaceAll("%25", "%");
      return { url: "#" + fragment, external: false };
    }
    if (!/^(?:https?:\/\/|mailto:)/i.test(source)) return null;
    try {
      const url = new URL(source);
      if (
        (url.protocol === "http:" || url.protocol === "https:") &&
        url.hostname
      )
        return { url: url.href, external: true };
      if (url.protocol === "mailto:") return { url: url.href, external: false };
    } catch (_) {
      /* Invalid URLs remain plain text. */
    }
    return null;
  }

  function render(text, files = [], documentPath = "") {
    const source = text == null ? "" : String(text);
    if (
      !global.marked ||
      !global.marked.Marked ||
      !global.DOMPurify ||
      !global.DOMPurify.isSupported ||
      !global.katex
    )
      return fallback(source);
    try {
      const template = global.document.createElement("template");
      template.innerHTML = markdownParser().parse(source, { async: false });
      // Template contents are inert while the sanitizer and URL policy run.
      global.DOMPurify.sanitize(template, {
        IN_PLACE: true,
        RETURN_TRUSTED_TYPE: false,
        ALLOW_DATA_ATTR: false,
        ADD_ATTR: ["data-markdown-src", "data-markdown-href"],
        // Drop KaTeX's alternate TeX source along with its excluded annotation
        // element; otherwise the sanitizer leaves it as extra visible text.
        ADD_FORBID_CONTENTS: ["annotation"],
        FORBID_TAGS: [
          "script",
          "style",
          "iframe",
          "object",
          "embed",
          "form",
          "link",
          "meta",
          "base",
          "noscript",
          "video",
          "audio",
          "source",
          "track",
          "picture",
          "image",
          "use",
          "foreignobject",
          "animate",
          "animatemotion",
          "animatetransform",
          "set",
        ],
        FORBID_ATTR: [
          "src",
          "srcset",
          "href",
          "xlink:href",
          "srcdoc",
          "poster",
          "background",
          "action",
          "formaction",
        ],
      });
      for (const nested of template.content.querySelectorAll("template"))
        nested.remove();
      const index = fileIndex(files);
      for (const image of template.content.querySelectorAll("img")) {
        const reference = resolveFile(
          image.getAttribute("data-markdown-src"),
          index,
          documentPath,
        );
        image.removeAttribute("data-markdown-src");
        if (!reference) {
          const replacement = global.document.createElement("span");
          replacement.className = "markdown-image-unavailable";
          replacement.setAttribute("role", "img");
          replacement.setAttribute(
            "aria-label",
            image.alt || "Image unavailable",
          );
          replacement.textContent = image.alt
            ? `[Image: ${image.alt}]`
            : "[Image unavailable]";
          image.replaceWith(replacement);
          continue;
        }
        image.setAttribute("src", reference.url);
        image.setAttribute("loading", "lazy");
        image.setAttribute("decoding", "async");
        image.setAttribute("referrerpolicy", "no-referrer");
      }
      for (const link of template.content.querySelectorAll("a")) {
        const value = link.getAttribute("data-markdown-href");
        link.removeAttribute("data-markdown-href");
        const reference = resolveFile(value, index, documentPath);
        if (reference) {
          link.setAttribute("href", reference.url);
          link.setAttribute("data-file-name", reference.name);
          link.setAttribute("data-file-digest", reference.digest);
          continue;
        }
        const target = safeLink(value);
        if (target) {
          link.setAttribute("href", target.url);
          if (target.external) {
            link.setAttribute("target", "_blank");
            link.setAttribute("rel", "noopener noreferrer");
          }
        } else {
          const replacement = global.document.createElement("span");
          replacement.className = "markdown-link-unavailable";
          replacement.append(...link.childNodes);
          link.replaceWith(replacement);
        }
      }
      return template.innerHTML;
    } catch (_) {
      return fallback(source);
    }
  }

  function hydrate(root = global.document) {
    if (!root || !root.querySelectorAll) return 0;
    const elements = [];
    if (root.matches && root.matches("[data-markdown]")) elements.push(root);
    elements.push(...root.querySelectorAll("[data-markdown]"));
    let count = 0;
    for (const element of elements) {
      if (hydrated.has(element)) continue;
      let files = [];
      try {
        files = JSON.parse(element.getAttribute("data-files") || "[]");
      } catch (_) {
        /* Missing file references are harmless. */
      }
      const attribute = element.getAttribute("data-markdown");
      element.innerHTML = render(
        attribute || element.textContent,
        files,
        element.getAttribute("data-document-path") || "",
      );
      hydrated.add(element);
      count++;
    }
    return count;
  }

  global.KanbanMarkdown = Object.freeze({ render, hydrate });
})(window);
