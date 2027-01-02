(() => {
  "use strict";

  const memory = new Map();
  const storage = {
    get(key) {
      try {
        return sessionStorage.getItem(key) || memory.get(key);
      } catch {
        return memory.get(key);
      }
    },
    set(key, value) {
      memory.set(key, value);
      try {
        sessionStorage.setItem(key, value);
      } catch {
        /* Memory keeps retries safe for this page. */
      }
    },
    remove(key) {
      memory.delete(key);
      try {
        sessionStorage.removeItem(key);
      } catch {
        /* Nothing else to clear. */
      }
    },
  };
  const pendingKey = (form) =>
    `kanban:pending:${form.dataset.mutation}:${form.dataset.key}`;

  function setupColumnPaging() {
    const board = document.querySelector(".kanban-board");
    if (!board) return;
    let shown = new URL(location.href);
    let pending;

    async function pageTo(url, push) {
      pending?.abort();
      const request = new AbortController();
      pending = request;
      try {
        const response = await fetch(url, {
          signal: request.signal,
          redirect: "error",
        });
        if (!response.ok) throw new Error("Board unavailable");
        const doc = new DOMParser().parseFromString(
          await response.text(),
          "text/html",
        );
        if (request.signal.aborted) return;
        const columns = [...board.querySelectorAll(".kanban-column")];
        const incoming = [
          ...doc.querySelectorAll(".kanban-board .kanban-column"),
        ];
        // A board definition or stage filter can change while a page is open.
        if (
          incoming.length !== columns.length ||
          columns.some((c, i) => c.dataset.stage !== incoming[i].dataset.stage)
        ) {
          throw new Error("Board layout changed");
        }
        for (const [i, column] of columns.entries()) {
          const key = "offset_" + column.dataset.stage;
          if (url.searchParams.get(key) !== shown.searchParams.get(key)) {
            const focused = column.querySelector(".column-pagination a:focus");
            column.replaceChildren(...incoming[i].childNodes);
            const forward =
              Number(url.searchParams.get(key)) >
              Number(shown.searchParams.get(key));
            column
              .querySelector(".ticket-list")
              .classList.add(forward ? "page-forward" : "page-backward");
            if (focused) {
              const links = [
                ...column.querySelectorAll(".column-pagination a"),
              ];
              (
                links.find((a) => a.textContent === focused.textContent) ||
                links[0] ||
                column.querySelector(".stage-title")
              )?.focus({ preventScroll: true });
            }
          } else {
            // Keep other columns' DOM and scroll positions. Their native links
            // must still include the newly selected page when opened in a tab.
            for (const link of column.querySelectorAll(
              ".column-pagination a",
            )) {
              const next = new URL(url);
              next.searchParams.set(
                key,
                new URL(link.href).searchParams.get(key),
              );
              link.href = next.href;
            }
          }
        }
        if (push) history.pushState(null, "", url);
        shown = url;
      } catch (err) {
        if (!request.signal.aborted) {
          if (push) location.assign(url);
          else location.reload();
        }
      }
    }

    board.addEventListener("click", (event) => {
      const link = event.target.closest(".column-pagination a");
      if (
        !link ||
        event.defaultPrevented ||
        event.button ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      )
        return;
      event.preventDefault();
      void pageTo(new URL(link.href), true);
    });
    window.addEventListener("popstate", () => {
      void pageTo(new URL(location.href), false);
    });
  }

  function requestID() {
    const bytes = new Uint8Array(16);
    if (globalThis.crypto?.getRandomValues) crypto.getRandomValues(bytes);
    else
      for (let i = 0; i < bytes.length; i++)
        bytes[i] = Math.floor(Math.random() * 256);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function setStatus(form, text, kind = "") {
    const status = form.querySelector(".form-status");
    if (!status) return;
    status.textContent = text;
    status.className = `form-status ${kind}`;
  }

  const progressLabel = (form) =>
    form.dataset.mutation === "board-delete" ? "Deleting…" : "Saving…";

  function lock(form, mode) {
    const submit = form.querySelector('[type="submit"]');
    if (submit && !submit.dataset.label)
      submit.dataset.label = submit.textContent;
    for (const element of form.elements) {
      if (element.matches("[data-close]")) continue;
      element.disabled = mode !== "open";
    }
    if (submit) {
      submit.disabled = mode === "busy";
      submit.textContent =
        mode === "retry"
          ? "Retry request"
          : mode === "busy"
            ? progressLabel(form)
            : submit.dataset.label;
    }
    form.dataset.state = mode;
  }

  function errorMessage(value, fallback, form) {
    const error = value?.error || value || {};
    let text = typeof error === "string" ? error : error.message || fallback;
    if (error.revision) {
      text += ` Current revision: ${error.revision}.`;
      if (Number(form?.dataset.expected) !== error.revision) {
        if (form?.dataset.mutation === "board-rename")
          return (
            text +
            " Reload this page to see the current board name before renaming it."
          );
        text +=
          form?.dataset.mutation === "board-delete"
            ? " Reload settings and review the board before deleting it."
            : " Your edits are still here. Open this page in a new tab to compare revisions before reapplying them.";
      }
    }
    return text;
  }

  async function digest(bytes) {
    let result;
    if (globalThis.crypto?.subtle)
      result = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    else {
      const { sha256 } = await import("/assets/vendor/noble/sha2.js");
      result = sha256(bytes);
    }
    return Array.from(result, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function existingFiles(form) {
    let files = [];
    try {
      files = JSON.parse(form.dataset.files || "[]") || [];
    } catch {
      /* The server renders valid JSON. */
    }
    const removed = new Set(
      Array.from(
        form.querySelectorAll('[name="remove_file"]:checked'),
        (input) => input.value,
      ),
    );
    return files.filter((file) => !removed.has(file.name));
  }

  async function uploadFiles(form) {
    const files = existingFiles(form);
    const names = new Set(files.map((file) => file.name));
    const uploads = Array.from(form.elements.uploads?.files || []);
    for (const file of uploads) {
      const name = file.webkitRelativePath || file.name;
      if (names.has(name))
        throw new Error(
          `A file named “${name}” is already attached. Remove the old reference or choose a different name.`,
        );
      names.add(name);
    }
    for (let index = 0; index < uploads.length; index++) {
      const file = uploads[index];
      const name = file.webkitRelativePath || file.name;
      setStatus(
        form,
        `Storing file ${index + 1} of ${uploads.length}: ${name}`,
      );
      const bytes = new Uint8Array(await file.arrayBuffer());
      const hash = await digest(bytes);
      const response = await fetch(`/files/${hash}`, {
        method: "PUT",
        credentials: "same-origin",
        headers: { "Content-Type": "application/octet-stream" },
        body: bytes,
      });
      if (!response.ok) {
        let value;
        try {
          value = await response.json();
        } catch {
          value = {};
        }
        throw new Error(
          errorMessage(value, `Could not store ${name} (${response.status}).`),
        );
      }
      files.push({ name, digest: hash });
    }
    return files;
  }

  async function requestFor(form) {
    const operation = form.dataset.mutation;
    const request = { board_id: form.dataset.board, request_id: requestID() };
    if (form.dataset.ticket) request.ticket_id = form.dataset.ticket;
    if (form.dataset.expected) request.expected = Number(form.dataset.expected);
    if (form.dataset.claim) request.claim_id = form.dataset.claim;
    if (operation === "board-create" || operation === "template-save") {
      if (
        operation === "template-save" &&
        document.querySelector('[data-mutation="board-save"][data-dirty]')
      ) {
        throw new Error("Save your board changes before saving a template.");
      }
      request.template = form.elements.template.value.trim();
      if (operation === "board-create")
        request.name = form.elements.name.value.trim();
    } else if (operation === "board-rename") {
      if (document.querySelector('[data-mutation="board-save"][data-dirty]'))
        throw new Error("Save your board changes before renaming a board.");
      request.name = form.elements.name.value.trim();
      if (!request.name) throw new Error("Enter a board name.");
    } else if (operation === "board-delete") {
      request.name = form.elements.name.value;
      if (request.name !== form.dataset.boardName)
        throw new Error(
          "Type the board name exactly as shown to confirm deletion.",
        );
    } else if (operation === "board-save") {
      const stages = Array.from(
        form.querySelector("[data-stages]").children,
        (row) => {
          const field = (name) => row.querySelector(`[data-field="${name}"]`);
          return {
            name: field("name").value,
            prompt: field("prompt").value,
            verifier: field("verifier").value,
            final: field("final").checked,
            confidential: field("confidential").checked,
          };
        },
      );
      request.board = {
        name: form.elements.name.value,
        prompt: form.elements.prompt.value,
        stages,
      };
    } else if (operation === "create" || operation === "edit") {
      const dependencies = form.elements.dependencies.value
        .split(/\r?\n/)
        .map((value) => value.trim())
        .filter(Boolean);
      if (new Set(dependencies).size !== dependencies.length)
        throw new Error("Each dependency should appear only once.");
      request.ticket = {
        title: form.elements.title.value.trim(),
        assignment: form.elements.assignment.value,
        stage: form.elements.stage.value,
        files: await uploadFiles(form),
        dependencies,
      };
    }
    return request;
  }

  async function mutate(form) {
    if (form.dataset.state === "busy") return;
    const key = pendingKey(form);
    let raw = storage.get(key);
    lock(form, "busy");
    try {
      if (!raw) {
        raw = JSON.stringify(await requestFor(form));
        storage.set(key, raw);
      }
    } catch (error) {
      lock(form, "open");
      setStatus(
        form,
        error.message || "The files could not be prepared.",
        "error",
      );
      return;
    }
    setStatus(form, progressLabel(form));
    let response;
    let result;
    try {
      response = await fetch(
        `/api/${form.dataset.operation || form.dataset.mutation}`,
        {
          method: "POST",
          credentials: "same-origin",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: raw,
        },
      );
      result = await response.json();
    } catch {
      lock(form, "retry");
      setStatus(
        form,
        "The server response was interrupted. Retry this saved request to learn its outcome.",
        "pending",
      );
      return;
    }
    if (
      response.headers.get("Kanban-Outcome") !== "final" ||
      response.status >= 500
    ) {
      lock(form, "retry");
      setStatus(
        form,
        `${errorMessage(result, "The server could not confirm this request.")} Retry the same request to resolve its outcome.`,
        "pending",
      );
      return;
    }
    storage.remove(key);
    if (!response.ok) {
      lock(form, "open");
      setStatus(
        form,
        errorMessage(result, `Request failed (${response.status}).`, form),
        "error",
      );
      return;
    }
    const messages = {
      "board-create": "Board created.",
      "board-rename": "Board renamed.",
      "board-save": "Board saved.",
      "board-delete": "Board deleted.",
      "template-save": "Template saved. You can now create boards from it.",
      create: "Ticket created.",
      edit: "Changes saved as a new revision.",
      resume: "Ticket resumed.",
      stop: "The attempt was stopped. The ticket now needs attention.",
    };
    storage.set("kanban:flash", messages[form.dataset.mutation] || "Saved.");
    if (form.dataset.mutation === "board-rename") {
      location.reload();
      return;
    }
    if (
      form.dataset.mutation === "template-save" ||
      form.dataset.mutation === "board-delete"
    ) {
      location.assign("/boards");
      return;
    }
    if (
      form.dataset.mutation === "board-create" ||
      form.dataset.mutation === "board-save"
    ) {
      const settings =
        form.dataset.mutation === "board-save" && form.dataset.board
          ? "/settings"
          : "";
      location.assign(`/boards/${encodeURIComponent(result.id)}${settings}`);
      return;
    }
    const ticket = result.ticket || result;
    const id = ticket.id || form.dataset.ticket;
    const destination = id
      ? `/boards/${encodeURIComponent(form.dataset.board)}/tickets/${encodeURIComponent(id)}`
      : location.pathname;
    location.assign(destination);
  }

  function setupBoardEditor() {
    const form = document.querySelector('[data-mutation="board-save"]');
    if (!form) return;
    const stages = form.querySelector("[data-stages]");
    form.addEventListener("input", (event) => {
      form.dataset.dirty = "true";
      if (event.target.dataset.field === "name") {
        event.target
          .closest(".stage-editor")
          .querySelector("summary").textContent =
          event.target.value.trim() || "New stage";
      }
    });
    form.addEventListener("click", (event) => {
      const button = event.target.closest("[data-stage-action]");
      if (!button) return;
      const row = button.closest(".stage-editor");
      switch (button.dataset.stageAction) {
        case "add": {
          const stage = document
            .getElementById("blank-stage")
            .content.firstElementChild.cloneNode(true);
          stages.append(stage);
          stage.open = true;
          stage.querySelector("input").focus();
          break;
        }
        case "up":
          if (!row.previousElementSibling) return;
          row.previousElementSibling.before(row);
          break;
        case "down":
          if (!row.nextElementSibling) return;
          row.nextElementSibling.after(row);
          break;
        case "remove":
          row.remove();
          break;
        default:
          return;
      }
      form.dataset.dirty = "true";
    });
  }

  function setupForms() {
    for (const form of document.querySelectorAll("form[data-mutation]")) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        void mutate(form);
      });
      if (storage.get(pendingKey(form))) {
        lock(form, "retry");
        setStatus(
          form,
          "A previous request has no confirmed response. Retry it to resolve the outcome.",
          "pending",
        );
      }
      const uploads = form.elements.uploads;
      if (uploads)
        uploads.addEventListener("change", () => {
          const list = form.querySelector(".upload-list");
          list.replaceChildren(
            ...Array.from(uploads.files, (file) => {
              const row = document.createElement("div");
              row.textContent = `${file.name} · ${formatSize(file.size)}`;
              return row;
            }),
          );
        });
    }
  }

  function formatSize(size) {
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
    return `${(size / 1024 / 1024).toFixed(1)} MiB`;
  }

  function setupSidebar() {
    const root = document.documentElement;
    const button = document.querySelector(".sidebar-toggle");
    const sidebar = document.querySelector(".sidebar");
    if (!button || !sidebar) return;
    sidebar.id = button.getAttribute("aria-controls");
    const syncButton = () => {
      const expanded = getComputedStyle(sidebar).display !== "none";
      button.setAttribute("aria-expanded", String(expanded));
      button.title = expanded ? "Hide sidebar" : "Show sidebar";
      button.setAttribute("aria-label", button.title);
    };
    button.addEventListener("click", () => {
      const value =
        button.getAttribute("aria-expanded") === "true" ? "closed" : "open";
      root.dataset.sidebar = value;
      try {
        localStorage.setItem("kanban:sidebar", value);
      } catch {
        /* Keep the choice on this page. */
      }
      syncButton();
    });
    matchMedia("(max-width: 900px)").addEventListener("change", syncButton);
    syncButton();
    button.hidden = false;
  }

  function updateElapsed() {
    for (const element of document.querySelectorAll("[data-started]")) {
      const started = Date.parse(element.dataset.started);
      if (!Number.isFinite(started)) continue;
      const minutes = Math.max(0, Math.floor((Date.now() - started) / 60000));
      element.textContent =
        minutes < 1
          ? "<1m"
          : minutes < 60
            ? `${minutes}m`
            : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
    }
  }

  // Tabs are server-rendered links. Upgrade bookmarks from the old hash-only UI
  // while preserving any revision and page offset in the query.
  function openLegacyTab() {
    const name = location.hash.slice(1);
    const tab = [...document.querySelectorAll("[data-tab]")].find(
      (link) => link.dataset.tab === name,
    );
    if (!tab || tab.hasAttribute("aria-current")) return;
    const url = new URL(location.href);
    if (name === "overview") url.searchParams.delete("tab");
    else url.searchParams.set("tab", name);
    url.hash = "";
    location.replace(url);
  }

  function setupActivity() {
    for (const item of document.querySelectorAll(".activity-item")) {
      const source = item.querySelector("[data-event-source]");
      const copy = item.querySelector("[data-copy]");
      const status = item.querySelector('[role="status"]');
      let pending = false;
      item.addEventListener("toggle", () => void loadEvent());
      async function loadEvent() {
        if (!item.open || pending || !copy.hidden) return;
        pending = true;
        status.textContent = "Loading event…";
        try {
          const response = await fetch(source.href, { redirect: "error" });
          if (
            !response.ok ||
            response.headers.get("Content-Type")?.split(";")[0] !== "text/plain"
          )
            throw new Error();
          const text = await response.text();
          const verifier =
            item.dataset.kind === "verifier" && window.KanbanMarkdown;
          const output = document.createElement(verifier ? "div" : "pre");
          if (verifier) {
            output.className = "markdown";
            output.innerHTML = window.KanbanMarkdown.render(text);
          } else {
            output.className = "log-text";
            output.textContent = text;
          }
          status.after(output);
          status.textContent = "";
          copy.hidden = false;
          copy.addEventListener("click", () => void copyText(copy, text));
        } catch {
          status.textContent =
            "Could not load this event. Reopen to retry, or open the original text.";
        } finally {
          pending = false;
        }
      }
    }
  }

  async function copyText(button, text) {
    try {
      if (navigator.clipboard) await navigator.clipboard.writeText(text);
      else {
        const input = document.createElement("textarea");
        input.value = text;
        input.className = "sr-only";
        document.body.append(input);
        input.select();
        if (!document.execCommand("copy")) throw new Error("Copy unavailable");
        input.remove();
      }
      button.textContent = "Copied";
      setTimeout(() => {
        button.textContent = "Copy text";
      }, 1500);
    } catch {
      button.textContent = "Select text to copy";
    }
  }

  document.addEventListener("click", (event) => {
    const open = event.target.closest("[data-open]");
    if (open) {
      document.getElementById(open.dataset.open)?.showModal();
      return;
    }
    const close = event.target.closest("[data-close]");
    if (close) {
      close.closest("dialog")?.close();
      return;
    }
    const refresh = event.target.closest("[data-refresh]");
    if (refresh) {
      location.reload();
      return;
    }
    const preview = event.target.closest("[data-preview]");
    if (preview) {
      const form = preview.closest("form");
      const target = form.querySelector(".editor-preview");
      if (target.hidden) {
        target.innerHTML = window.KanbanMarkdown.render(
          form.elements.assignment.value,
          existingFiles(form),
        );
        target.hidden = false;
        preview.textContent = "Hide preview";
      } else {
        target.hidden = true;
        preview.textContent = "Preview Markdown";
      }
    }
  });
  document
    .querySelector("[data-activity-filter]")
    ?.addEventListener("change", (event) => {
      for (const item of document.querySelectorAll(".activity-item"))
        item.hidden =
          event.target.value !== "all" &&
          item.dataset.kind !== event.target.value;
    });
  window.addEventListener("hashchange", openLegacyTab);
  // Refresh only the monitor. Board and ticket views keep their existing behavior.
  const live = document.getElementById("run-live");
  if (live) {
    let pending = false;
    setInterval(async () => {
      const snapshot = document.getElementById("run-snapshot");
      if (
        pending ||
        !live.checked ||
        document.hidden ||
        snapshot.querySelector(":focus-visible")
      )
        return;
      const warning = document.getElementById("run-refresh-error");
      pending = true;
      try {
        const reply = await fetch(location.href, {
          credentials: "same-origin",
          cache: "no-store",
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        });
        if (!reply.ok) throw new Error();
        const doc = new DOMParser().parseFromString(
          await reply.text(),
          "text/html",
        );
        const next = doc.getElementById("run-snapshot");
        if (!next) throw new Error();
        if (live.checked && !snapshot.querySelector(":focus-visible"))
          snapshot.replaceWith(next);
        warning.hidden = true;
      } catch {
        warning.hidden = false;
      } finally {
        pending = false;
      }
    }, 15000);
  }
  setupSidebar();
  window.KanbanMarkdown?.hydrate(document);
  setupColumnPaging();
  setupForms();
  setupBoardEditor();
  setupActivity();
  openLegacyTab();
  updateElapsed();
  setInterval(updateElapsed, 15000);
  const flash = storage.get("kanban:flash");
  if (flash) {
    const target = document.getElementById("flash");
    target.textContent = flash;
    target.hidden = false;
    storage.remove("kanban:flash");
  }
})();
