import type { Session } from "../server.ts";
import type { Board, Stage, Ticket } from "../types.ts";
import { markup, closeDialog, submit } from "./html.ts";

const cancel = markup`<button class="button secondary" type="button" data-close>Cancel</button>`;
export function renameDialog(b: Board) {
  return markup`<dialog id="rename-${b.id}" class="dialog rename-dialog" aria-label="Rename board">
    <div class="dialog-heading"><h2>Rename board</h2>${closeDialog}</div>
    <form class="board-form" method="post" data-mutation="board-rename" data-operation="board-save" data-key="${b.id}" data-board="${b.id}" data-expected="${b.revision}">
      <div class="dialog-body"><label>New name <input name="name" value="${b.name}" required autofocus></label></div>
      <div class="dialog-footer">${cancel} ${submit("Save name")}</div></form>
  </dialog>`;
}

export function ticketDialog(b: Board, t?: Ticket) {
  // HTML consumes one newline after a textarea start tag. Include it so edits preserve leading blank lines.
  const action = t ? "edit" : "create";
  const title = t ? "Edit ticket" : "New ticket";
  return markup`<dialog id="${action}-ticket" class="dialog editor-dialog" aria-label="${title}">
    <div class="dialog-heading"><h2>${title}</h2>${closeDialog}</div>
    <form class="ticket-editor" method="post" data-mutation="${action}" data-key="${t?.id ?? b.id}" data-board="${b.id}" data-ticket="${t?.id}" data-expected="${t?.revision}" data-files="${JSON.stringify(t?.files ?? [])}">
      <div class="dialog-body">
        <p class="small muted">${t ? "Earlier text and files remain in history." : "Human-created tickets skip model verification."}</p>
        <label>Title <input name="title" value="${t?.title}" required></label>
        <label><span id="${action}-stage-label">Stage</span><select aria-labelledby="${action}-stage-label" name="stage" required>${b.stages.map((s) => markup`<option value="${s.name}" ${s.name === t?.stage ? "selected" : ""}>${s.name}${s.final && " · final"}</option>`)}</select></label>
        <label><span id="${action}-assignment">Assignment</span><textarea aria-labelledby="${action}-assignment" name="assignment" rows="12" required>
${t?.assignment}</textarea></label>
        <button class="text-button" type="button" data-preview>Preview Markdown</button><div class="editor-preview markdown" hidden></div>
        <label>Dependencies <textarea name="dependencies" rows="3" placeholder="One ticket ID per line">
${t?.dependencies?.join("\n")}</textarea><small>Work waits until every dependency closes.</small></label>
        ${t?.files?.length ? markup`<fieldset class="existing-files"><legend>Current files</legend>${t.files.map((f) => markup`<label><input type="checkbox" name="remove_file" value="${f.name}"><span>Remove ${f.name}</span></label>`)}</fieldset>` : null}
        <label>Add files <input name="uploads" type="file" multiple></label><div class="upload-list" aria-live="polite"></div>
        <p class="small muted">Moving to a final stage closes this ticket permanently.</p>
      </div>
      <div class="dialog-footer">${cancel} ${submit(t ? "Save changes" : "Create ticket")}</div>
    </form>
  </dialog>`;
}

function stageEditor(s: Stage) {
  return markup`<details class="stage-editor"><summary>${s.name || "New stage"}</summary>
    <label>Stage name <input data-field="name" value="${s.name}" required></label>
    <label>Work instructions <textarea data-field="prompt" rows="6">
${s.prompt}</textarea></label>
    <label>Verifier instructions (optional) <textarea data-field="verifier" rows="4">
${s.verifier}</textarea></label>
    <label class="toggle-field"><input type="checkbox" data-field="final" ${s.final ? "checked" : ""}>Final stage · tickets close here</label>
    <label class="toggle-field"><input type="checkbox" data-field="confidential" ${s.confidential ? "checked" : ""}>Confidential stage</label>
    <div class="stage-actions"><button type="button" class="button secondary" data-stage-action="up">Move up</button><button type="button" class="button secondary" data-stage-action="down">Move down</button><button type="button" class="button danger" data-stage-action="remove">Remove stage</button></div>
  </details>`;
}
export function settings(session: Session, b: Board) {
  return markup`<div class="page-heading"><div><h1>${b.id ? b.name + " settings" : "New board"}</h1>
    <p>Active attempts keep the instructions they started with.</p></div></div>
    <form class="panel board-form board-manager" method="post" data-mutation="board-save" data-key="${b.id ?? "new"}" data-board="${b.id}" data-expected="${b.revision}">
      <h2>Board definition</h2><label>Board name <input name="name" required value="${b.name}"></label>
      <label>Shared instructions <textarea name="prompt" rows="7">
${b.prompt}</textarea></label>
      <h3>Stages</h3><p>Move open tickets before removing a stage. Closed tickets remain accessible through their links.</p>
      <div data-stages>${b.stages.map(stageEditor)}</div>
      <template id="blank-stage">${stageEditor({ name: "" })}</template>
      <button class="button secondary" type="button" data-stage-action="add">+ Add stage</button>
      <div class="board-form-footer">${submit(b.id ? "Save board changes" : "Create board")}</div>
    </form>
    ${
      b.id &&
      !session.employee &&
      markup`<section class="panel board-manager"><h2>Save as template</h2><p>The template copies stage definitions and shared instructions, including project-specific text in prompts.</p>
      <form class="board-form template-form" method="post" data-mutation="template-save" data-key="${b.id}" data-board="${b.id}" data-expected="${b.revision}">
        <label>Template name <input name="template" required></label>${submit("Save template", "secondary")}
      </form></section>`
    }
    ${
      b.id &&
      (!session.employee || session.role === "owner") &&
      markup`<section class="panel board-manager"><h2>Delete this board</h2><p>Deletion permanently removes these tickets and their history. Finish or stop active claims first.</p><code>${b.id}</code>
      <form class="board-form template-form" method="post" data-mutation="board-delete" data-key="${b.id}" data-board="${b.id}" data-expected="${b.revision}" data-board-name="${b.name}">
        <label>Type <strong>${b.name}</strong> to confirm <input name="name" required autocomplete="off"></label>${submit("Delete board", "danger")}
      </form></section>`
    }
  `;
}
