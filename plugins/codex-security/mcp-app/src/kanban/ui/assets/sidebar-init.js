(() => {
  let saved;
  try {
    saved = localStorage.getItem("kanban:sidebar");
  } catch {
    /* Storage is optional. */
  }
  document.documentElement.dataset.sidebar =
    saved === "open" || saved === "closed" ? saved : "auto";
})();
