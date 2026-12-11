(() => {
  const dialog = document.getElementById("result-notification");
  if (!dialog) return;

  if (typeof dialog.showModal === "function") {
    dialog.close();
    dialog.showModal();
  }

  const button = dialog.querySelector("#copy-result");
  const status = dialog.querySelector("#copy-status");

  function copyWithSelection(text) {
    const field = document.createElement("textarea");
    field.value = text;
    field.readOnly = true;
    field.className = "clipboard-fallback";
    dialog.appendChild(field);
    try {
      field.focus();
      field.select();
      if (!document.execCommand("copy")) throw new Error("Copy unavailable");
    } finally {
      field.remove();
      button.focus();
    }
  }

  button.addEventListener("click", async () => {
    try {
      const text = JSON.parse(dialog.dataset.result);
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        copyWithSelection(text);
      }
      button.textContent = "Copied";
      status.textContent = "Result copied to clipboard.";
    } catch {
      status.textContent = "Select the result and press Ctrl+C or Command+C to copy.";
    }
  });
})();
