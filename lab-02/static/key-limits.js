(() => {
  document.querySelectorAll("input[data-text-key]").forEach((key) => {
    const text = key.form.querySelector("textarea");
    const hint = document.getElementById(key.getAttribute("aria-describedby"));

    function updateLimits() {
      const length = Array.from(text.value.replace(/\r?\n/g, "\r\n")).length;
      key.max = String(Math.max(2, length - 1));
      key.setCustomValidity(length < 3 ? "Enter at least 3 characters before choosing the key." : "");
      hint.textContent = length < 3 ? "Enter 3+ characters" : `2 to ${length - 1}`;
    }

    text.addEventListener("input", updateLimits);
    updateLimits();
  });
})();
