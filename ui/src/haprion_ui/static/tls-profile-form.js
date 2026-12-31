(() => {
  // A group the chosen versions do not use stays in place, greyed and
  // disabled, and keeps its ticks; so do the curves under Node default
  // (B572, B580). Disabled boxes are not posted, and the server ignores a
  // group the versions do not use, so without script the form says the same.
  const wire = ({ target }) => {
    const form = target.querySelector("form[data-tls-profile-form]");
    if (!form) return;
    const versions = form.querySelector("select[data-tls-versions]");
    const idle = (group, off) => {
      const field = form.querySelector(`[data-tls-group="${group}"]`);
      if (!field) return;
      field.classList.toggle("field-idle-group", off);
      field.querySelectorAll("input").forEach((input) => { input.disabled = off; });
    };
    const sync = () => {
      idle("tls13", versions.value === "tls12");
      idle("tls12", versions.value === "tls13");
      const chosen = form.querySelector("input[data-tls-curves-mode]:checked");
      idle("curves", !chosen || chosen.value !== "chosen");
    };
    versions.addEventListener("change", sync);
    form.querySelectorAll("input[data-tls-curves-mode]").forEach((radio) => {
      radio.addEventListener("change", sync);
    });
    sync();
  };
  wire({ target: document });
  document.addEventListener("haprion:redrawn", wire);
})();
