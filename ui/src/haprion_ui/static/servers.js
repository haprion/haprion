(() => {
  //
  // The Servers card (B263): a click anywhere on a row ticks its box, as a
  // click anywhere on a listing's row opens it. Delegated from the document,
  // so a row drawn again by waiting.js answers without being wired up again.
  //
  document.addEventListener("click", (event) => {
    if (event.button !== 0 || event.defaultPrevented) return;
    const row = event.target.closest("[data-select-rows] tbody tr");
    if (!row) return;
    //
    // The box and its label already toggle; a link or a button means
    // something else; and a pointer selecting text is not choosing a row.
    //
    if (event.target.closest("a, button, input, select, textarea, label")) return;
    if (String(window.getSelection() || "")) return;
    const box = row.querySelector('input[type="checkbox"]');
    if (!box || box.disabled) return;
    box.checked = !box.checked;
    box.dispatchEvent(new Event("change", { bubbles: true }));
  });

  //
  // What the ticked servers would leave behind (B635): asked of the manager on
  // every tick, so the page and `haprion-server-state --check` have one rule.
  // Never waited for: the buttons work before the answer and without it.
  //
  // A page that follows the blocks is redrawn every few seconds, and the line
  // comes back empty: what was said of the same servers stands until the answer,
  // and of any others nothing is said (review 26-12-23, R08).
  //
  const reading = window.haproxyUi.channel();
  let said = { asked: "", lines: [] };
  const left = async (card) => {
    const holder = card?.querySelector("[data-servers-left]");
    if (!holder) return;
    reading.cancel();
    const chosen = Array.from(
      card.querySelectorAll('input[name="server"]:checked:not(:disabled)'),
      (box) => ["server", box.value],
    );
    const show = (lines) => {
      holder.replaceChildren(
        ...lines.map((line) => Object.assign(document.createElement("p"), { textContent: line })),
      );
      holder.hidden = lines.length === 0;
    };
    if (chosen.length === 0) {
      show([]);
      return;
    }
    const asked = `${holder.dataset.serversLeft}?${new URLSearchParams(chosen)}`;
    show(asked === said.asked ? said.lines : []);
    try {
      const response = await reading.ask(asked, { limit: window.haproxyUi.BACKGROUND });
      if (!response.ok || response.redirected) throw new Error("no answer");
      const { lines } = response.json();
      show(lines);
      said = { asked, lines };
    } catch (error) {
      if (window.haproxyUi.superseded(error)) return;
      said = { asked, lines: ["What is left could not be read."] };
      show(said.lines);
    }
  };
  document.addEventListener("change", (event) => {
    if (event.target.matches('#servers input[name="server"]')) left(event.target.closest("#servers"));
  });
  //
  // Boxes a redraw or the browser's Back put back are ticked without a click.
  //
  const again = () => left(document.getElementById("servers"));
  document.addEventListener("haprion:redrawn", again);
  window.addEventListener("pageshow", again);
})();
