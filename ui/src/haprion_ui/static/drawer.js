(() => {
  "use strict";

  // Outside main, so a live redraw leaves the drawer and its focus alone.
  const drawer = document.querySelector(".frame-drawer");
  const content = drawer.querySelector("[data-drawer-content]");
  const close = drawer.querySelector("[data-close]");
  const channel = window.haproxyUi.channel();
  let opener;

  document.addEventListener("click", async (event) => {
    const link = event.target.closest("a[data-drawer]");
    if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    try {
      const answer = await channel.ask(link.href);
      const parsed = answer.ok && !answer.redirected && answer.page();
      const main = parsed && parsed.querySelector("main");
      if (!main) {
        location.assign(link.href);
        return;
      }
      window.haproxyUi.updateChanges(parsed);
      opener = link;
      content.replaceChildren(...main.childNodes);
      drawer.show();
      drawer.scrollTop = 0;
      close.focus();
    } catch (error) {
      if (!window.haproxyUi.superseded(error)) location.assign(link.href);
    }
  });

  content.addEventListener("click", (event) => {
    if (event.target.closest("a[href]:not([data-drawer])")) drawer.close();
  });
  close.addEventListener("click", () => drawer.close());
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && drawer.open) drawer.close();
  });
  drawer.addEventListener("close", () => {
    channel.cancel();
    content.replaceChildren();
    opener.focus({ preventScroll: true });
  });
})();
