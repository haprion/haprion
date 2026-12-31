(() => {
  "use strict";

  // Outside main, so a live redraw leaves the drawer and its focus alone.
  const drawer = document.querySelector(".frame-drawer");
  const content = drawer.querySelector("[data-drawer-content]");
  const close = drawer.querySelector("[data-close]");
  const channel = window.haproxyUi.channel();
  let opener;

  //
  // A page's own scripts come with it, once each. Its form is put in after
  // they are here, so a script never wires the page behind for a second time.
  //
  const named = (page) =>
    Array.from(page.querySelectorAll("script[src]"), (script) => new URL(script.getAttribute("src"), location.origin))
      .filter((address) => address.origin === location.origin && address.pathname.startsWith("/static/"));
  const here = new Set(named(document).map((address) => address.pathname));
  const load = (address) =>
    new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = address.href;
      script.async = false;
      script.addEventListener("load", () => {
        here.add(address.pathname);
        resolve();
      });
      script.addEventListener("error", () => reject(new Error(address.pathname)));
      document.head.append(script);
    });

  document.addEventListener("click", async (event) => {
    const link = event.target.closest("a[data-drawer]");
    if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    try {
      const answer = await channel.ask(link.href);
      const parsed = answer.ok && !answer.redirected && answer.page();
      const main = parsed && parsed.querySelector("main");
      if (!main || parsed.documentElement.dataset.asset !== document.documentElement.dataset.asset) {
        location.assign(link.href);
        return;
      }
      await Promise.all(named(parsed).filter((address) => !here.has(address.pathname)).map(load));
      main.querySelectorAll("script").forEach((script) => script.remove());
      window.haproxyUi.updateChanges(parsed);
      if (!content.contains(link)) opener = link;
      content.replaceChildren(...main.childNodes);
      drawer.show();
      drawer.scrollTop = 0;
      content.dispatchEvent(new CustomEvent(window.haproxyUi.REDRAWN, { bubbles: true }));
      (content.querySelector("[autofocus]") || close).focus();
    } catch (error) {
      if (!window.haproxyUi.superseded(error)) location.assign(link.href);
    }
  });

  content.addEventListener("click", (event) => {
    const link = event.target.closest("a[href]:not([data-drawer], [download], [target])");
    if (!link) return;
    // Cancel and the back link of a page opened from here lead to where the reader already is.
    if (link.pathname + link.search === location.pathname + location.search) event.preventDefault();
    drawer.close();
  });
  close.addEventListener("click", () => drawer.close());
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && drawer.open) drawer.close();
  });
  drawer.addEventListener("close", () => {
    channel.cancel();
    content.replaceChildren();
    // The opener is gone when the page was redrawn behind the drawer.
    if (opener.isConnected) opener.focus({ preventScroll: true });
  });
})();
