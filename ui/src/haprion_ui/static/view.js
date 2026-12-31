(() => {
  "use strict";

  //
  // The two ways of working (B641): what only the browser knows of them.
  //
  // How wide the window is decides once, as a page of the panel is opened, and
  // before anything of it is drawn. After that the panel is this tab's view
  // until the other one is asked for: a window made narrower, a reload and the
  // way to the editor and back change nothing.
  //
  // And where the panel was left - *Now* or *Next*, the filter, the place - so
  // that the way back to it, by the header's button or by the menu, leads there.
  //
  const SHOWN = "haprion-panel-shown";
  const LAST = "haprion-panel-last";
  const NARROW = "(max-width: 1199.98px)";

  const read = (key) => {
    try {
      return window.sessionStorage.getItem(key) || "";
    } catch {
      return "";
    }
  };
  const write = (key, value) => {
    try {
      if (value) window.sessionStorage.setItem(key, value);
      else window.sessionStorage.removeItem(key);
    } catch {
      // Not allowed: every page of the panel is judged by its window.
    }
  };

  const classic = document.querySelector('meta[name="haprion-classic"]');
  if (classic) {
    if (window.matchMedia(NARROW).matches && !read(SHOWN)) {
      document.documentElement.hidden = true;
      // For *Show the panel anyway*: the page that was asked for, as it was.
      write(LAST, window.location.pathname + window.location.search);
      window.location.replace(`${classic.content}?narrow=1`);
      return;
    }
    write(SHOWN, "yes");
  }

  //
  // The panel's page `address`, in the state the panel was left in. One that
  // has a state of its own, from the editor that was opened there, keeps it.
  //
  const resumed = (address) => {
    const last = read(LAST);
    if (!last || address.includes("?")) return address;
    const there = new URL(last, window.location.origin);
    if (there.pathname === address) return last;
    const open = there.pathname.split("/").slice(2);
    there.searchParams.delete("path");
    if (address !== "/panel") there.searchParams.delete("at");
    else if (open.length === 2) there.searchParams.set("at", open.join("/"));
    return address + there.search;
  };

  //
  // Done as the link is followed, so a link that a redraw put there is as good.
  //
  const lead = (event) => {
    if (!(event.target instanceof Element)) return;
    const link = event.target.closest("a[data-panel-link], a[data-view]");
    if (!link) return;
    if (link.dataset.view) write(SHOWN, link.dataset.view === "panel" ? "yes" : "");
    if (!link.dataset.panelLink) return;
    const there = resumed(link.dataset.panelLink);
    link.href = link.dataset.view ? `/view/panel?${new URLSearchParams({ to: there })}` : there;
  };
  document.addEventListener("click", lead, true);
  document.addEventListener("auxclick", lead, true);
})();
