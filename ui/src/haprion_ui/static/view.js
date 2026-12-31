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
  const root = document.documentElement;
  const answered = root.hasAttribute("data-answered");
  const narrow = window.matchMedia(NARROW).matches;
  const forced = read(SHOWN) === "anyway";
  // An open rack survives a reload. Only an explicit override follows us to other pages.
  const small = narrow && !forced && !(classic && read(SHOWN));
  const panelFrame = root.dataset.view === "panel";
  const saved = () => /(?:^|;\s*)haprion_ui_narrow=1(?:;|$)/.test(document.cookie);

  // Only reload after a successful change. A refused cookie must never loop.
  let changed = false;
  try {
    if (small !== saved()) {
      const secure = location.protocol === "https:" ? "; secure" : "";
      document.cookie = `haprion_ui_narrow=${small ? "1" : "; max-age=0"}; path=/; samesite=lax${secure}`;
      changed = small === saved();
    }
  } catch {
    // The browser may refuse even to read cookies.
  }
  if (classic) {
    if (small && !answered) {
      root.hidden = true;
      write(LAST, location.pathname + location.search);
      location.replace(`${classic.content}?narrow=1`);
      return;
    }
    if (!forced) write(SHOWN, "yes");
  } else if (changed && !answered && panelFrame === small && document.querySelector(".app-header")) {
    location.reload();
    return;
  }

  // A fragment never reaches the server. Keep the rest of the address, including filters.
  const followCard = () => {
    if (answered || location.pathname !== "/settings" || !location.hash) return;
    const card = location.hash.slice(1);
    for (const link of document.querySelectorAll("[data-cards]")) {
      if (!link.dataset.cards.split(" ").includes(card) || link.hasAttribute("aria-current")) continue;
      const there = new URL(location.href);
      there.searchParams.set("place", new URL(link.href).searchParams.get("place"));
      location.replace(there);
      return;
    }
  };
  followCard();
  window.addEventListener("hashchange", followCard);

  // On the racks this script runs before the header has been parsed.
  document.addEventListener("DOMContentLoaded", () => {
    const search = document.querySelector("[data-search]");
    const form = document.querySelector(".frame-search");
    if (!search || !form) return;
    search.addEventListener("click", (event) => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      form.hidden = !form.hidden;
      if (!form.hidden) form.querySelector("input").focus();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || form.hidden) return;
      form.hidden = true;
      search.focus();
    });
  });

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
    if (link.dataset.view) write(SHOWN, link.dataset.view === "panel" ? (narrow ? "anyway" : "yes") : "");
    if (!link.dataset.panelLink) {
      // The same page in the other view: as it is now, with a filter that was set after it was drawn.
      const there = new URL(link.href);
      const page = new URL(there.searchParams.get("to") || "/", location.origin);
      if (answered || page.pathname !== location.pathname) return;
      page.search = location.search;
      page.searchParams.delete("narrow");
      there.searchParams.set("to", page.pathname + page.search);
      link.href = there;
      return;
    }
    const there = resumed(link.dataset.panelLink);
    link.href = link.dataset.view ? `/view/panel?${new URLSearchParams({ to: there })}` : there;
  };
  document.addEventListener("click", lead, true);
  document.addEventListener("auxclick", lead, true);
})();
