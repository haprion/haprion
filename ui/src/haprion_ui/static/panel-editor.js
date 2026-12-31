(() => {
  "use strict";

  window.addEventListener("DOMContentLoaded", () => {
    const page = document.querySelector(".panel-editor");
    const form = document.getElementById("object-form");
    const title = form.querySelector(".bench-head h2");
    const count = form.querySelector("[data-unsaved]");
    const parts = () => [...form.querySelectorAll("[data-part]")];
    const links = () => [...page.querySelectorAll("[data-target]")];
    const pools = page.querySelector(".bench-pools");
    let current;

    const nameOf = (part) => {
      const field = part.querySelector("[data-pool-name]");
      return field ? field.value.trim() || field.placeholder : "";
    };
    const heading = () => {
      if (current.hasAttribute("data-pool")) {
        title.textContent = ["Backend", nameOf(current)].filter(Boolean).join(" · ");
      } else {
        title.textContent = current.hasAttribute("data-routes") ? "Routes" : current.querySelector("h3").textContent;
      }
    };
    // The routes are one form: the one that was pressed on the cable is framed in it.
    const mark = (group) => {
      const routes = [...form.querySelectorAll("[data-routes] .rule-card")];
      for (const route of routes) {
        if (routes.length > 1 && route.dataset.group === group) route.setAttribute("aria-current", "true");
        else route.removeAttribute("aria-current");
      }
    };
    const show = (key, link = null, replace = true) => {
      current = parts().find((part) => part.dataset.part === key && !part.hidden)
        || document.getElementById("part-frontend");
      for (const part of parts()) part.classList.toggle("is-current", part === current);
      const selected = link || links().find((one) => one.dataset.target === current.dataset.part);
      for (const one of links()) {
        if (one === selected) one.setAttribute("aria-current", "true");
        else one.removeAttribute("aria-current");
      }
      heading();
      mark(link ? new URL(link.href).searchParams.get("open") : "");
      if (replace) {
        const url = new URL(location.href);
        url.searchParams.delete("focus");
        url.searchParams.set("open", link ? new URL(link.href).searchParams.get("open") : key);
        url.hash = "";
        history.replaceState(history.state, "", url);
      }
    };
    page.addEventListener("click", (event) => {
      const link = event.target.closest("a[data-target]");
      if (!link || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      const open = new URL(link.href).searchParams.get("open");
      show(link.dataset.target, link);
      if (open.startsWith("route:")) {
        const route = current.querySelector(`[data-group="${CSS.escape(open)}"]`);
        route?.scrollIntoView({ block: "nearest" });
      }
    });
    // The browser focuses the first invalid field after firing all invalid events.
    form.addEventListener("invalid", () => {
      const first = form.querySelector(":invalid")?.closest("[data-part]");
      if (first && first !== current) show(first.dataset.part);
    }, true);

    // Keep the cable as read. Pools without a branch need their own way in.
    const syncPools = () => {
      const all = parts();
      for (const link of links()) {
        if (!link.dataset.target.endsWith("backend")) continue;
        const pool = all.find((part) => part.dataset.part === link.dataset.target);
        if (!pool) {
          link.closest(".panel-branch")?.querySelector(".panel-lamps")?.remove();
          link.remove();
        }
        else if (pools.contains(link)) link.textContent = nameOf(pool);
      }
      for (const pool of all.filter((part) => part.hasAttribute("data-pool"))) {
        const key = pool.dataset.part;
        if (links().some((link) => link.dataset.target === key)) continue;
        const link = document.createElement("a");
        link.className = "panel-tape";
        link.dataset.target = key;
        link.textContent = nameOf(pool);
        const url = new URL(location.href);
        url.searchParams.delete("focus");
        url.searchParams.set("open", key);
        link.href = url.href;
        pools.append(link);
        show(key);
      }
      if (!current.isConnected) show("routes");
      heading();
    };

    // Identity distinguishes repeated fields and lets an added row be undone.
    const snapshot = () => {
      const fields = new Map();
      for (const field of form.querySelectorAll("[data-part] :is(input, select, textarea)[name]")) {
        const value = field.multiple ? JSON.stringify([...field.selectedOptions].map((o) => o.value))
          : field.type === "checkbox" || field.type === "radio" ? field.checked : field.value;
        fields.set(field, { value, key: field.closest("[data-part]").dataset.part });
      }
      return fields;
    };
    const initial = snapshot();
    const update = () => {
      const now = snapshot();
      const dirty = new Set();
      const changes = new Set();
      for (const field of new Set([...initial.keys(), ...now.keys()])) {
        const before = initial.get(field);
        const after = now.get(field);
        if (before?.value === after?.value) continue;
        const key = (before || after).key;
        dirty.add(key);
        changes.add(before && after ? field : field.closest(".rule-card, [data-pool]") || field);
      }
      const n = changes.size;
      count.textContent = n ? `${n} unsaved change${n === 1 ? "" : "s"}` : "Nothing unsaved";
      form.dataset.dirty = String(n > 0);
      for (const link of links()) link.classList.toggle("is-unsaved", dirty.has(link.dataset.target));
    };
    for (const event of ["input", "change"]) {
      form.addEventListener(event, ({ target }) => {
        if (target.matches("[data-routes], [data-pool-name], [name=name]")) syncPools();
        update();
      });
    }
    form.addEventListener("click", (event) => {
      if (event.target.closest(".rule-card > summary")) event.preventDefault();
      if (event.target.closest("button[type=button]")) update();
    });
    for (const card of form.querySelectorAll(".rule-card")) card.open = true;
    show(page.dataset.start, page.querySelector("[data-target][aria-current]"), false);
    page.classList.add("is-ready");
    // The browser went to the part while every part was still on the page.
    if (form.dataset.open !== undefined) {
      window.scrollTo(0, 0);
      form.querySelector(".rule-card[aria-current]")?.scrollIntoView({ block: "nearest" });
    }
    title.hidden = count.hidden = false;
    update();
  });
})();
