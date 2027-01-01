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
      // Validate answers with the part it was pressed in.
      const sent = new URL(form.getAttribute("action"), location.href);
      sent.searchParams.set("open", current.dataset.part);
      form.setAttribute("action", sent.pathname + sent.search);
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
    const FIELDS = "[data-part] :is(input, select, textarea)[name], [name=waf_exceptions], [name=waf_patch_exceptions]";
    const snapshot = (root = form) => {
      const fields = new Map();
      for (const field of root.querySelectorAll(FIELDS)) {
        const value = field.multiple ? JSON.stringify([...field.selectedOptions].map((o) => o.value))
          : field.type === "checkbox" || field.type === "radio" ? field.checked : field.value;
        // The exceptions are carried beside the parts, and shown in one of them.
        fields.set(field, { value, key: field.closest("[data-part]")?.dataset.part || "waf" });
      }
      return fields;
    };
    //
    // What is stored. After Validate, or a Save that was refused, that is no
    // longer what the page came with: each field is then told from the one in
    // the same place of the form as it is stored.
    //
    const stored = () => {
      const kept = document.getElementById("stored-form");
      if (!kept) {
        // Come back to with the browser's own Back: what was written is there again, and not saved.
        const fields = snapshot();
        form.restored.forEach((value, field) => {
          if (fields.has(field)) fields.get(field).value = value;
        });
        return fields;
      }
      const placed = (fields) => {
        const count = new Map();
        return new Map([...fields].map(([field, one]) => {
          const name = ["checkbox", "radio"].includes(field.type) ? `${field.name}=${field.value}` : field.name;
          const at = count.get(name) || 0;
          count.set(name, at + 1);
          return [`${name} ${at}`, [field, one]];
        }));
      };
      const here = placed(snapshot());
      return new Map([...placed(snapshot(kept.content))].map(([place, [field, one]]) => [here.get(place)?.[0] || field, one]));
    };
    const initial = stored();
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
    // The browser went to the part, or the field, while every part was still on the page.
    if (form.dataset.open !== undefined || form.dataset.focus !== undefined) {
      window.scrollTo(0, 0);
      form.querySelector(".rule-card[aria-current]")?.scrollIntoView({ block: "nearest" });
      const field = form.dataset.focus && document.activeElement;
      if (field && form.contains(field) && field.getBoundingClientRect().bottom > window.innerHeight) {
        field.scrollIntoView({ block: "center" });
      }
    }
    title.hidden = count.hidden = false;
    update();
    // The browser may write what was there only now, on its own way back.
    window.addEventListener("pageshow", update);

    //
    // *Accept* and *Undo* are of Protection review and not of the form: what is
    // written here stays, and only the line and the boxes on the cable are new.
    //
    const review = document.getElementById("review-form");
    const { ask, superseded } = window.haproxyUi;
    const reviewed = (fresh) => {
      // Another gap may have come, which the next *Accept* then has been shown.
      review.replaceChildren(...fresh.querySelector("#review-form").cloneNode(true).childNodes);
      for (const line of form.querySelectorAll("[data-review]")) {
        const there = fresh.querySelector(`[data-review="${line.dataset.review}"]`);
        if (there) line.replaceChildren(...there.cloneNode(true).childNodes);
        const box = page.querySelector(`.panel-box[data-target="${line.dataset.review}"]`);
        const drawn = fresh.querySelector(`.panel-box[data-target="${line.dataset.review}"]`);
        if (!box || !drawn) continue;
        box.classList.toggle("is-accepted", drawn.classList.contains("is-accepted"));
        box.classList.toggle("is-none", drawn.classList.contains("is-none"));
        box.title = drawn.title;
        box.replaceChildren(...drawn.cloneNode(true).childNodes);
      }
    };
    let plain = false;
    review?.addEventListener("submit", async (event) => {
      if (event.defaultPrevented || plain) return;
      event.preventDefault();
      const button = event.submitter;
      const part = button.closest("[data-review]").dataset.review;
      button.disabled = true;
      try {
        const answer = await ask(button.formAction, {
          method: "POST",
          body: new URLSearchParams([...new FormData(review), [button.name, button.value]]),
        });
        const fresh = answer.ok && answer.page();
        if (!fresh?.querySelector(`[data-review="${part}"]`)) throw new Error(String(answer.status));
        reviewed(fresh);
        form.querySelector(`[data-review="${part}"] button`)?.focus({ preventScroll: true });
      } catch (error) {
        if (superseded(error)) return;
        // As without script: the browser asks first if something here is not saved.
        button.disabled = false;
        plain = true;
        review.requestSubmit(button);
      }
    });
  });
})();
