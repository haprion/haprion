(() => {
  "use strict";

  const REGION = "[data-log-region]";
  const two = (value) => String(value).padStart(2, "0");

  const csvCell = (value) => {
    let safe = String(value ?? "").replace(/\r?\n/g, " ");
    // Spreadsheet applications treat these prefixes as formulas even inside
    // a quoted CSV field. The apostrophe is their standard literal-text mark.
    if (/^[=+\-@\t\r]/.test(safe)) safe = `'${safe}`;
    return `"${safe.replace(/"/g, '""')}"`;
  };

  const buildTableControls = (root) => {
    const rows = Array.from(root.querySelectorAll("[data-log-row]"));
    const all = root.querySelector("[data-log-select-all]");
    const button = root.querySelector("[data-log-export]");
    const count = root.querySelector("[data-log-selected-count]");
    const size = root.querySelector("[data-log-page-size]");
    const range = root.querySelector("[data-log-page-range]");
    const previous = root.querySelector("[data-log-page-previous]");
    const next = root.querySelector("[data-log-page-next]");
    if (!all) return;
    let page = 0;

    //
    // A request's timings sit in the row after it (B496, 1). They are shown
    // only while their request is on the page and its arrow is open, so a
    // page turn takes an opened row's timings away with it and brings them
    // back with it.
    //
    const timingsOf = (row) => {
      const next = row.nextElementSibling;
      return next && next.matches("[data-log-timings]") ? next : null;
    };
    const showTimings = (row) => {
      const timings = timingsOf(row);
      const arrow = row.querySelector("[data-log-open]");
      if (timings) timings.hidden = row.hidden || arrow?.getAttribute("aria-expanded") !== "true";
    };
    //
    // The heading's arrow opens or closes every request's timings, on every
    // page, so a page turn finds them as left (26-11-17). It reads as open
    // while every row is, and a row closed by hand turns it back.
    //
    const openAll = root.querySelector("[data-log-open-all]");
    const arrows = rows.map((row) => row.querySelector("[data-log-open]")).filter(Boolean);
    const showOpenAll = () =>
      openAll?.setAttribute(
        "aria-expanded",
        String(arrows.length > 0 && arrows.every((arrow) => arrow.getAttribute("aria-expanded") === "true"))
      );
    rows.forEach((row) =>
      row.querySelector("[data-log-open]")?.addEventListener("click", (event) => {
        const arrow = event.currentTarget;
        arrow.setAttribute("aria-expanded", String(arrow.getAttribute("aria-expanded") !== "true"));
        showTimings(row);
        showOpenAll();
      })
    );
    openAll?.addEventListener("click", () => {
      const open = openAll.getAttribute("aria-expanded") !== "true";
      arrows.forEach((arrow) => arrow.setAttribute("aria-expanded", String(open)));
      rows.forEach(showTimings);
      showOpenAll();
    });

    const selectedRows = () =>
      rows.filter((row) => row.querySelector("[data-log-select]")?.checked);
    const visibleRows = () => rows.filter((row) => !row.hidden);
    const updateSelection = () => {
      const selected = selectedRows().length;
      const shown = visibleRows();
      const selectedShown = shown.filter(
        (row) => row.querySelector("[data-log-select]")?.checked
      ).length;
      all.checked = shown.length > 0 && selectedShown === shown.length;
      all.indeterminate = selectedShown > 0 && selectedShown < shown.length;
      all.disabled = shown.length === 0;
      if (button) button.disabled = selected === 0;
      if (count) count.textContent = selected === 0 ? "No rows selected" : `${selected} selected`;
    };

    const showPage = () => {
      const pageSize = size ? Number(size.value) : Math.max(rows.length, 1);
      const pages = Math.max(Math.ceil(rows.length / pageSize), 1);
      page = Math.min(page, pages - 1);
      const start = page * pageSize;
      const end = Math.min(start + pageSize, rows.length);
      rows.forEach((row, index) => {
        row.hidden = index < start || index >= end;
        showTimings(row);
      });
      if (range) {
        range.textContent = rows.length === 0 ? "0 of 0" : `${start + 1}–${end} of ${rows.length}`;
      }
      if (previous) previous.disabled = page === 0;
      if (next) next.disabled = page >= pages - 1;
      updateSelection();
    };

    all.addEventListener("change", () => {
      visibleRows().forEach((row) => {
        const checkbox = row.querySelector("[data-log-select]");
        if (checkbox) checkbox.checked = all.checked;
      });
      updateSelection();
    });
    rows.forEach((row) =>
      row.querySelector("[data-log-select]")?.addEventListener("change", updateSelection)
    );
    size?.addEventListener("change", () => {
      page = 0;
      showPage();
    });
    previous?.addEventListener("click", () => {
      page -= 1;
      showPage();
    });
    next?.addEventListener("click", () => {
      page += 1;
      showPage();
    });
    button?.addEventListener("click", () => {
      //
      // The columns are the table's own (B570): the requests' and the
      // connection errors' differ, and each row carries its values as
      // `data-export-*`.
      //
      const columns = JSON.parse(root.querySelector("[data-log-export-columns]")?.dataset.logExportColumns || "[]");
      const headings = columns.map(([heading]) => heading);
      const fields = columns.map(([, field]) => `export${field[0].toUpperCase()}${field.slice(1)}`);
      const lines = [headings.map(csvCell).join(",")];
      selectedRows().forEach((row) => {
        lines.push(fields.map((field) => csvCell(row.dataset[field])).join(","));
      });
      const blob = new Blob(["\uFEFF", lines.join("\r\n"), "\r\n"], {
        type: "text/csv;charset=utf-8",
      });
      const link = document.createElement("a");
      const now = new Date();
      link.href = URL.createObjectURL(blob);
      //
      // Named for the page it came from (review 26-10-24, 04-09): the WAF
      // page's export was a traffic-logs file without the rule it was about.
      //
      const kind = {
        waf: "waf-logs",
        errors: "connection-errors",
      }[document.querySelector(REGION)?.dataset.logKind] || "traffic-logs";
      link.download =
        `${kind}-${now.getFullYear()}${two(now.getMonth() + 1)}${two(now.getDate())}-` +
        `${two(now.getHours())}${two(now.getMinutes())}${two(now.getSeconds())}.csv`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
    });
    showPage();
  };

  const wire = (root) => {
    buildTableControls(root);
  };

  //
  // Where focus was, as something the redrawn part also has (review 26-12-12,
  // U1): a control by its id or name, a column's heading by its place, the
  // way to clear the filter, the warning's summary. Replacing the element
  // that held focus leaves it on the body, so a keyboard user started again
  // from the top of the page after every filter.
  //
  const focusKey = (element, root) => {
    if (!element || element === document.body || !root.contains(element)) return null;
    if (element.id) return `#${CSS.escape(element.id)}`;
    if (element.name) return `${element.localName}[name="${CSS.escape(element.name)}"]`;
    if (element.matches(".sort-link")) {
      return { sort: Array.from(root.querySelectorAll(".sort-link")).indexOf(element) };
    }
    for (const selector of ["[data-log-clear-filters]", "[data-log-filters] [type=submit]", "[data-log-warning] summary"]) {
      if (element.matches(selector)) return selector;
    }
    return "";
  };
  const refocus = (key, root) => {
    if (key === null) return;
    let target = null;
    if (typeof key === "object") target = root.querySelectorAll(".sort-link")[key.sort] || null;
    else if (key) target = root.querySelector(key);
    //
    // Gone from the new page: the page's heading, which names what is shown.
    //
    if (!target) {
      target = root.querySelector("h1");
      if (target && !target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
    }
    target?.focus({ preventScroll: true });
  };

  //
  // One navigation at a time (U1): a filter, a heading, Clear or Back asked
  // while an earlier one is on its way cancels it, and only the newest may
  // redraw the region, write the address or fall back to loading the page.
  // An older answer arriving last had shown the newest one's rows under its
  // own address.
  //
  let navigation = null;

  const swap = async (href, push) => {
    navigation?.abort();
    const mine = new AbortController();
    navigation = mine;
    try {
      document.querySelector(REGION)?.setAttribute("aria-busy", "true");
      const answer = await fetch(href, { credentials: "same-origin", signal: mine.signal });
      if (!answer.ok) throw new Error(String(answer.status));
      const text = await answer.text();
      if (navigation !== mine) return;
      const fresh = new DOMParser().parseFromString(text, "text/html").querySelector(REGION);
      if (!fresh) throw new Error("unexpected response");
      const here = document.querySelector(REGION);
      if (!here) throw new Error("missing log region");
      const key = focusKey(document.activeElement, here);
      here.replaceWith(fresh);
      if (push) history.pushState({ logs: true }, "", href);
      wire(fresh);
      refocus(key, fresh);
    } catch (error) {
      //
      // Cancelled by a newer one, or answered after it: that one decides.
      //
      if (navigation !== mine) return;
      throw error;
    } finally {
      if (navigation === mine) navigation = null;
    }
  };

  const follow = (href) => {
    swap(href, true).catch(() => window.location.assign(href));
  };

  //
  // The warning keeps itself current (26-10-12). It was drawn once with the
  // page, so a node catching up kept saying "9 s ago" and the same byte count
  // for as long as the page was open. Every 15 s, while the tab is visible,
  // the warning alone is asked for and swapped in: the table, a selection and
  // the scroll position are left alone, and a warning somebody has opened
  // stays open. A failed ask - offline, a session that expired - leaves the
  // warning as it was, and the next tick tries again.
  //
  const WARNING = "[data-log-warning]";
  const refreshWarning = async () => {
    const here = document.querySelector(WARNING);
    if (!here || document.hidden) return;
    const answer = await fetch(here.dataset.logWarning, {
      credentials: "same-origin",
      headers: { Accept: "text/html" },
    });
    if (!answer.ok || answer.redirected) return;
    const parsed = new DOMParser().parseFromString(await answer.text(), "text/html");
    const fresh = parsed.querySelector(WARNING);
    //
    // A filter swapped the region in the meantime: that region's warning is
    // newer than this answer, which was for the old one.
    //
    if (!fresh || document.querySelector(WARNING) !== here) return;
    const details = fresh.querySelector("details");
    if (details && here.querySelector("details[open]")) details.open = true;
    //
    // And one who is using it keeps their place in it (U1): focus goes back
    // to what it was on, or the summary, never to the top of the page.
    //
    const key = focusKey(document.activeElement, here);
    here.replaceWith(fresh);
    if (key !== null) {
      const target = (typeof key === "string" && key && fresh.querySelector(key)) || fresh.querySelector("summary");
      target?.focus({ preventScroll: true });
    }
  };

  const start = () => {
    wire(document);
    window.setInterval(() => refreshWarning().catch(() => {}), 15000);
    document.addEventListener("submit", (event) => {
      const form = event.target.closest?.("[data-log-filters]");
      if (!form) return;
      event.preventDefault();
      const href = new URL(form.getAttribute("action") || "", window.location.href);
      href.search = new URLSearchParams(new FormData(form)).toString();
      follow(href.href);
    });
    //
    // A filter kept outside its form (`form="…"`), as the WAF page's Cluster
    // in the row with the views: chosen, it sends the whole filter form, the
    // way the other views apply it at once (26-12-08).
    //
    document.addEventListener("change", (event) => {
      const field = event.target;
      if (!(field instanceof HTMLSelectElement) || !field.hasAttribute("data-log-submit-on-change")) return;
      if (field.form?.matches("[data-log-filters]")) field.form.requestSubmit();
    });
    document.addEventListener("click", (event) => {
      if (event.button !== 0 || event.defaultPrevented) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = event.target.closest?.(`[data-log-clear-filters], ${REGION} .sort-link`);
      if (!link) return;
      event.preventDefault();
      follow(link.href);
    });
    window.addEventListener("popstate", () => {
      swap(window.location.href, false).catch(() => window.location.reload());
    });
  };

  if (document.readyState === "loading") window.addEventListener("DOMContentLoaded", start);
  else start();
})();
