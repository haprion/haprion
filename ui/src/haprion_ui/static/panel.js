(() => {
  //
  // The panel kept current without being redrawn (B641).
  //
  // *Now* is the machine's: what runs, by the newest reading, and it follows
  // the readings by itself. *Next* is the reader's work: what it shows is what
  // somebody is deciding from, and it never changes under them without a word.
  // So in *Next* a row whose settings are no longer the ones shown stays as it
  // is, and a line at the bottom says what has happened, with a button that
  // shows it. What the nodes say - who holds the VIP, the lamps, the alarms, a
  // job - is current in both.
  //
  // The server decides everything that is said. This compares two answers from
  // it: `data-settings` on a row is equal when the settings shown are.
  //
  // Nothing here touches the filter's fields, and no news moves a row: the
  // racks are swapped around the row the reader has at the top, and the news
  // lies over the page's lower edge.
  //
  const WRITING = 250;
  const LONGEST = 60000;
  const ui = window.haproxyUi;
  const channel = ui.channel();

  const page = () => document.querySelector("[data-panel]");
  const controls = () => document.querySelector("[data-panel-controls]");
  // The one that is sent; the two buttons bear the same name.
  const timeField = () => controls().querySelector("input[name=time]");
  const racksIn = (root) => Array.from(root.querySelectorAll("[data-panel-rack]"));
  const rackIn = (root, name) => racksIn(root).find((rack) => rack.dataset.panelRack === name);
  const rowsIn = (rack) => Array.from(rack.querySelectorAll("[data-panel-row]"));
  const isNext = () => page().dataset.panel === "next";
  const named = (names) => (names.length > 4 ? `${names.slice(0, 4).join(", ")} and ${names.length - 4} more` : names.join(", "));

  //
  // What has been said of each cluster, so that nothing is said twice, and the
  // newest answer for it, which is what *Show* shows.
  //
  const seen = new Map();
  const newest = new Map();
  const news = new Map();

  const known = (rack) => {
    const { newest: version, holder, ended, settings } = rack.dataset;
    return { version, holder, ended, settings };
  };

  const said = (cluster) => {
    if (!news.has(cluster)) news.set(cluster, new Map());
    return news.get(cluster);
  };

  //
  // What happened to a cluster between two answers.
  //
  const observe = (fresh) => {
    const cluster = fresh.dataset.panelRack;
    const before = seen.get(cluster);
    const now = known(fresh);
    //
    // Nobody is known to hold the VIP: the rack says so itself, and the one
    // that held it is remembered, so that a move is said when it has a name.
    //
    seen.set(cluster, { ...now, holder: now.holder || (before ? before.holder : "") });
    if (!before) return;
    const lines = said(cluster);
    if (now.version && before.version && now.version !== before.version) lines.set("version", fresh.dataset.newestSaid);
    if (now.holder && before.holder && now.holder !== before.holder) {
      lines.set("vip", `the VIP moved from ${before.holder} to ${now.holder}, which runs ${fresh.dataset.holderRuns}`);
    }
    if (now.ended && now.ended !== before.ended) lines.set("job", fresh.dataset.endedSaid);
  };

  //
  // What *Next* shows that is no longer so, said for as long as it stands.
  //
  const compare = (here, fresh) => {
    const lines = said(here.dataset.panelRack);
    const after = new Map(rowsIn(fresh).map((row) => [row.dataset.panelRow, row]));
    const shown = new Set();
    const changed = [];
    const removed = [];
    const gone = [];
    rowsIn(here).forEach((row) => {
      const name = row.dataset.panelRow;
      const other = after.get(name);
      shown.add(name);
      row.classList.toggle("is-left", !other);
      if (!other) gone.push(name);
      else if (other.dataset.settings !== row.dataset.settings) {
        const goes = "gone" in other.dataset && !("gone" in row.dataset);
        (goes ? removed : changed).push(other.dataset.by ? `${name} (${other.dataset.by})` : name);
      }
    });
    const come = Array.from(after.keys()).filter((name) => !shown.has(name));
    const filtered = Boolean(document.querySelector("[data-panel-clear]:not([hidden])"));
    const parts = [
      changed.length ? `changed: ${named(changed)}` : "",
      removed.length ? `removed: ${named(removed)}` : "",
      gone.length ? `${filtered ? "no longer matches the filter" : "no longer there"}: ${named(gone)}` : "",
      come.length ? `${filtered ? "now matches the filter" : "new"}: ${named(come)}` : "",
      !changed.length && !removed.length && !gone.length && !come.length && here.dataset.settings !== fresh.dataset.settings
        ? "changed, but not in a row shown here"
        : "",
    ].filter(Boolean);
    if (parts.length) lines.set("rows", parts.join(" · "));
    else lines.delete("rows");
  };

  const tell = () => {
    const box = document.querySelector("[data-panel-news]");
    if (!box) return;
    const there = new Map(Array.from(box.children, (line) => [line.dataset.panelNewsOf, line]));
    news.forEach((lines, cluster) => {
      let line = there.get(cluster);
      if (!lines.size) {
        if (line) line.remove();
        return;
      }
      if (!line) {
        line = document.createElement("p");
        line.dataset.panelNewsOf = cluster;
        const name = document.createElement("strong");
        name.textContent = cluster;
        const button = document.createElement("button");
        button.type = "button";
        button.className = "secondary-button";
        button.dataset.panelShow = cluster;
        line.append(name, document.createElement("span"), button);
        box.append(line);
      }
      const words = Array.from(lines.values()).join(" · ");
      const [, text, button] = line.children;
      if (text.textContent !== words) text.textContent = words;
      const does = lines.has("rows") ? "Show" : lines.has("release") ? "Reload" : "OK";
      if (button.textContent !== does) button.textContent = does;
    });
  };

  //
  // Where the keyboard is among the rows: the row and the part of it, since
  // its words may be other ones afterwards.
  //
  const keyboardIn = (rows) => {
    const active = document.activeElement;
    const row = active && rows.contains(active) ? active.closest("[data-panel-row]") : null;
    const part = active && active.dataset ? active.dataset.panelPart : "";
    if (!row || !part) return ui.focusOf(rows);
    const at = `[data-panel-row="${CSS.escape(row.dataset.panelRow)}"] [data-panel-part="${CSS.escape(part)}"]`;
    return (root) => root.querySelector(at);
  };

  const keeping = (region, change) => {
    const focused = region.contains(document.activeElement) ? keyboardIn(region) : null;
    change();
    if (focused && !region.contains(document.activeElement)) focused(region)?.focus({ preventScroll: true });
  };

  //
  // The page is moved by as much as the row at the top of the window did, so
  // that row stands still whatever came or went above it.
  //
  const standing = (change) => {
    const edge = document.querySelector(".panel-fixed").getBoundingClientRect().bottom;
    const rows = racksIn(document).flatMap((rack) => rowsIn(rack).map((row) => [rack.dataset.panelRack, row]));
    const seenRows = rows
      .map(([cluster, row]) => [cluster, row.dataset.panelRow, row.getBoundingClientRect().top])
      .filter(([, , top]) => top >= edge);
    change();
    for (const [cluster, name, top] of seenRows) {
      const rack = rackIn(document, cluster);
      const row = rack && rowsIn(rack).find((one) => one.dataset.panelRow === name);
      if (row) {
        const moved = row.getBoundingClientRect().top - top;
        if (moved) window.scrollBy(0, moved);
        return;
      }
    }
  };

  const same = (here, fresh) => here.innerHTML === fresh.innerHTML;
  const swap = (here, fresh) => {
    if (here && fresh && !same(here, fresh)) keeping(here, () => here.replaceChildren(...fresh.cloneNode(true).childNodes));
  };
  const live = (root, name) => root.querySelector(`[data-panel-live="${name}"]`);

  const head = (here, fresh) => {
    ["head", "deploy"].forEach((name) => swap(live(here, name), live(fresh, name)));
    here.classList.toggle("is-faded", fresh.classList.contains("is-faded"));
  };

  const rows = (here, fresh) => {
    swap(here.querySelector("[data-panel-rows]"), fresh.querySelector("[data-panel-rows]"));
    here.dataset.settings = fresh.dataset.settings;
  };

  //
  // In *Next*: a row with the settings it had is replaced, which is how its
  // frames follow what runs; another keeps its settings, with today's lamps.
  //
  const held = (here, fresh) => {
    const box = here.querySelector("[data-panel-rows]");
    keeping(box, () => {
      rowsIn(here).forEach((row) => {
        const other = rowsIn(fresh).find((one) => one.dataset.panelRow === row.dataset.panelRow);
        if (!other) return;
        if (other.dataset.settings !== row.dataset.settings) {
          const [now, then] = [live(row, "lamps"), live(other, "lamps")];
          if (!same(now, then)) now.replaceChildren(...then.cloneNode(true).childNodes);
        } else if (row.outerHTML !== other.outerHTML) row.replaceWith(other.cloneNode(true));
      });
    });
  };

  //
  // The window that is open stays open, whatever the answer was asked with.
  //
  const window_ = (name) => {
    document.querySelectorAll("[data-panel-alarm]").forEach((button) => {
      const open = button.dataset.panelAlarm === name;
      button.setAttribute("aria-expanded", String(open));
      button.value = open ? "" : button.dataset.panelAlarm;
    });
    document.querySelectorAll("[data-panel-window]").forEach((list) => {
      list.hidden = list.dataset.panelWindow !== name;
    });
    live(document, "attention").hidden = !name;
  };
  const opened = () => document.querySelector('[data-panel-alarm][aria-expanded="true"]')?.dataset.panelAlarm || "";

  const show = (cluster) => {
    const fresh = newest.get(cluster);
    const here = rackIn(document, cluster);
    news.delete(cluster);
    document.querySelector(`[data-panel-news-of="${CSS.escape(cluster)}"]`)?.remove();
    if (!fresh || !here) return;
    standing(() => {
      head(here, fresh);
      rows(here, fresh);
    });
  };

  //
  // An answer put on the page. `chosen` is one the reader asked for, by
  // writing in the filter or by changing between *Now* and *Next*: its rows are
  // shown as they are. What has happened since is said all the same.
  //
  const apply = (fresh, chosen) => {
    const open = opened();
    standing(() => {
      ["alarms", "count", "attention"].forEach((name) => swap(live(document, name), live(fresh, name)));
      window_(open);
      const box = document.querySelector("[data-panel-racks]");
      const names = racksIn(fresh).map((rack) => rack.dataset.panelRack);
      racksIn(document).forEach((rack) => {
        if (!names.includes(rack.dataset.panelRack)) rack.remove();
      });
      racksIn(fresh).forEach((rack) => {
        const cluster = rack.dataset.panelRack;
        observe(rack);
        newest.set(cluster, rack);
        const here = rackIn(document, cluster);
        if (!here) {
          box.append(rack.cloneNode(true));
          return;
        }
        head(here, rack);
        if (chosen || !isNext()) {
          rows(here, rack);
          said(cluster).delete("rows");
        } else {
          held(here, rack);
          compare(here, rack);
        }
      });
    });
    tell();
  };

  //
  // Which alarm is open stands in the address too, beside all that is there:
  // the page of a long cluster as well.
  //
  const remember = () => {
    const here = new URL(window.location.href);
    if (opened()) here.searchParams.set("alarm", opened());
    else here.searchParams.delete("alarm");
    window.history.replaceState(null, "", here);
  };

  // - Asking --------------------------------------------------------------------

  let timer = null;
  let failed = 0;
  let writing = null;

  const later = (ms) => {
    window.clearTimeout(timer);
    timer = window.setTimeout(refresh, ms);
  };
  const interval = () => Number(page().dataset.seconds || 0) * 1000;

  const ask = (address, { time = page().dataset.panel, chosen = false } = {}) =>
    channel
      .ask(address, { headers: { Accept: "text/html" }, limit: ui.BACKGROUND })
      .then((response) => {
        if (response.redirected && !new URL(response.url).pathname.startsWith("/panel")) {
          // Signed out: that page is the answer.
          window.location.reload();
          return;
        }
        const parsed = response.ok ? response.page() : null;
        const fresh = parsed && parsed.querySelector("[data-panel]");
        if (!fresh) throw new Error(String(response.status));
        ui.answered();
        failed = 0;
        if (parsed.documentElement.dataset.asset !== document.documentElement.dataset.asset) {
          //
          // Another release answers: its rows would lie under this one's styles.
          //
          news.set("Haprion", new Map([["release", "has been updated"]]));
          tell();
          return;
        }
        page().dataset.panel = time;
        if (fresh.dataset.seconds) page().dataset.seconds = fresh.dataset.seconds;
        apply(fresh, chosen);
      })
      .catch((error) => {
        if (ui.superseded(error)) return;
        failed += 1;
        ui.stale(true);
      })
      .finally(() => {
        if (interval()) later(Math.min(interval() * 2 ** Math.min(failed, 4), Math.max(LONGEST, interval())));
      });

  const refresh = () => {
    // A hidden tab is nobody watching; it asks when it is looked at again.
    if (document.hidden) return;
    ask(window.location.href);
  };

  const address = () => {
    const asked = new URLSearchParams();
    new FormData(controls()).forEach((value, key) => {
      const text = String(value).trim();
      if (text && !(key === "time" && text === "now")) asked.append(key, text);
    });
    if (opened()) asked.append("alarm", opened());
    const query = asked.toString();
    return query ? `/panel?${query}` : "/panel";
  };

  //
  // The address is the panel's memory: the way back from a proxy's page, and a
  // reload, come to the same filter and the same of *Now* and *Next*.
  //
  const choose = () => {
    window.clearTimeout(writing);
    const time = timeField().value;
    window.history.replaceState(null, "", address());
    const filtered = controls().elements.q.value.trim() || controls().querySelector("[name=with]:checked");
    document.querySelector("[data-panel-clear]").hidden = !filtered;
    document.querySelectorAll(".panel-lever button").forEach((button) => {
      button.setAttribute("aria-pressed", String(button.value === time));
    });
    ask(window.location.href, { time, chosen: true });
  };

  document.addEventListener("input", (event) => {
    if (event.target.name !== "q" || !event.target.closest("[data-panel-controls]")) return;
    window.clearTimeout(writing);
    writing = window.setTimeout(choose, WRITING);
  });
  document.addEventListener("change", (event) => {
    if (event.target.name === "with" && event.target.closest("[data-panel-controls]")) choose();
  });
  document.addEventListener("submit", (event) => {
    if (!event.target.matches("[data-panel-controls]")) return;
    event.preventDefault();
    const pressed = event.submitter;
    if (pressed && pressed.dataset.panelAlarm) {
      window_(pressed.dataset.panelAlarm === opened() ? "" : pressed.dataset.panelAlarm);
      remember();
      return;
    }
    if (pressed && pressed.name === "time") timeField().value = pressed.value;
    choose();
  });
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element) || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const clear = event.target.closest("[data-panel-clear]");
    const close = event.target.closest("[data-panel-close]");
    const button = event.target.closest("[data-panel-show]");
    if (clear) {
      event.preventDefault();
      controls().elements.q.value = "";
      controls().querySelectorAll("[name=with]").forEach((box) => {
        box.checked = false;
      });
      controls().elements.q.focus({ preventScroll: true });
      choose();
    } else if (close) {
      event.preventDefault();
      const was = document.querySelector(`[data-panel-alarm="${opened()}"]`);
      window_("");
      remember();
      was?.focus({ preventScroll: true });
    } else if (button) {
      if (button.textContent === "Reload") window.location.reload();
      else show(button.dataset.panelShow);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && interval()) later(0);
  });

  const start = () => {
    if (!page()) return;
    racksIn(document).forEach((rack) => {
      seen.set(rack.dataset.panelRack, known(rack));
      newest.set(rack.dataset.panelRack, rack.cloneNode(true));
    });
    if (interval()) later(interval());
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
