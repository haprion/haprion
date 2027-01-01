(() => {
  //
  // The panel kept current without being redrawn (B641).
  //
  // The versions before it are the machine's too, and are followed in the same way.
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
  // One proxy, open, is the same page with one rack and one row. What it shows
  // of the proxy is held as a row is; the text in *Test a path* is the
  // reader's until they press *Test*, and is in no address before that.
  //
  // What *Next* showed is remembered in the tab, so that the way to a proxy, to
  // the editor and back does not lose what happened meanwhile.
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
  const tried = () => document.querySelector("[data-panel-try]");
  const named = (names) => (names.length > 4 ? `${names.slice(0, 4).join(", ")} and ${names.length - 4} more` : names.join(", "));

  //
  // What has been said of each cluster, so that nothing is said twice, and the
  // newest answer for it, which is what *Show* shows.
  //
  const seen = new Map();
  const newest = new Map();
  const news = new Map();
  let latest = null;
  //
  // Whether the reader has asked for other rows - by the filter, or by *Now*
  // and *Next* - and no answer has shown them yet. It outlives a request that
  // failed, so that the next answer is still the one they asked for.
  //
  let wished = false;
  // And whether that was another filter.
  let sifted = false;
  // Or another time, which what is open in the drawer turns to as well.
  let turned = false;
  // Or it is no longer what the cable says, and could not be read anew yet.
  let owed = false;

  //
  // *Next*, and the newest version could not be read: the answer says nothing
  // of any proxy, so what stands on the page is left there.
  //
  const unread = (rack) => "unread" in rack.dataset;

  const known = (rack) => {
    const { newest: version, holder, ended, settings, stored } = rack.dataset;
    return { version, holder, ended, settings, stored };
  };

  const said = (cluster) => {
    if (!news.has(cluster)) news.set(cluster, new Map());
    return news.get(cluster);
  };

  //
  // What is only to be known is said for a while and then goes by itself, once
  // it has been looked at for that long: not in a hidden tab, and not from under
  // the pointer or the keyboard. A job that failed stands until it is answered,
  // and so does what there is something to press for: the new rows, with the
  // version they are of, and another release.
  //
  const BRIEFLY = 12_000;
  const passing = (lines) =>
    ["done", "vip", "since", ...(lines.has("rows") ? [] : ["version", "touches"])].filter((kind) => lines.has(kind));
  const leaving = new Map();
  const stay = (cluster) => {
    window.clearTimeout(leaving.get(cluster));
    leaving.delete(cluster);
  };
  const pass = () => {
    news.forEach((lines, cluster) => {
      if (!passing(lines).length || document.hidden) stay(cluster);
      else if (!leaving.has(cluster)) leaving.set(cluster, window.setTimeout(() => passed(cluster), BRIEFLY));
    });
  };
  const passed = (cluster) => {
    stay(cluster);
    const lines = said(cluster);
    const line = document.querySelector(`[data-panel-news-of="${CSS.escape(cluster)}"]`);
    if (!line?.matches(":hover, :focus-within")) passing(lines).forEach((kind) => lines.delete(kind));
    tell();
    keep();
  };

  //
  // What happened to a cluster between two answers.
  //
  const observe = (fresh) => {
    const cluster = fresh.dataset.panelRack;
    const before = seen.get(cluster);
    const now = known(fresh);
    if (unread(fresh) && before) ["version", "settings", "stored"].forEach((name) => (now[name] = before[name]));
    //
    // Nobody is known to hold the VIP: the rack says so itself, and the one
    // that held it is remembered, so that a move is said when it has a name.
    //
    seen.set(cluster, { ...now, holder: now.holder || (before ? before.holder : "") });
    if (!before) return;
    const lines = said(cluster);
    if (now.version && before.version && now.version !== before.version && !("newestMine" in fresh.dataset)) {
      lines.set("version", fresh.dataset.newestSaid);
      if (now.stored === undefined || before.stored === undefined) lines.delete("touches");
      else lines.set("touches", `, which ${now.stored !== before.stored ? "changes" : "does not change"} this proxy`);
    }
    if (now.holder && before.holder && now.holder !== before.holder) {
      lines.set("vip", `the VIP moved from ${before.holder} to ${now.holder}, which runs ${fresh.dataset.holderRuns}`);
    }
    if (now.ended && now.ended !== before.ended) {
      const well = "endedWell" in fresh.dataset;
      // One that failed stands beside the one that came after it; and a second one
      // that is done is said as long as the first, in the same words.
      lines.delete("done");
      lines.set(well ? "done" : "job", fresh.dataset.endedSaid);
      stay(cluster);
    }
  };

  //
  // How the rows of a rack are others than they were. On one page of several, a
  // row that is not there may only have moved to the page beside it.
  //
  const differ = (rack, { changed, removed, gone, come }) => {
    const filtered = Boolean(document.querySelector("[data-panel-clear]:not([hidden])"));
    const paged = Number(rack.dataset.pages) > 1;
    return [
      changed.length ? `changed: ${named(changed)}` : "",
      removed.length ? `removed: ${named(removed)}` : "",
      paged && (gone.length || come.length) ? "this page now lists other proxies" : "",
      !paged && gone.length ? `${filtered ? "no longer matches the filter" : "no longer there"}: ${named(gone)}` : "",
      !paged && come.length ? `${filtered ? "now matches the filter" : "new"}: ${named(come)}` : "",
    ].filter(Boolean);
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
      row.classList.toggle("is-left", !other && !(Number(fresh.dataset.pages) > 1));
      if (!other) gone.push(name);
      else if (other.dataset.settings !== row.dataset.settings) {
        const goes = "gone" in other.dataset && !("gone" in row.dataset);
        (goes ? removed : changed).push(other.dataset.by ? `${name} (${other.dataset.by})` : name);
      }
    });
    const come = Array.from(after.keys()).filter((name) => !shown.has(name));
    const parts = differ(fresh, { changed, removed, gone, come });
    if (!parts.length && here.dataset.settings !== fresh.dataset.settings) parts.push("changed, but not in a row shown here");
    if (parts.length) lines.set("rows", parts.join(" · "));
    else lines.delete("rows");
    //
    // The new rows are the ones it is said of now.
    //
    lines.delete("since");
  };

  // - Between two pages ---------------------------------------------------------

  const MEMORY = "haprion-panel";
  const PLACE = "haprion-panel-place";
  // Read by view.js as an address, and not as a record.
  const LAST = "haprion-panel-last";
  const WRITTEN = "haprion-panel-written";
  const stored = (key) => {
    try {
      return JSON.parse(window.sessionStorage.getItem(key)) || {};
    } catch {
      return {};
    }
  };
  const store = (key, value) => {
    try {
      window.sessionStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Full, or not allowed: the panel works, and has no memory.
    }
  };

  //
  // Which rows a rack lists: two readings of the same ones can be told apart
  // by who came and who went, and others cannot. The order may be one that was
  // remembered, and then the address does not have it.
  //
  const listing = () => {
    const here = new URL(window.location.href);
    ["alarm", "at", "path"].forEach((name) => here.searchParams.delete(name));
    const order = controls().elements.sort;
    if (order) {
      here.searchParams.delete("sort");
      if (order.value !== order.dataset.default) here.searchParams.append("sort", order.value);
    }
    return here.pathname + here.search;
  };

  const keep = () => {
    const memory = stored(MEMORY);
    racksIn(document).forEach((rack) => {
      const cluster = rack.dataset.panelRack;
      const before = memory[cluster] || {};
      const one = {
        ...before,
        open: page().dataset.open,
        seen: seen.get(cluster),
        lines: Array.from(news.get(cluster) || []).filter(([kind]) => kind !== "rows"),
      };
      if (isNext() && !wished && !unread(rack)) {
        const rows = Object.fromEntries(rowsIn(rack).map((row) => [row.dataset.panelRow, row.dataset.settings]));
        one.rows = { ...before.rows, ...rows };
        if (!page().dataset.open) Object.assign(one, { listing: listing(), names: Object.keys(rows) });
      }
      memory[cluster] = one;
    });
    store(MEMORY, memory);
  };

  //
  // What has happened to a cluster since the reader last saw it: another page
  // of the panel, or the editor, was in between. The rows are the new ones
  // already, so it is only said.
  //
  const recall = (rack) => {
    const cluster = rack.dataset.panelRack;
    const before = stored(MEMORY)[cluster];
    if (!before || !before.seen) {
      seen.set(cluster, known(rack));
      return;
    }
    const lines = said(cluster);
    const sameProxy = before.open === page().dataset.open;
    before.lines.forEach(([kind, words]) => {
      if (sameProxy || kind !== "touches") lines.set(kind, words);
    });
    //
    // Whether a version touches the proxy is told from the same proxy only.
    //
    seen.set(cluster, sameProxy ? before.seen : { ...before.seen, stored: undefined });
    observe(rack);
    if (!isNext() || !before.rows || unread(rack)) return;
    const rows = rowsIn(rack);
    const names = rows.map((row) => row.dataset.panelRow);
    const same = before.listing === listing();
    const other = rows.filter(
      ({ dataset }) => before.rows[dataset.panelRow] && before.rows[dataset.panelRow] !== dataset.settings && !("mine" in dataset),
    );
    const called = ({ dataset }) => (dataset.by ? `${dataset.panelRow} (${dataset.by})` : dataset.panelRow);
    const changed = other.filter((row) => !("gone" in row.dataset)).map(called);
    const removed = other.filter((row) => "gone" in row.dataset).map(called);
    const gone = same ? before.names.filter((name) => !names.includes(name)) : [];
    const come = same ? names.filter((name) => !before.names.includes(name)) : [];
    const parts = differ(rack, { changed, removed, gone, come });
    if (parts.length) lines.set("since", parts.join(" · "));
  };

  //
  // The page as it is left: what the way back from the classic view leads to,
  // and what is written under the proxy but not asked yet.
  //
  const leave = () => {
    const open = page().dataset.open;
    const here = new URL(window.location.href);
    ["alarm", "at"].forEach((name) => here.searchParams.delete(name));
    if (!open) {
      const placed = tops();
      store(PLACE, { listing: listing(), tops: placed });
      const edge = document.querySelector(".panel-fixed").getBoundingClientRect().bottom;
      const first = placed.find(([, , top]) => top >= edge);
      if (first) here.searchParams.set("at", `${first[0]}/${first[1]}`);
    }
    try {
      window.sessionStorage.setItem(LAST, here.pathname + here.search);
    } catch {
      // As `store`.
    }
    const text = tried()?.elements.path.value || "";
    store(WRITTEN, text === controls().elements.path?.value ? {} : { open, text });
  };
  const rewrite = () => {
    const { open, text } = stored(WRITTEN);
    if (text !== undefined && tried() && open === page().dataset.open) tried().elements.path.value = text;
  };

  const tops = () =>
    racksIn(document).flatMap((rack) =>
      rowsIn(rack).map((row) => [rack.dataset.panelRack, row.dataset.panelRow, row.getBoundingClientRect().top]),
    );

  //
  // Back to the rack, at the row the reader left by: it stands where it stood
  // in the window, and where it no longer is there, one beside it does.
  //
  const land = () => {
    const here = new URL(window.location.href);
    const at = here.searchParams.get("at");
    if (!at) return;
    here.searchParams.delete("at");
    window.history.replaceState(null, "", here);
    const [cluster, name] = at.split("/");
    const place = stored(PLACE);
    const left = place.listing === listing() ? place.tops : [];
    const find = (inRack, called) => {
      const rack = rackIn(document, inRack);
      return rack && rowsIn(rack).find((row) => row.dataset.panelRow === called);
    };
    const row = find(cluster, name);
    const [first] = left
      .filter(([inRack, called, top]) => top > 0 && top < window.innerHeight && find(inRack, called))
      .sort((one, other) => Number(other[0] === cluster && other[1] === name) - Number(one[0] === cluster && one[1] === name));
    if (first) window.scrollBy(0, find(first[0], first[1]).getBoundingClientRect().top - first[2]);
    else if (row) row.scrollIntoView({ block: "center" });
    row?.querySelector('[data-panel-part="name"]')?.focus({ preventScroll: true });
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
      const words = Array.from(lines)
        .filter(([kind]) => kind !== "touches")
        .map(([kind, one]) => (kind === "version" ? one + (lines.get("touches") || "") : one))
        .join(" · ");
      const [, text, button] = line.children;
      if (text.textContent !== words) {
        text.textContent = words;
        // Something else is said now, and has not been read yet.
        stay(cluster);
      }
      const does = lines.has("rows") ? "Show" : lines.has("release") ? "Reload" : "OK";
      if (button.textContent !== does) button.textContent = does;
    });
    pass();
  };

  //
  // Where the keyboard is among the rows: the row and the part of it, since
  // its words may be other ones afterwards.
  //
  const keyboardIn = (rows) => {
    const active = document.activeElement;
    //
    // A heading that was pressed is the same one the other way round.
    //
    const column = (link) => link.dataset.panelSort.replace("-", "");
    if (active?.matches("[data-panel-sort]")) {
      const was = column(active);
      return (root) => Array.from(root.querySelectorAll("[data-panel-sort]")).find((link) => column(link) === was);
    }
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

  // The key a form is sent with is another one in every answer, and nothing that is shown.
  const plain = (region) => region.innerHTML.replace(/name="idempotency_key" value="[^"]*"/g, "");
  const same = (here, fresh) => plain(here) === plain(fresh);
  const swap = (here, fresh) => {
    if (here && fresh && !same(here, fresh)) keeping(here, () => here.replaceChildren(...fresh.cloneNode(true).childNodes));
  };
  const live = (root, name) => root.querySelector(`[data-panel-live="${name}"]`);
  const withRow = (root) => Array.from(root.querySelectorAll("[data-panel-with-row]"));
  const follow = (fresh) => {
    withRow(document).forEach((region) => swap(region, live(fresh, region.dataset.panelLive)));
    const there = fresh.querySelector("[data-panel-try]");
    if (tried() && there) tried().hidden = there.hidden;
  };

  const head = (here, fresh) => {
    ["head", "deploy", "columns"].forEach((name) => swap(live(here, name), live(fresh, name)));
    here.classList.toggle("is-faded", fresh.classList.contains("is-faded"));
  };

  //
  // The lamps of a row that keeps its settings: the machine's state, and only
  // of the servers that are drawn. Another one is a setting. Of a server that
  // is not in the answer nothing is known any more, and its lamp says so.
  //
  const lamps = (row, other) => {
    const after = new Map(Array.from(other.querySelectorAll("[data-server]"), (lamp) => [lamp.dataset.server, lamp]));
    const regions = Array.from(other.querySelectorAll("[data-servers]"));
    row.querySelectorAll("[data-servers]").forEach((region) => {
      const twin = regions.find((one) => one.dataset.servers === region.dataset.servers);
      region.classList.toggle("is-old", !twin && !region.querySelector("[data-server]"));
      if (twin) {
        if (!same(region, twin)) region.replaceChildren(...twin.cloneNode(true).childNodes);
        return;
      }
      region.querySelectorAll("[data-server]").forEach((lamp) => {
        const now = after.get(lamp.dataset.server);
        if (!now) lamp.classList.add("is-old");
        else if (now.outerHTML !== lamp.outerHTML) lamp.replaceWith(now.cloneNode(true));
      });
    });
  };

  const rows = (here, fresh) => {
    swap(here.querySelector("[data-panel-rows]"), fresh.querySelector("[data-panel-rows]"));
    here.dataset.settings = fresh.dataset.settings;
    here.toggleAttribute("data-unread", unread(fresh));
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
        if (other.dataset.settings !== row.dataset.settings) lamps(row, other);
        else if (row.outerHTML !== other.outerHTML) row.replaceWith(other.cloneNode(true));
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
    stay(cluster);
    document.querySelector(`[data-panel-news-of="${CSS.escape(cluster)}"]`)?.remove();
    if (fresh && here) {
      turning(() => standing(() => {
        head(here, fresh);
        rows(here, fresh);
        if (latest) follow(latest);
      }));
    }
    keep();
  };

  //
  // An answer put on the page. `chosen` is one the reader asked for, by
  // writing in the filter or by changing between *Now* and *Next*: its rows are
  // shown as they are. What has happened since is said all the same.
  // Another filter is another list: the page stays where it is, and follows no
  // row to where that is among all that came back.
  //
  const apply = (fresh, chosen, filtered) => {
    const open = opened();
    if (!racksIn(fresh).some(unread)) latest = fresh;
    else if (chosen) latest = null;
    const placed = filtered ? (change) => change() : standing;
    placed(() => {
      ["alarms", "count", "review", "attention", "day", "notes", "tools", "back"].forEach((name) => swap(live(document, name), live(fresh, name)));
      window_(open);
      const box = document.querySelector("[data-panel-racks]");
      const none = box.querySelector("[data-panel-none]");
      const stillNone = fresh.querySelector("[data-panel-none]");
      if (none && !stillNone) none.remove();
      if (stillNone && !none) box.append(stillNone.cloneNode(true));
      const names = racksIn(fresh).map((rack) => rack.dataset.panelRack);
      racksIn(document).forEach((rack) => {
        if (!names.includes(rack.dataset.panelRack)) rack.remove();
      });
      racksIn(fresh).forEach((rack) => {
        const cluster = rack.dataset.panelRack;
        observe(rack);
        if (!unread(rack)) newest.set(cluster, rack);
        else if (chosen) newest.delete(cluster);
        const here = rackIn(document, cluster);
        if (!here) {
          box.append(rack.cloneNode(true));
          return;
        }
        head(here, rack);
        if (chosen || !isNext() || (unread(here) && !unread(rack))) {
          rows(here, rack);
          follow(fresh);
          said(cluster).delete("rows");
        } else if (unread(rack)) {
          if (asking) live(document, "answer").textContent = "The newest version could not be read, so the path was not tested.";
        } else {
          held(here, rack);
          compare(here, rack);
          //
          // The rows say what they did, and may still stand in another order:
          // by *Health* they are ordered by what their servers answer.
          //
          if (!said(cluster).has("rows")) rows(here, rack);
          if (tried()) answer(here, fresh);
        }
      });
    });
    asking = false;
    tell();
    keep();
  };

  //
  // The answer of *Test a path* is about the settings that are drawn. Where
  // they are no longer the ones that would be tested, the one that is there
  // stands, and a new question is met with why it cannot be answered.
  //
  let asking = false;
  const answer = (here, fresh) => {
    if (!said(here.dataset.panelRack).has("rows")) follow(fresh);
    else if (asking) {
      live(document, "answer").textContent = "The proxy has changed since it was drawn here. Press Show, and test the path on it as it is.";
    }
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

  //
  // Asked with the order the rows have here: another tab may have chosen
  // another since, and that is what is remembered. Only a click on a heading
  // is a choice, and the rest says that it is not.
  //
  let sorted = false;
  const ask = (address) => {
    window.clearTimeout(timer);
    let superseded = false;
    const to = new URL(address, window.location.href);
    const order = controls().elements.sort;
    if (order) to.searchParams.set("sort", order.value);
    const headers = { Accept: "text/html" };
    if (!sorted) headers["X-Haprion-Refresh"] = "1";
    return channel
      .ask(to.href, { headers, limit: ui.BACKGROUND })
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
        sorted = false;
        if (parsed.documentElement.dataset.asset !== document.documentElement.dataset.asset) {
          //
          // Another release answers: its rows would lie under this one's styles.
          //
          news.set("Haprion", new Map([["release", "has been updated"]]));
          tell();
          return;
        }
        if (questioned()) return;
        ui.updateChanges(parsed);
        page().dataset.panel = fresh.dataset.panel;
        if (fresh.dataset.seconds) page().dataset.seconds = fresh.dataset.seconds;
        const [chosen, filtered] = [wished, sifted];
        wished = sifted = false;
        turning(() => apply(fresh, chosen, filtered));
      })
      .catch((error) => {
        superseded = ui.superseded(error);
        if (superseded) return;
        failed += 1;
        ui.stale(true);
      })
      .finally(() => {
        // The one that took its place asks again when it is done.
        if (superseded || !interval()) return;
        later(Math.min(interval() * 2 ** Math.min(failed, 4), Math.max(LONGEST, interval())));
      });
  };

  //
  // While a version is asked about, what stands behind the question stays: the
  // form it sends is in a rack. What has come meanwhile is read as it closes.
  //
  const questioned = () => Boolean(document.querySelector("#version-confirm[open]"));
  document.addEventListener("close", (event) => {
    if (event.target.id === "version-confirm") later(0);
  }, true);

  const refresh = () => {
    // A hidden tab is nobody watching; it asks when it is looked at again.
    if (document.hidden || questioned()) return;
    ask(window.location.href);
  };

  //
  // What is open in the drawer, in the version the racks now show: what that
  // version changed, or the same part of the same proxy. Null where it has none.
  //
  const turnedTo = ({ href, pathname, searchParams }) => {
    const time = timeField().value;
    const version = pathname.match(/^\/history\/([^/]+)\/versions\/[^/]+$/);
    if (version) {
      const from = rackIn(document, version[1])?.querySelector('.version-actions a[href^="/history/"]');
      if (!from) return null;
      const to = new URL(from.href);
      // The reader went on from one proxy to all of the version.
      if (!searchParams.has("proxy")) to.searchParams.delete("proxy");
      return { href: to.href, from };
    }
    const part = pathname.match(/^\/panel\/[^/]+\/[^/]+\/(settings|yaml)$/);
    if (!part) return undefined;
    if (part[1] === "yaml" && !time.startsWith("-")) return null;
    const to = new URL(href);
    to.searchParams.delete("of");
    if (time === "now") to.searchParams.delete("time");
    else to.searchParams.set("time", time);
    return { href: to.href, from: opens(to) };
  };
  // What opens the same part of the same proxy on the page as it is now.
  const opens = ({ pathname, searchParams }) =>
    Array.from(document.querySelectorAll("[data-panel-rack] a[data-drawer], [data-panel-live=tools] a[data-drawer]")).find((link) => {
      const there = new URL(link.href);
      return there.pathname === pathname && there.searchParams.get("part") === searchParams.get("part");
    });

  //
  // What is read in the drawer is what the cable says, by itself too: where
  // what runs is another version, and where *Show* has shown the newest rows.
  // In *Next* a row that is held holds the drawer with it.
  //
  // What the page says of it, which is another when it is to be read again.
  // Empty for a page that is of no version, and while nothing can be read.
  //
  const spoken = () => {
    const open = ui.drawerShows();
    const [, kind, cluster] = open?.pathname.match(/^\/(history|panel)\/([^/]+)\//) || [];
    const rack = cluster && rackIn(document, cluster);
    if (!rack || unread(rack)) return "";
    if (kind === "history") return turnedTo(open)?.href || "";
    const link = opens(open);
    const version = isNext() ? "" : live(rack, "head").querySelector(".panel-source strong").textContent;
    return [version, link ? link.href + link.className + link.title : rack.dataset.settings].join(" ");
  };
  // Where it has gone from the page, its own says so: it is asked with what was drawn.
  const anew = (open) => {
    if (open.pathname.startsWith("/history/")) return turnedTo(open);
    const from = opens(open);
    return { href: from ? from.href : open.href, from };
  };
  const turning = (change) => {
    const before = spoken();
    change();
    const after = spoken();
    if (turned) {
      turned = owed = false;
      ui.turnDrawer(turnedTo);
    } else if (after && (owed || after !== before)) {
      owed = false;
      ui.turnDrawer(anew, true).then((done) => {
        owed ||= !done;
      });
    }
  };

  const address = () => {
    const asked = new URLSearchParams();
    new FormData(controls()).forEach((value, key) => {
      const text = String(value).trim();
      const usual = (key === "time" && text === "now") || (key === "sort" && text === controls().elements.sort.dataset.default);
      if (text && !usual) asked.append(key, text);
    });
    if (opened()) asked.append("alarm", opened());
    const query = asked.toString();
    const here = controls().getAttribute("action");
    return query ? `${here}?${query}` : here;
  };

  //
  // The address is the panel's memory: the way back from a proxy's page, and a
  // reload, come to the same filter and the same of *Now* and *Next*.
  //
  const choose = (sifts = true) => {
    sifted ||= sifts || writing !== null;
    window.clearTimeout(writing);
    writing = null;
    wished = true;
    const time = timeField().value;
    const earlier = time.startsWith("-");
    controls().querySelectorAll("[data-now-only]").forEach((box) => {
      box.disabled = earlier;
    });
    controls().querySelectorAll("[data-then]").forEach((label) => {
      label.textContent = earlier ? label.dataset.then : label.dataset.now;
      label.parentElement.title = earlier ? label.dataset.thenTitle : label.dataset.nowTitle;
    });
    window.history.replaceState(null, "", address());
    const clear = document.querySelector("[data-panel-clear]");
    if (clear) clear.hidden = !(controls().elements.q.value.trim() || controls().querySelector("[name=with]:checked:enabled"));
    document.querySelectorAll(".panel-lever button").forEach((button) => {
      button.setAttribute("aria-pressed", String(button.value === time));
    });
    ask(window.location.href);
  };

  document.addEventListener("input", (event) => {
    if (event.target.name !== "q" || !event.target.closest("[data-panel-controls]")) return;
    window.clearTimeout(writing);
    writing = window.setTimeout(() => choose(), WRITING);
  });
  document.addEventListener("change", (event) => {
    if (event.target.name === "with" && event.target.closest("[data-panel-controls]")) choose();
  });
  //
  // Only now is the path asked, and stands in the address. It is no wish for
  // other settings, so *Next* holds what it shows of the proxy as it does otherwise.
  //
  const test = () => {
    controls().elements.path.value = tried().elements.path.value.trim();
    window.history.replaceState(null, "", address());
    asking = true;
    ask(window.location.href);
  };

  document.addEventListener("submit", (event) => {
    if (event.target.matches("[data-panel-try]")) {
      event.preventDefault();
      test();
      return;
    }
    if (!event.target.matches("[data-panel-controls]")) return;
    event.preventDefault();
    const pressed = event.submitter;
    if (pressed && pressed.dataset.panelAlarm) {
      window_(pressed.dataset.panelAlarm === opened() ? "" : pressed.dataset.panelAlarm);
      remember();
      return;
    }
    const time = pressed && pressed.name === "time";
    if (time) {
      turned ||= timeField().value !== pressed.value;
      timeField().value = pressed.value;
    }
    choose(!time);
  });
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element) || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const clear = event.target.closest("[data-panel-clear]");
    const heading = event.target.closest("[data-panel-sort]");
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
    } else if (heading) {
      event.preventDefault();
      controls().elements.sort.value = heading.dataset.panelSort;
      sorted = true;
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
    pass();
    if (!document.hidden && interval()) later(0);
  });

  window.addEventListener("pagehide", () => {
    if (!page() || document.documentElement.hidden) return;
    if (writing) {
      // Written a moment ago, and not asked for yet.
      wished = true;
      window.history.replaceState(null, "", address());
    }
    keep();
    leave();
  });

  const start = () => {
    // The window is too narrow, and the classic view is on its way (view.js).
    if (!page() || document.documentElement.hidden) return;
    land();
    rewrite();
    racksIn(document).forEach((rack) => {
      recall(rack);
      newest.set(rack.dataset.panelRack, rack.cloneNode(true));
    });
    latest = page().cloneNode(true);
    tell();
    keep();
    if (interval()) later(interval());
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
