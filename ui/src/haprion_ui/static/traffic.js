(() => {
  //
  // The traffic card's reading of one bucket, and the range a reader marks.
  //
  // The readings were carried by SVG `<title>`, which is the browser's own
  // tooltip and correct in every way but two: it waits about a second before
  // it appears, and it is a floating box. A box wide enough to hold seven
  // figures cannot be placed anywhere over a card this size without covering
  // either the scale it is read against or the line it is read from - which is
  // how it was, at both ends of every window.
  //
  // So the figures are written into the row the card already has beneath the
  // line. It is where the window's own figures are printed, the numbers land
  // in the same place for every bucket - which is what makes two of them
  // comparable by eye - and nothing is covered by anything.
  //
  // The `<title>` elements are removed as this script takes over, and only
  // then. They are what a browser with the script blocked still shows, so they
  // stay in the markup - but where the row is doing the work, the browser's
  // own tooltip is the floating box this design removed, arriving a second
  // late over the line it covers.
  //
  const REGION = "[data-traffic-region]";

  const wire = (root) => {
    // Keep the links as the choice without script.
    const label = root.querySelector(".metrics-clusters label[hidden]");
    if (label) {
      const field = label.querySelector("select");
      field.addEventListener("change", () => follow(field.selectedOptions[0].dataset.href));
      const clusters = label.parentElement;
      clusters.className = "log-filters waf-filters";
      clusters.replaceChildren(label);
      label.hidden = false;
    }
    for (const card of root.querySelectorAll(".traffic-card")) {
      //
      // Once per card: the page's own swap and live.js's redraw both bring
      // new cards, and a card wired twice would answer each hover twice.
      //
      if (card.dataset.wired) continue;
      card.dataset.wired = "true";
      const svg = card.querySelector("svg");
      const row = card.querySelector(".traffic-figures");
      const label = card.querySelector(".traffic-scope-label");
      const note = card.querySelector(".traffic-scope-note");
      const picks = card.querySelectorAll(".traffic-pick");
      if (!svg || !row || !label) continue;

      for (const title of svg.querySelectorAll("title")) title.remove();

      //
      // What the page was rendered with: the window's figures, or a marked
      // range's. A hover is a look at something else and has to be able to put
      // this back exactly.
      //
      const values = new Map();
      for (const item of row.querySelectorAll("div")) {
        const name = item.querySelector("dt");
        const value = item.querySelector("dd");
        if (name && value) values.set(name.textContent.trim(), { value, held: value.innerHTML });
      }
      const rendered = label.textContent.trim();

      const show = (pick) => {
        //
        // A bucket inside the marked range answers with the range's own
        // figures, which are the ones already on the card. The reader marked
        // a stretch to ask about the stretch; replacing the answer with one
        // bucket's numbers the moment the pointer crosses the band takes the
        // answer away exactly where it is being read.
        //
        // Once both ends are marked, every bucket answers so (2026-10-05):
        // the range stays on the card until the next click or `clear`, and a
        // pointer resting on the line beside the band does not replace it.
        //
        const marks = new URLSearchParams(window.location.search);
        if (pick.dataset.selected || (marks.has("from") && marks.has("to"))) {
          restore();
          return;
        }
        let figures;
        try {
          figures = JSON.parse(pick.dataset.figures || "[]");
        } catch {
          return;
        }
        for (const [name, amount] of figures) {
          const found = values.get(name);
          if (!found) continue;
          found.value.textContent = amount === null ? "—" : String(amount);
        }
        label.textContent = pick.dataset.when || rendered;
        if (note) note.textContent = pick.dataset.note || "";
      };

      const restore = () => {
        for (const { value, held } of values.values()) value.innerHTML = held;
        label.textContent = rendered;
        if (note) note.textContent = "";
      };

      //
      // The box of the marks (B496, 8; 26-12-27): shown while the pointer is
      // on a bucket that a deploy, a VIP move or an outage covers, a line for
      // each of them. It stands still beside the mark, on the side with room.
      // The pointer has to cross the line to reach its links, so it stays a
      // moment after leaving the mark, for as long as the pointer is on the
      // box itself, and where the bucket crossed has only some of its lines.
      //
      const tip = card.querySelector(".deploy-tip");
      const lines = Array.from(tip ? tip.querySelectorAll("p") : []).map((line) => ({
        line,
        from: Number.parseFloat(line.dataset.start),
        to: Number.parseFloat(line.dataset.end),
      }));
      const wide = svg.viewBox.baseVal.width || 1;
      let hiding = 0;
      const hideTip = () => {
        window.clearTimeout(hiding);
        tip.hidden = true;
      };
      const hideSoon = () => {
        window.clearTimeout(hiding);
        hiding = window.setTimeout(hideTip, 600);
      };
      const showTip = (found, bucket) => {
        window.clearTimeout(hiding);
        if (!tip.hidden && found.every((mark) => !mark.line.hidden)) return;
        for (const mark of lines) mark.line.hidden = !found.includes(mark);
        //
        // Beside the whole of a narrow mark; beside the bucket pointed at
        // where the mark is wide, which has no side within reach.
        //
        let start = Math.min(...found.map((mark) => mark.from));
        let end = Math.max(...found.map((mark) => mark.to));
        if (end - start > 12) [start, end] = bucket;
        const before = start > 50;
        tip.style.left = `${before ? start : end}%`;
        tip.style.maxWidth = `calc(${before ? start : 100 - end}% - 8px)`;
        tip.classList.toggle("deploy-tip-before", before);
        tip.classList.toggle("deploy-tip-after", !before);
        tip.hidden = false;
      };
      const point = (pick) => {
        show(pick);
        const hit = pick.querySelector("rect");
        if (!hit || !lines.length) return;
        const left = (Number.parseFloat(hit.getAttribute("x")) / wide) * 100;
        const right = left + (Number.parseFloat(hit.getAttribute("width")) / wide) * 100;
        const middle = (left + right) / 2;
        const found = lines.filter((mark) => mark.from <= middle && middle <= mark.to);
        if (found.length) showTip(found, [left, right]);
        else if (!tip.hidden) hideSoon();
      };
      if (tip) {
        tip.addEventListener("pointerenter", () => window.clearTimeout(hiding));
        tip.addEventListener("pointerleave", hideSoon);
      }

      for (const pick of picks) {
        pick.addEventListener("pointerenter", () => point(pick));
        pick.addEventListener("focus", () => point(pick));
      }
      svg.addEventListener("pointerleave", () => {
        restore();
        if (tip && !tip.hidden) hideSoon();
      });
      svg.addEventListener("blur", restore, true);

      //
      // A figure that says its own piece: a total large enough to be printed
      // short. It answers in the note row, where every other reading on this
      // card answers.
      //
      // Listened for on the row, not on each figure: `restore` writes the
      // figures back as markup, which makes new elements - and a listener on
      // the old element was gone after the first look at the line (2026-10-05).
      //
      row.addEventListener("pointerover", (event) => {
        const said = event.target.closest("[data-note]");
        if (said && note) note.textContent = said.dataset.note || "";
      });
      row.addEventListener("pointerout", (event) => {
        const said = event.target.closest("[data-note]");
        if (said && !said.contains(event.relatedTarget)) restore();
      });
    }
  };

  //
  // Marking, and clearing, without reloading the page around the chart.
  //
  // The marks live in the address - that is what makes a range something you
  // can paste to somebody mid-incident - so every click here is a navigation,
  // and a navigation redraws the whole page and throws the reader back to the
  // top of it. Three clicks to measure a stretch meant three of those.
  //
  // So the click is answered by fetching the very same address and swapping
  // in the traffic regions the server rendered for it. The server still does
  // every sum: the figures come from `read_backend_totals` exactly as they do on
  // a full load, and nothing here recomputes them - a second implementation of
  // that arithmetic in the browser is a second answer that can drift.
  //
  // Without this script the links are plain links and behave as they always
  // did, which is the reason the marks are links in the first place.
  //
  //
  // `href` off an SVG `<a>` is an `SVGAnimatedString`, not a string - the
  // bucket links live inside the drawing, so reading the property produced
  // "[object SVGAnimatedString]" and navigated to it. The attribute is the
  // same text on both kinds of link, so it is what is read.
  //
  const address = (link) => link.getAttribute("href");

  //
  // The answers do not come back in the order they were asked for: All reads
  // every cluster's cards and a single cluster one's. Only the last choice is
  // drawn - an earlier one still on its way is cancelled, and one that arrives
  // anyway is dropped - so the page, the address and the history all say what
  // the reader chose last.
  //
  const choice = window.haproxyUi.channel();

  const swap = async (href, push) => {
    const answer = await choice.ask(href);
    if (!answer.ok) throw new Error(String(answer.status));
    const parsed = answer.page();
    const fresh = parsed.querySelectorAll(REGION);
    const here = document.querySelectorAll(REGION);
    //
    // Refused rather than patched up. An answer with no regions is a different
    // page - a session that expired into a login form - and the navigation it
    // falls back to shows whatever it is.
    //
    if (!fresh.length) throw new Error("shape");
    const metrics = document.querySelector(".metrics-strip");
    if (fresh.length === here.length) {
      here.forEach((region, index) => region.replaceWith(fresh[index]));
    } else {
      //
      // Metrics with all clusters, or one (26-11-14): the count changes, and
      // the swap that needed it to stay gave up and navigated - the page was
      // asked for twice and drawn whole. There the list holds nothing but the
      // clusters, so it is swapped as one. Anywhere else a changed count is
      // still a different page.
      //
      const freshList = parsed.querySelector(".cluster-list");
      const hereList = document.querySelector(".cluster-list");
      if (!metrics || !freshList || !hereList) throw new Error("shape");
      hereList.replaceWith(freshList);
    }
    //
    // The strip marks what is chosen; on Metrics the heading names the range.
    //
    //
    // The link the reader chose may hold the focus, and a replaced element
    // leaves it on the page's top: the same link in the new strip takes it
    // back, so a choice made with the keyboard is followed by the next Tab
    // from where it was made.
    //
    const focused = document.activeElement;
    const focusedIn = focused && focused.closest ? focused.closest(".page-ranges-sticky") : null;
    const focusedHref = focusedIn ? focused.getAttribute("href") : null;
    const focusedNav = focusedIn && focused.closest("nav") ? focused.closest("nav").getAttribute("aria-label") : null;
    for (const selector of metrics ? [".page-ranges-sticky", ".page-heading"] : [".page-ranges-sticky"]) {
      const freshPart = parsed.querySelector(selector);
      const herePart = document.querySelector(selector);
      if (freshPart && herePart) herePart.replaceWith(freshPart);
    }
    wire(document);
    if (focusedIn && focused.matches("select[name=cluster]")) {
      document.querySelector(".metrics-strip select")?.focus({ preventScroll: true });
    } else if (focusedIn) {
      const strip = document.querySelector(".page-ranges-sticky");
      const links = strip ? Array.from(strip.querySelectorAll("a")) : [];
      const same = links.find((link) => link.getAttribute("href") === focusedHref);
      const current = links.find(
        (link) => link.hasAttribute("aria-current") && link.closest("nav")?.getAttribute("aria-label") === focusedNav
      );
      const target = same || current;
      if (target) target.focus({ preventScroll: true });
    }
    if (parsed.title) document.title = parsed.title;
    if (push) history.pushState({ traffic: true }, "", href);
  };

  const follow = (href) => {
    swap(href, true).catch((error) => {
      if (window.haproxyUi.superseded(error)) return; // a later choice took over
      //
      // Anything unexpected - offline, a redirect to a login page, a shape
      // that no longer matches - falls back to the navigation this replaced.
      //
      window.location.href = href;
    });
  };

  document.addEventListener("click", (event) => {
    if (event.button !== 0 || event.defaultPrevented) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

    const pick = event.target.closest(".traffic-pick, .traffic-clear, .page-ranges a");
    if (pick) {
      event.preventDefault();
      follow(address(pick));
      return;
    }

    //
    // The third click clears the marked range, wherever it lands. It already
    // did inside the drawing - the link under every bucket carries "clear both
    // marks" once both are set - but a reader who has finished with a range
    // clicks it away somewhere in the page, not on a bucket.
    //
    // Only while a range is marked, because that is the only state this can
    // undo, and never over a link, a control, or a selection somebody is
    // making with the pointer: those already mean something.
    //
    const clear = document.querySelector(".traffic-clear");
    if (!clear) return;
    if (event.target.closest("a, button, input, select, textarea, summary, label, [role]")) return;
    if (String(window.getSelection() || "")) return;
    event.preventDefault();
    follow(address(clear));
  });

  //
  // The back button walks the marks back, which is the whole reason they are
  // in the address. Answered the same way as a click, so going back is as
  // still as going forward.
  //
  window.addEventListener("popstate", () => {
    swap(window.location.href, false).catch((error) => {
      if (!window.haproxyUi.superseded(error)) window.location.reload();
    });
  });

  //
  // live.js redraws <main> in place, cards and all (review 26-10-24, 04-07):
  // without this the hover stopped writing into the row and the browser's own
  // tooltips came back.
  //
  document.addEventListener("haprion:redrawn", (event) => wire(event.target));

  wire(document);
})();
