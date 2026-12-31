(() => {
  //
  // A page with something moving on it - a job queued or running, a restore
  // under way, a certificate being issued - used to reload itself every few
  // seconds until it was done. Each reload blanked the page and drew it again:
  // it blinked, closed the diagnostics somebody had opened to read why a job
  // failed, and threw away a form half filled in.
  //
  // So the page asks for its own address again and swaps in the content the
  // server rendered, and nothing else. The server still does all the reading;
  // nothing here knows what a job or a certificate is. The meta refresh stays
  // inside <noscript>, so a browser without JavaScript gets the reload it
  // always had.
  //
  // What the reader did to the page is carried over: a <details> they opened
  // stays open, and a field they typed into keeps what they typed. While the
  // cursor is in a field the swap waits, since replacing it would take the
  // field from under their fingers.
  //
  // A page that comes back in another shape - a redirect, a session that
  // expired into the login form - is not patched up. That page is reloaded.
  //
  // The rule for every page script (review 26-10-24, 04-07, 04-11): what it
  // wires on the page it wires again on REDRAWN, since everything in <main>
  // is new after it; and a script that swaps a region itself carries over what
  // the reader chose in it, as `carry` below does here. The event comes from what
  // is new: <main> here, the drawer in drawer.js. Only that part is wired, or
  // what stands beside it would answer each click twice.
  //
  const REDRAWN = "haprion:redrawn";
  const FIELDS = "input:not([type=hidden]), textarea, select";
  const WAIT = 1000;

  //
  // Fields the reader has changed since the page was drawn, by what they
  // belong to: the form's identity, the field's name and which of that name it
  // is. A box or a radio button is known by its value instead: it stands for a
  // row, and a row gone from above it moved the tick to another address or
  // server (review 26-12-23, R51). One whose row is gone goes with it.
  //
  // A form is known by where it posts and what its hidden fields say it is
  // about - the cluster, the operation, the certificate - or by `data-keep`
  // where the page names it outright. Not by its position: the backup page
  // drops a cluster's forms while that cluster has a job and draws them again
  // when it is done, and a value typed for one cluster then landed in the next
  // cluster's form, under that cluster's hidden fields (review 2026-09-28 F04).
  // A form that is no longer on the page takes its values with it.
  //
  // The token and the request key are drawn new with every page, so they say
  // nothing about which form this is.
  //
  const VOLATILE = new Set(["csrf_token", "idempotency_key"]);
  const touched = new Set();

  const identity = (form) => {
    if (form.dataset.keep) return `keep:${form.dataset.keep}`;
    const hidden = Array.from(form.querySelectorAll("input[type=hidden]"))
      .filter((input) => input.name && !VOLATILE.has(input.name))
      .map((input) => `${input.name}=${input.value}`);
    return JSON.stringify([form.getAttribute("action") || "", ...hidden]);
  };

  const chosenBy = (field) => (field.type === "checkbox" || field.type === "radio" ? field.value : null);
  const alike = (scope, name, value) =>
    Array.from(scope.querySelectorAll(FIELDS)).filter((other) => other.name === name && chosenBy(other) === value);

  // What is redrawn as one: the page, or the drawer beside it.
  const REGION = "main, [data-drawer-content]";
  const page = () => document.querySelector("main");

  const place = (field) => {
    const region = field.closest(REGION);
    const form = field.form || field.closest("form");
    const scope = form || region;
    const value = chosenBy(field);
    const index = scope ? alike(scope, field.name, value).indexOf(field) : -1;
    if (!form) return JSON.stringify([null, 0, field.name, value, index]);
    const id = identity(form);
    const twins = region ? Array.from(region.querySelectorAll("form")).filter((other) => identity(other) === id) : [];
    return JSON.stringify([id, twins.indexOf(form), field.name, value, index]);
  };

  const find = (root, key) => {
    const [id, twin, name, value, index] = JSON.parse(key);
    const scope =
      id === null ? root : Array.from(root.querySelectorAll("form")).filter((form) => identity(form) === id)[twin];
    if (!scope) return null;
    return alike(scope, name, value)[index] || null;
  };

  const remember = (event) => {
    const field = event.target;
    if (!field.matches || !field.matches(FIELDS) || !field.name || !field.closest(REGION)) return;
    touched.add(place(field));
  };
  document.addEventListener("input", remember);
  document.addEventListener("change", remember);

  const typing = (here) => {
    const active = document.activeElement;
    return Boolean(active && active.matches && active.matches(FIELDS) && here && here.contains(active));
  };

  //
  // A file chosen in a form cannot be given to a new field - a browser lets a
  // script clear a file field and nothing else - but the field itself can be
  // moved, and a field moved within its page keeps its file. So the field
  // that holds one takes the place of its twin in the new content, with the
  // state the new content gives it. Waiting instead for as long as a file is
  // held left a form whose job had ended with its button still off (review
  // 26-12-03, U5).
  //
  const FILE = "input[type=file]";
  const held = (here, fresh) =>
    Array.from(here.querySelectorAll(FILE))
      .filter((field) => field.files.length > 0 && field.name)
      .map((field) => [field, find(fresh, place(field))])
      .filter(([, twin]) => twin && twin.type === "file");

  const carry = (here, fresh) => {
    //
    // Keyed where the page names them (a job's diagnostics), otherwise by
    // position, and by position only when the count still matches - a folded
    // list that gained a row would open the wrong one.
    //
    const keyed = new Map(
      Array.from(here.querySelectorAll("details[data-keep]"), (details) => [details.dataset.keep, details.open]),
    );
    fresh.querySelectorAll("details[data-keep]").forEach((details) => {
      if (keyed.has(details.dataset.keep)) details.open = keyed.get(details.dataset.keep);
    });
    const open = Array.from(here.querySelectorAll("details:not([data-keep])"), (details) => details.open);
    const folds = fresh.querySelectorAll("details:not([data-keep])");
    if (folds.length === open.length) {
      folds.forEach((details, index) => {
        details.open = open[index];
      });
    }
    touched.forEach((key) => {
      const was = find(here, key);
      const now = find(fresh, key);
      if (!was || !now || was.type !== now.type || was.type === "file") return;
      if (was.type === "checkbox" || was.type === "radio") now.checked = was.checked;
      else now.value = was.value;
    });
  };

  //
  // Where the keyboard is, as a way to find the same thing in the new content;
  // null when it is nowhere in the page's own (review 26-12-23, U2). Without
  // it every redraw put the reader back at the top of the page. What it was on
  // is known as `carry` knows it: a fold by the name the page gives it, a
  // button by its form, a link by where it goes - and only when that names one
  // thing before and after, never by a place in a list, which would put the
  // keyboard on another job. Something no longer there takes the focus with it.
  //
  const focusOf = (here) => {
    const active = document.activeElement;
    if (!active || !here.contains(active)) return null;
    if (active.matches("summary")) {
      const { keep } = active.parentElement.dataset;
      if (keep) return (root) => root.querySelector(`details[data-keep="${CSS.escape(keep)}"] > summary`);
    }
    if (active.id) return (root) => root.querySelector(`#${CSS.escape(active.id)}`);
    const only = (selector, alike) => {
      const find = (root) => {
        const found = Array.from(root.querySelectorAll(selector)).filter(alike);
        return found.length === 1 ? found[0] : null;
      };
      return find(here) ? find : null;
    };
    const text = active.textContent.trim();
    if (active.matches("button") && active.form) {
      const id = identity(active.form);
      return only(
        "button",
        (button) =>
          button.form &&
          identity(button.form) === id &&
          button.name === active.name &&
          button.value === active.value &&
          button.textContent.trim() === text,
      );
    }
    if (active.matches("a[href]")) {
      const href = active.getAttribute("href");
      return only("a[href]", (link) => link.getAttribute("href") === href && link.textContent.trim() === text);
    }
    return null;
  };

  //
  // An open dialog is a decision being made - the dashboard's Publish & deploy
  // lists what goes out and takes a comment (B257). Swapping the page would
  // close it under the reader, so the swap waits for it as it waits for a
  // field.
  //
  const deciding = (here) => Boolean(here && here.querySelector("dialog[open]"));

  //
  // A request the page's own script has in flight marks its form
  // `aria-busy`: its answer is written into elements this swap would replace
  // (review 26-12-03, N1), so the swap waits for it as for a field.
  //
  const busy = (here) => Boolean(here && here.querySelector('[aria-busy="true"]'));

  const inUse = (here) => typing(here) || deciding(here) || busy(here);
  const settled = (region) =>
    new Promise((resolve) => {
      const check = () => (inUse(region()) ? window.setTimeout(check, WAIT) : resolve());
      check();
    });

  //
  // `put` swaps the new content in and returns where it then is; what the
  // reader did in the old goes with it.
  //
  const renew = (here, fresh, put) => {
    fresh.querySelectorAll("script").forEach((script) => script.remove());
    carry(here, fresh);
    const files = held(here, fresh);
    const focused = focusOf(here);
    const there = put();
    files.forEach(([field, twin]) => {
      field.disabled = twin.disabled;
      twin.replaceWith(field);
    });
    focused?.(there)?.focus({ preventScroll: true });
  };

  //
  // A manager out of reach for a moment - the web restarting under an update,
  // a network that dropped - answered the redraw with a 502, a 503 or no
  // answer at all, and the page reloaded into the browser's error page: the
  // last reading of the nodes, the one worth having while something is wrong,
  // was gone (review 26-12-01, U1). Those keep the page and say how old it is,
  // and the redraw asks again, less often each time, until the manager
  // answers. A session that ended, or a page that came back as another, still
  // reloads: that answer is the page to show.
  //
  const UNREACHABLE = new Set([502, 503, 504]);
  const LONGEST = 60000;
  class Unreachable extends Error {}
  let drawnAt = new Date();
  let retry = 0;

  // For a script that keeps its page current itself (panel.js): the server answered.
  const heard = () => {
    drawnAt = new Date();
    stale(false);
  };

  const stale = (show) => {
    let note = document.querySelector("[data-live-stale]");
    if (!show) {
      if (note) note.remove();
      return;
    }
    if (!note) {
      note = document.createElement("p");
      note.className = "live-stale";
      note.setAttribute("role", "status");
      note.dataset.liveStale = "";
      note.appendChild(document.createElement("small"));
      const brand = document.querySelector(".app-topbar .brand");
      if (brand) brand.after(note);
      else document.body.appendChild(note);
    }
    note.firstChild.textContent = `Not updated since ${drawnAt.toLocaleTimeString("en-GB", { hour12: false })}`;
  };

  // Keep the link itself. It may have focus, or be where a drawer returns it.
  const updateChanges = (parsed) => {
    const link = document.querySelector(".frame-changes");
    const fresh = parsed.querySelector(".frame-changes");
    if (link && fresh) {
      link.className = fresh.className;
      link.querySelector("small").textContent = fresh.querySelector("small").textContent;
    }
  };

  //
  // Resolves with the page that came back, once it is on the screen. Never
  // resolves when it had to reload instead; while the manager cannot be
  // reached it resolves once it can.
  //
  const attempt = () =>
    settled(page)
      .then(() =>
        //
        // No answer, one that breaks while it is read - the web restarting in
        // the middle of it (review 26-12-03, U7) - and one that does not end
        // are all the manager out of reach.
        //
        window.haproxyUi
          .ask(window.location.href, { headers: { Accept: "text/html" }, limit: window.haproxyUi.BACKGROUND })
          .catch(() => {
            throw new Unreachable("no answer");
          }),
      )
      .then((response) => {
        if (UNREACHABLE.has(response.status)) throw new Unreachable(String(response.status));
        if (!response.ok || response.redirected) throw new Error(String(response.status));
        //
        // Asked again when the answer is in (review 2026-10-20, U1): the
        // reader may have gone into a field or opened a dialog while it was on
        // its way. That answer is then older than what they are doing, so it
        // is dropped and the page asked again once they are done.
        //
        if (inUse(page())) return attempt();
        const parsed = response.page();
        const fresh = parsed.querySelector("main");
        const here = page();
        if (!fresh || !here || parsed.title !== document.title) throw new Error("shape");
        //
        // The answer comes from another release than the page on the screen:
        // its content would sit under this release's styles and scripts, which
        // is a layout that looks broken. That page is reloaded, and a reload
        // brings both (review 26-12-03, U7).
        //
        if (parsed.documentElement.dataset.asset !== document.documentElement.dataset.asset) throw new Error("release");
        const scrolled = window.scrollY;
        renew(here, fresh, () => {
          here.replaceWith(fresh);
          return fresh;
        });
        updateChanges(parsed);
        if (window.scrollY !== scrolled) window.scrollTo(0, scrolled);
        //
        // The head is not swapped, but its marker says whether the page is
        // still moving, and it should say what the new content says.
        //
        const marker = 'meta[name="haproxy-live"]';
        const kept = document.head.querySelector(marker);
        const now = parsed.head.querySelector(marker);
        if (kept) kept.remove();
        if (now) document.head.appendChild(document.importNode(now, false));
        fresh.dispatchEvent(new CustomEvent(REDRAWN, { bubbles: true }));
        return parsed;
      });

  const redraw = () =>
    attempt()
      .then((parsed) => {
        drawnAt = new Date();
        retry = 0;
        stale(false);
        return parsed;
      })
      .catch((error) => {
        if (!(error instanceof Unreachable)) {
          return new Promise(() => {
            window.location.reload();
          });
        }
        stale(true);
        retry = Math.min(LONGEST, retry ? retry * 2 : every(document) || 3000);
        return new Promise((resolve) => {
          window.setTimeout(() => resolve(redraw()), retry);
        });
      });

  //
  // A page that should keep itself current says how often in its head, as
  // `<meta name="haproxy-live" content="seconds">`, and the page that comes
  // back decides whether to go on: when the server stops drawing the marker,
  // there is nothing left to wait for. A hidden tab is nobody watching; it is
  // asked again when it comes back.
  //
  const every = (doc) => {
    const marker = doc.querySelector('meta[name="haproxy-live"]');
    const seconds = marker ? Number(marker.content) : 0;
    return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 0;
  };

  window.haproxyUi = Object.assign(window.haproxyUi || {}, {
    redraw,
    REDRAWN,
    focusOf,
    answered: heard,
    stale,
    updateChanges,
    // For the drawer, which follows its page as this follows the one behind it.
    every,
    inUse,
    settled,
    renew,
    UNREACHABLE,
  });

  const follow = (delay) => {
    if (!delay) return;
    window.setTimeout(() => {
      if (document.hidden) {
        follow(delay);
        return;
      }
      redraw().then((parsed) => follow(every(parsed)));
    }, delay);
  };

  //
  // A page that answers a form is at the address the form posted to. Asking
  // that address again is a GET it does not answer, and the reload that
  // follows sends the form a second time - a second job under the same
  // request key, and gone from the screen whatever the answer showed once,
  // such as a receiver's new password (26-10-14). Such a page keeps still.
  //
  const answered = document.documentElement.hasAttribute("data-answered");

  window.addEventListener("DOMContentLoaded", () => follow(answered ? 0 : every(document)));
})();
