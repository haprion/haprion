(() => {
  "use strict";

  // Outside main, so a live redraw leaves the drawer and its focus alone.
  const drawer = document.querySelector(".frame-drawer");
  const content = drawer.querySelector("[data-drawer-content]");
  const close = drawer.querySelector("[data-close]");
  const channel = window.haproxyUi.channel();
  let opener;
  let written = false;
  //
  // What was asked for last. An answer waits for its scripts, and by then the
  // drawer may have been closed or be about something else.
  //
  let turn = 0;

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

  const put = (children, from) => {
    // Another kind of the same form has what was written in the first.
    const further = content.contains(from);
    if (!further) opener = from;
    written = further && written;
    content.replaceChildren(...children);
    if (!drawer.open) drawer.show();
    drawer.scrollTop = 0;
    content.dispatchEvent(new CustomEvent(window.haproxyUi.REDRAWN, { bubbles: true }));
    (content.querySelector("[autofocus]") || close).focus();
  };

  // All at once: a drawer opened again right away is not the one that was left.
  const leave = () => {
    drawer.close();
    turn += 1;
    channel.cancel();
    content.replaceChildren();
    // The opener is gone when the page was redrawn behind the drawer.
    if (opener.isConnected) opener.focus({ preventScroll: true });
  };

  // Shows the answer, or says that it is a page of its own.
  const show = async (answer, from, mine) => {
    const parsed = !answer.redirected && answer.page();
    const main = parsed && parsed.querySelector("main");
    if (!main || parsed.documentElement.dataset.asset !== document.documentElement.dataset.asset) return false;
    await Promise.all(named(parsed).filter((address) => !here.has(address.pathname)).map(load));
    if (mine !== turn) return true;
    main.querySelectorAll("script").forEach((script) => script.remove());
    window.haproxyUi.updateChanges(parsed);
    put(main.childNodes, from);
    return true;
  };

  //
  // A page with a job under way says so (live.js), and what waits for the job
  // is off until it has ended. It is followed here as on a page of its own,
  // with what was written and the files that were chosen.
  //
  const follow = (parsed, href, mine) => {
    const { ask, BACKGROUND, REDRAWN, UNREACHABLE, every, inUse, renew, settled, updateChanges } = window.haproxyUi;
    const delay = every(parsed);
    if (!delay) return;
    window.setTimeout(async () => {
      await settled(() => (mine === turn ? content : null));
      if (mine !== turn) return;
      const answer = document.hidden
        ? null
        : await ask(href, { headers: { Accept: "text/html" }, limit: BACKGROUND }).catch(() => null);
      if (mine !== turn) return;
      if (!answer || UNREACHABLE.has(answer.status) || inUse(content)) {
        follow(parsed, href, mine);
        return;
      }
      const page = answer.ok && !answer.redirected && answer.page();
      const main = page && page.querySelector("main");
      if (!main || page.title !== parsed.title || page.documentElement.dataset.asset !== parsed.documentElement.dataset.asset) {
        location.assign(href);
        return;
      }
      renew(content, main, () => {
        content.replaceChildren(...main.childNodes);
        return content;
      });
      updateChanges(page);
      content.dispatchEvent(new CustomEvent(REDRAWN, { bubbles: true }));
      follow(page, href, mine);
    }, delay);
  };

  // A change of form (for instance, a different kind of certificate) stays here too.
  const openPage = async (href, from) => {
    turn += 1;
    const mine = turn;
    try {
      const answer = await channel.ask(href);
      if (!answer.ok || !(await show(answer, from, mine))) location.assign(href);
      else if (mine === turn) follow(answer.page(), href, mine);
    } catch (error) {
      if (mine === turn && !window.haproxyUi.superseded(error)) location.assign(href);
    }
  };
  window.haproxyUi.openDrawer = openPage;

  document.addEventListener("click", (event) => {
    const link = event.target.closest("a[data-drawer]");
    if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    // A request already on the page may have left the log by the next read.
    if (link.hash && link.getAttribute("href") === link.hash) {
      turn += 1;
      channel.cancel();
      const detail = document.getElementById(link.hash.slice(1))?.cloneNode(true);
      if (!detail) return;
      detail.removeAttribute("id");
      put([detail], link);
      return;
    }
    openPage(link.href, link);
  });

  //
  // A button that asks before it does anything posts, and the question is the
  // answer. Only such a form is marked: the one that does it posts as always.
  //
  document.addEventListener("submit", async (event) => {
    const form = event.target.closest("form[data-drawer]");
    if (!form || event.defaultPrevented) return;
    event.preventDefault();
    if (form.method === "get") {
      const url = new URL(form.getAttribute("action") || "", location.href);
      url.search = new URLSearchParams(new FormData(form));
      openPage(url, form);
      return;
    }
    const button = event.submitter || form.querySelector("[type=submit]");
    const again = () => {
      form.removeAttribute("data-drawer");
      form.requestSubmit(event.submitter);
    };
    turn += 1;
    const mine = turn;
    try {
      const answer = await channel.ask(button.getAttribute("formaction") || form.getAttribute("action"), {
        method: "POST",
        body: new URLSearchParams(new FormData(form, event.submitter)),
      });
      if (answer.redirected) location.assign(answer.url);
      else if (!answer.ok || !(await show(answer, button, mine))) again();
    } catch (error) {
      if (mine === turn && !window.haproxyUi.superseded(error)) again();
    }
  });

  // What is asked for here is answered on the page behind, as its address is now.
  content.addEventListener("submit", ({ target }) => {
    target.querySelectorAll("input[data-return]").forEach((field) => {
      field.value = location.pathname + location.search;
    });
  });

  content.addEventListener("click", (event) => {
    const link = event.target.closest("a[href]:not([data-drawer], [download], [target])");
    if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    // Cancel leaves what was opened here, and the page it was opened from is still there.
    const stay = link.textContent.trim() === "Cancel" || link.pathname + link.search === location.pathname + location.search;
    if (stay) event.preventDefault();
    leave();
  });
  close.addEventListener("click", leave);
  // What is written here is left by Close or Cancel, never by a key that also shuts a list or a question.
  content.addEventListener("input", () => { written = true; });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && drawer.open && !document.querySelector("dialog:modal") && !written) leave();
  });
})();
