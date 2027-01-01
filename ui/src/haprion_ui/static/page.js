(() => {
  //
  // What the markup asks for by attribute rather than by inline style or
  // inline script, which the page's Content-Security-Policy refuses (review
  // 26-10-13, S2). Style set through the DOM is not inline style, so a
  // position computed on the server travels as a number and is put in place
  // here.
  //
  // data-top / data-left: a percentage, as the traffic card's scale and axis
  // use it. Applied on load and to whatever a redraw swaps in.
  //
  const SIDES = [
    ["top", "top"],
    ["left", "left"],
  ];

  const place = (root) => {
    SIDES.forEach(([key, side]) => {
      const marked = root.matches && root.matches(`[data-${key}]`) ? [root] : [];
      marked.concat(Array.from(root.querySelectorAll(`[data-${key}]`))).forEach((element) => {
        const share = Number.parseFloat(element.dataset[key]);
        if (Number.isFinite(share)) element.style[side] = `${share}%`;
      });
    });
  };

  //
  // data-submit-on-change: a select that submits its form when chosen, as a
  // filter or a provider list does. Delegated, so a redrawn form keeps it.
  //
  document.addEventListener("change", (event) => {
    const field = event.target;
    if (field instanceof HTMLSelectElement && field.hasAttribute("data-submit-on-change") && field.form) {
      if (field.form.hasAttribute("data-drawer")) field.form.requestSubmit();
      else field.form.submit();
    }
  });

  //
  // data-select-on-focus: a field that comes filled in with a proposal. It is
  // selected when it is reached, so what somebody types takes its place; once
  // they have written their own, a visit leaves the text as it is.
  //
  document.addEventListener("focusin", (event) => {
    const field = event.target;
    if (field instanceof HTMLInputElement && field.hasAttribute("data-select-on-focus") && field.value === field.defaultValue) {
      field.select();
    }
  });

  //
  // data-keep-place: a form whose answer redirects back to this page, which
  // would otherwise arrive at its top - Protection review's Accept and Undo,
  // Back up now. The position is kept for the tab, with the path it was taken
  // on, and read once by the next page: only the same page puts it back, so
  // a redirect elsewhere starts at the top as a new page should. Delegated, so
  // a redrawn form keeps it. A browser that refuses storage just starts at
  // the top. On a table it is the headings that sort it: WAF exceptions has
  // one table per proxy, and a click far down must not lead to the first.
  //
  const PLACE = "haprion.place";

  const keepPlace = () => {
    try {
      sessionStorage.setItem(PLACE, JSON.stringify({ path: location.pathname, y: window.scrollY }));
    } catch (error) {
      // Storage refused: the page arrives at its top, as without this.
    }
  };

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (form instanceof HTMLFormElement && form.hasAttribute("data-keep-place")) keepPlace();
  });

  document.addEventListener("click", (event) => {
    // A click that opens another tab leaves this page where it is.
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (event.target instanceof Element && event.target.closest("table[data-keep-place] .sort-link")) keepPlace();
  });

  const putBack = () => {
    let kept = null;
    try {
      kept = JSON.parse(sessionStorage.getItem(PLACE) || "null");
      sessionStorage.removeItem(PLACE);
    } catch (error) {
      return;
    }
    if (kept && kept.path === location.pathname && Number.isFinite(kept.y)) {
      window.scrollTo(0, kept.y);
    }
  };

  //
  // data-ask-first: a form somebody may have written in for long. Sent after
  // the session had ended it was answered with the sign-in page, and what was
  // written was gone. So whether they still are signed in is asked first, and
  // while they are not, nothing is sent and the form says so. The key it is
  // sent with belongs to the session, so after signing in again, in another
  // tab, the new one is put in its place.
  //
  // Taken before anybody else hears of the submit: what the page does with one
  // it does with the one that is sent.
  //
  let answered = null;
  let asking = false;

  const unsent = (form, button, why) => {
    const holder = (button?.closest("form") || form).querySelector("[data-unsent]");
    holder?.querySelectorAll("[data-unsent-why]").forEach((line) => {
      line.hidden = line.dataset.unsentWhy !== why;
    });
    if (why) holder?.scrollIntoView({ block: "nearest" });
  };

  document.addEventListener("submit", async (event) => {
    const form = event.target;
    const ask = window.haproxyUi?.ask;
    if (!(form instanceof HTMLFormElement) || !form.hasAttribute("data-ask-first") || !ask || answered === form) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (asking) return;
    asking = true;
    const button = event.submitter;
    let why = "";
    try {
      const answer = await ask("/session", { headers: { Accept: "application/json" }, limit: window.haproxyUi.BACKGROUND });
      const { username, csrf_token: key } = answer.ok ? answer.json() : {};
      if (answer.status === 401) why = "signed-out";
      else if (!username || !key) why = "no-answer";
      // What one person wrote is not saved as another's, who signed in in another tab.
      else if (username !== document.documentElement.dataset.account) why = "another";
      else {
        document.querySelectorAll("input[type=hidden][name=csrf_token]").forEach((field) => {
          field.value = key;
        });
      }
    } catch (error) {
      why = "no-answer";
    } finally {
      asking = false;
    }
    unsent(form, button, why);
    if (why || !form.isConnected) return;
    answered = form;
    try {
      form.requestSubmit(button?.isConnected ? button : undefined);
    } finally {
      answered = null;
    }
  }, true);

  //
  // data-submit-when-changed: a form whose submit button stays greyed while
  // every field holds what the page drew, or a required one is empty - saving
  // it would change nothing (26-11-29, *Save certificate* on a BMC). The
  // button is drawn live and greyed here once the page has loaded, so without
  // script it posts as it always did; the server answers an unchanged form
  // with nothing done.
  //
  const wireChangeForms = ({ target }) => {
    target.querySelectorAll("form[data-submit-when-changed]").forEach((form) => {
      const fields = Array.from(form.querySelectorAll("select[name], input[name]")).filter(
        (field) => field.type !== "hidden",
      );
      const submit = form.querySelector('button[type="submit"]');
      if (!submit || !fields.length) return;
      //
      // What the server drew, not what the browser put back on a return to
      // the page: a restored choice is still a change.
      //
      const drawnValue = (field) => {
        if (field instanceof HTMLSelectElement) {
          const drawnOption = Array.from(field.options).find((option) => option.defaultSelected);
          return drawnOption ? drawnOption.value : field.options.length ? field.options[0].value : "";
        }
        return field.defaultValue;
      };
      const drawn = fields.map(drawnValue);
      const update = () => {
        const changed = fields.some((field, index) => field.value !== drawn[index]);
        const filled = fields.every((field) => !field.required || field.value !== "");
        submit.disabled = !(changed && filled);
      };
      fields.forEach((field) => {
        field.addEventListener("change", update);
        field.addEventListener("input", update);
      });
      update();
    });
  };

  //
  // The forms are new elements after a redraw, and what the reader changed in
  // them has been carried over, so the button is judged again.
  //
  document.addEventListener("haprion:redrawn", wireChangeForms);

  window.addEventListener("DOMContentLoaded", (event) => {
    putBack();
    place(document);
    wireChangeForms(event);
    new MutationObserver((changes) => {
      changes.forEach((change) => {
        change.addedNodes.forEach((node) => {
          if (node instanceof Element) place(node);
        });
      });
    }).observe(document.body, { childList: true, subtree: true });
  });
})();
