(() => {
  "use strict";

  //
  // One field on the object form has no meaning outside tcp, dns and syslog: the
  // port. It is disabled with its label hidden, and its example follows the
  // protocol (`5432` for tcp; `53` for dns and `514` for syslog, which is also
  // what an empty field means there).
  //
  // The browser is a convenience here and never the control. `build_document`
  // writes a port only for those three and the engine refuses one on http or
  // https, so a submission with the field re-enabled by hand is answered the
  // same way as any other object that does not parse.
  //
  const wire = () => {
    const protocol = document.querySelector("select[name='protocol']");
    const port = document.querySelector(".tcp-only input[name='tcp_port']");
    if (!protocol || !port) return;

    const label = port.closest(".tcp-only");
    const shapes = (label.dataset.protocol || "tcp").split(" ");
    const examples = Object.fromEntries(
      (port.dataset.placeholders || "").split(" ").filter(Boolean).map((pair) => pair.split(":")),
    );
    const apply = () => {
      port.disabled = !shapes.includes(protocol.value);
      if (examples[protocol.value]) port.placeholder = examples[protocol.value];
    };
    protocol.addEventListener("change", apply);
    apply();
  };

  //
  // How old a handshake to the backend may be is only a question when there is a
  // handshake. Greyed out for the reason the port and the balancing key are:
  // the field stays where it is and says the choice above decided it.
  //
  // The engine agrees, so the browser is again a convenience and not the
  // control - `build_document` writes no `tls` block at all for a plain HTTP
  // backend, and a policy re-enabled by hand has nothing to attach to.
  //
  //
  // The site's own terms are a question only where there is a handshake to
  // hold to them. Same `disabled` as the TCP port and the balancing key, and
  // the engine agrees: it refuses `tls` on anything but https rather than
  // ignoring it, so the browser is a convenience and not the control.
  //
  const wireListenTlsPolicy = () => {
    const protocol = document.querySelector("select[name='protocol']");
    const policy = document.querySelector("select[name='listen_tls_policy']");
    if (!protocol || !policy) return;

    const apply = () => {
      policy.disabled = protocol.value !== "https";
    };
    protocol.addEventListener("change", apply);
    apply();
  };

  const wireBackendTlsPolicy = () => {
    const tls = document.querySelector("select[name='backend_tls']");
    const policy = document.querySelector("select[name='backend_tls_policy']");
    if (!tls || !policy) return;

    const label = policy.closest("label");
    //
    // The CA a pool is verified against (B276): only with that choice.
    //
    const authority = document.querySelector("select[name='backend_tls_ca']");
    const authorityLabel = authority && authority.closest("label");
    const apply = () => {
      policy.disabled = !tls.value;
      if (label) label.hidden = !tls.value;
      if (authority) authority.disabled = tls.value !== "ca";
      if (authorityLabel) authorityLabel.hidden = tls.value !== "ca";
    };
    tls.addEventListener("change", apply);
    apply();
  };

  //
  // The PROXY header's warning, under its box only while it is ticked
  // (B279): a server that does not expect the header refuses every
  // connection, and that is said where the choice is made.
  //
  const wireProxyProtocol = () => {
    const box = document.querySelector("input[data-proxy-protocol]");
    const note = document.querySelector("[data-proxy-protocol-note]");
    if (!box || !note) return;
    const apply = () => {
      note.hidden = !box.checked;
    };
    box.addEventListener("change", apply);
    apply();
  };

  //
  // A dns listener nobody narrowed answers anyone who reaches it (B357): said
  // under the field, while it is so, and nothing is refused.
  //
  const wireOpenDns = () => {
    const protocol = document.querySelector("select[name='protocol']");
    const groups = document.querySelector("select[name='allow_from']");
    const ranges = document.querySelector("textarea[name='allow_ranges']");
    const note = document.querySelector("[data-open-dns-note]");
    if (!protocol || !groups || !ranges || !note) return;
    const apply = () => {
      const narrowed =
        Array.from(groups.selectedOptions).some((option) => option.value) ||
        ranges.value.trim() !== "";
      note.hidden = protocol.value !== "dns" || narrowed;
    };
    for (const field of [protocol, groups]) field.addEventListener("change", apply);
    ranges.addEventListener("input", apply);
    apply();
  };

  //
  // Nothing chosen under Reachable from is open to everyone (B513), which a
  // click on the last group's name gets to without a word: said under the
  // field while it is so. A dns listener has its own, more exact sentence above.
  //
  const wireOpenEverywhere = () => {
    const protocol = document.querySelector("select[name='protocol']");
    const groups = document.querySelector("select[name='allow_from']");
    const ranges = document.querySelector("textarea[name='allow_ranges']");
    const note = document.querySelector("[data-open-note]");
    if (!groups || !ranges || !note) return;
    const apply = () => {
      const narrowed =
        Array.from(groups.selectedOptions).some((option) => option.value) ||
        ranges.value.trim() !== "";
      note.hidden = narrowed || (protocol !== null && protocol.value === "dns");
    };
    for (const field of [protocol, groups]) if (field) field.addEventListener("change", apply);
    ranges.addEventListener("input", apply);
    apply();
  };

  //
  // The balancing key has nothing to name unless the algorithm hashes
  // something: `hdr` takes a header, `url_param` a query parameter, and the
  // engine refuses a key beside any other algorithm rather than ignoring it.
  // Greyed out for the same reason the port is - the field stays where it is
  // and says the choice above decided it.
  //
  const wireBalanceKey = () => {
    const balance = document.querySelector("select[name='balance']");
    const label = document.querySelector(".keyed-only");
    const key = label && label.querySelector("input[name='balance_key']");
    if (!balance || !key) return;

    const keyed = (label.dataset.balances || "").split(" ").filter(Boolean);
    const apply = () => {
      key.disabled = !keyed.includes(balance.value);
    };
    balance.addEventListener("change", apply);
    apply();
  };

  //
  // And the redirect's own choices - its match mode and its status code -
  // which mean nothing until there is a redirect. Both text fields have to
  // carry something before one is written, so both are watched - and `input`
  // rather than `change`, so the choices stop being greyed out as the location
  // is typed rather than when the field is finally left.
  //
  // The two choices wait for different things, because they are about
  // different fields. The match mode says how the path is read, so a path is
  // all it needs - waiting for the target as well would grey out the choice
  // while somebody is still deciding what the path is. The status code is the
  // answer sent to the target, and has nothing to mean until there is one.
  //
  const wireRedirectStatus = () => {
    const path = document.querySelector("input[name='redirect_path']");
    const location = document.querySelector("input[name='redirect_location']");
    const match = document.querySelector("select[name='redirect_match']");
    const status = document.querySelector("select[name='redirect_status']");
    if (!path || !location || !match || !status) return;

    const apply = () => {
      const written = path.value.trim();
      //
      // Dimmed, not disabled. A disabled select is not submitted at all, so
      // the form would fall back to its default - and for the match mode that
      // default is precisely the answer that makes this shape collide. A cue
      // that quietly changes what gets saved is worse than no cue.
      //
      match.classList.toggle("field-idle", !written);
      status.disabled = !(written && location.value.trim());
    };
    path.addEventListener("input", apply);
    location.addEventListener("input", apply);
    apply();
  };

  //
  // Where the reader was, and only for Validate. That button posts and answers
  // with the same page, so the thing that changed is the part they were looking
  // at when they pressed it, and starting at the top would lose it.
  //
  // Every other button leaves the form. Remembering the position for those was
  // a bug with a delay in it: the value was written on submit, never consumed
  // because the answer was a different page, and then picked up by the next
  // visit to the editor - which opened halfway down, at a position from an
  // earlier session, for somebody who had come to read the form from the start.
  //
  // So a submit that leaves clears it rather than setting it.
  //
  const POSITION = "object-form-scroll";

  //
  // The buttons that answer on this same page. Validate re-renders the form
  // with its verdict; Test health re-renders it with what the nodes just tried.
  // In both cases the reader is looking at something a long way down and the
  // answer arrives where they are looking, so the position is worth keeping.
  // Save, publish and discard leave the page, and a value they stored would be
  // consumed by an unrelated later visit instead.
  //
  // Test health was added to the form without being added here, which is how
  // pressing it threw the reader back to the top of a form they were reading
  // the bottom of. The list is held by a test rather than by memory.
  //
  const STAYS_ON_THIS_PAGE = ["check", "recheck"];

  const keepPosition = () => {
    const form = document.querySelector("form.preview-form");
    if (!form) return;

    form.addEventListener("submit", (event) => {
      //
      // A submit answered in the background never reloads, so a position
      // stored for it would be read by the next, unrelated visit instead.
      //
      if (event.defaultPrevented) return;
      const pressed = event.submitter && event.submitter.value;
      try {
        if (STAYS_ON_THIS_PAGE.includes(pressed)) {
          sessionStorage.setItem(POSITION, String(window.scrollY));
        } else {
          sessionStorage.removeItem(POSITION);
        }
      } catch (error) {
        // A browser that refuses storage still gets a working form.
      }
    });

    try {
      const saved = sessionStorage.getItem(POSITION);
      sessionStorage.removeItem(POSITION);
      if (saved !== null && Number.isFinite(Number(saved))) {
        window.scrollTo(0, Number(saved));
      }
    } catch (error) {
      // As above.
    }
  };

  //
  // "The VIP's own" names an address the reader cannot see, and which one it is
  // depends on the VIP chosen above. The address rides on each option, so the
  // label follows the choice instead of going stale the moment it is changed.
  //
  const wireOwnSource = () => {
    const vip = document.querySelector("select[name='vip']");
    const source = document.querySelector("select[name='source']");
    const own = source && source.querySelector("option[data-label]");
    if (!vip || !own) return;

    const apply = () => {
      const chosen = vip.options[vip.selectedIndex];
      const address = chosen
        ? chosen.dataset.source || (chosen.value ? "" : vip.dataset.defaultSource || "")
        : "";
      own.textContent = address ? `${own.dataset.label} — ${address}` : own.dataset.label;
    };
    vip.addEventListener("change", apply);
    apply();
  };

  //
  // Slow start has to outlast the check interval, and the hint that says so
  // named the interval the page was rendered with. Typing 10s into the field
  // directly above it left the sentence saying 2s until the form was posted -
  // a hint that describes a value the reader can see is wrong is worse than no
  // hint, because it is read as the rule rather than as a stale echo.
  //
  const wireSlowStartHint = () => {
    const interval = document.querySelector("input[name='health_interval']");
    const shown = document.querySelector(".slow-start-interval");
    if (!interval || !shown) return;

    const apply = () => {
      shown.textContent = interval.value.trim() || shown.dataset.default || "";
    };
    interval.addEventListener("input", apply);
    apply();
  };

  //
  // Fields and groups that belong to one shape only - `data-show-when` names the
  // choice and the values it holds for, such as `protocol:http https`. The page
  // arrives already right, rendered by the same rule; this follows the choice as
  // it is changed. One rule for all of them, so a new field that belongs to one
  // shape needs an attribute and not a function here. A field that depends on
  // two choices names both, separated by `;`, and is shown when both hold.
  //
  const conditions = (element) =>
    element.dataset.showWhen.split(";").map((condition) => {
      const [field, values] = condition.split(":");
      return [field, (values || "").split(" ")];
    });

  const wireShownWhen = () => {
    const shaped = Array.from(document.querySelectorAll("[data-show-when]"));
    const watched = new Set();
    const apply = () => {
      for (const element of shaped) {
        let shown = true;
        for (const [field, values] of conditions(element)) {
          const choice = document.querySelector(`select[name='${field}']`);
          if (choice && !values.includes(choice.value)) shown = false;
        }
        element.hidden = !shown;
      }
      //
      // A choice that has just been hidden is not left chosen: a dns object
      // offers dnsdist's balancing and a dns check (Fas 19a B5), so a list whose
      // option went away moves to its first one still offered - and says so to
      // whatever follows that list in turn.
      //
      for (const select of document.querySelectorAll("select")) {
        const chosen = select.selectedOptions[0];
        if (!chosen || !chosen.hidden) continue;
        const offered = Array.from(select.options).find((option) => !option.hidden);
        if (!offered) continue;
        select.value = offered.value;
        select.dispatchEvent(new Event("change"));
      }
    };
    for (const element of shaped) {
      for (const [field] of conditions(element)) {
        const choice = document.querySelector(`select[name='${field}']`);
        if (choice && !watched.has(choice)) {
          watched.add(choice);
          choice.addEventListener("change", apply);
        }
      }
    }
    apply();
  };

  //
  // A check offered as an object takes its protocol (B349, review 2026-10-22,
  // 7-3), as a syslog object was offered udp (Fas 19b B4): without one a
  // server that is gone is still sent its share - nothing answers a datagram,
  // and a pool with no check is never taken out of service. http and https
  // get an http check of `/` that takes 200-499: it proves the web server
  // answers, without a 401 or 404 on `/` marking the pool down and the
  // service 503 at its first deploy; somebody with a health page writes its
  // path and narrows the range. Over TLS when the pool's servers speak it.
  //
  // Only from `disabled`, or from a check this offered and nobody changed
  // since - a check somebody chose stays chosen - and only on the change, so
  // an object opened as it was written keeps what it says. A new object's
  // first pool arrives with the offer (`data-proposed`, the value offered).
  //
  const wireCheckProposal = () => {
    const protocol = document.querySelector("select[name='protocol']");
    const check = document.querySelector("select[name='health_type']");
    if (!protocol || !check) return;
    const tls = document.querySelector("select[name='backend_tls']");
    const path = document.querySelector("input[name='health_path']");
    const status = document.querySelector("input[name='health_expect_status']");
    const offers = (value) => Boolean(check.querySelector(`option[value='${value}']`));
    const offer = (value) => {
      if (!offers(value)) return;
      check.value = value;
      check.dataset.proposed = value;
      check.dispatchEvent(new Event("change"));
    };
    const offerHttp = () => {
      offer(tls && tls.value ? "https" : "http");
      if (path && !path.value) path.value = "/";
      if (status && !status.value) status.value = "200-499";
    };

    protocol.addEventListener("change", () => {
      if (check.value !== "disabled" && !check.dataset.proposed) return;
      if (protocol.value === "syslog") offer("udp");
      else if (protocol.value === "tcp") offer("tcp");
      else if (protocol.value === "http" || protocol.value === "https") offerHttp();
    });
    if (tls) {
      tls.addEventListener("change", () => {
        if (!check.dataset.proposed || !["http", "https"].includes(check.value)) return;
        offer(tls.value ? "https" : "http");
      });
    }
    //
    // The offer is the value it set; any other value in the box is a choice.
    //
    check.addEventListener("change", () => {
      if (check.value !== check.dataset.proposed) delete check.dataset.proposed;
    });
  };

  //
  // A folded group's line describes the group as the page was rendered. Once a
  // field inside it is changed that line is about something that is no longer
  // on screen, and a closed group would then say the wrong thing about itself -
  // so it says it has changed instead, until the next Validate writes it anew.
  //
  const wireGroupSummaries = () => {
    for (const group of document.querySelectorAll("details.form-group")) {
      const line = group.querySelector("[data-group-summary]");
      if (!line) continue;
      const mark = () => {
        line.textContent = "Changed — validate to see the result";
        line.classList.add("changed");
      };
      group.addEventListener("input", mark, { once: true });
      group.addEventListener("change", mark, { once: true });
    }
  };

  //
  // Test health check without leaving the page (2026-09-30). The button posted
  // the whole form and the answer was the whole page again, which reloaded it
  // under the reader: scrolled back, groups closed, for one table's worth of
  // news. So the same post is sent in the background and only the health block
  // of the answer replaces this one. The server is asked exactly what it was
  // asked before - same fields, same button, same token - so nothing here
  // decides what a test is.
  //
  // Anything unexpected falls back to the ordinary submit rather than guessing:
  // a refused post, a redirect (an expired session answers with the login
  // page) or an answer without the block.
  //
  const wireRecheck = () => {
    const form = document.querySelector("form.preview-form");
    if (!form || !window.fetch || !window.DOMParser) return;

    let fallback = false;
    form.addEventListener("submit", (event) => {
      const button = event.submitter;
      if (fallback || !button || button.value !== "recheck") return;
      const here = form.querySelector(".node-health");
      if (!here) return;
      event.preventDefault();

      //
      // Encoded the way the form itself posts: `FormData` alone would send
      // multipart, and the server should be asked in the same shape as before.
      //
      const body = new URLSearchParams(new FormData(form, button));
      const label = button.textContent;
      button.disabled = true;
      button.textContent = "Testing…";
      const restore = () => {
        button.disabled = false;
        button.textContent = label;
      };

      //
      // The attribute, not `form.action`: the buttons are named `action`, and a
      // control's name shadows the form's own property of that name - the post
      // went to "[object HTMLButtonElement]" until the browser test caught it.
      //
      const target = new URL(form.getAttribute("action") || "", document.baseURI);
      fetch(target, { method: "POST", body, credentials: "same-origin" })
        .then((response) => {
          if (!response.ok || response.redirected) throw new Error(String(response.status));
          return response.text();
        })
        .then((text) => {
          const fresh = new DOMParser()
            .parseFromString(text, "text/html")
            .querySelector("form.preview-form .node-health");
          if (!fresh) throw new Error("shape");
          here.replaceWith(document.importNode(fresh, true));
          restore();
        })
        .catch(() => {
          restore();
          fallback = true;
          form.requestSubmit(button);
        });
    });
  };

  //
  // Deny rules (Fas 21). A new rule is the template with an index no row on the
  // page has, because the boxes a rule posts carry that index (`2:POST`) and
  // two rows sharing one would pool their ticks. Removing a rule removes its
  // row and nothing else; the page posts what is left, in order.
  //
  const wireRules = () => {
    const list = document.querySelector("[data-rule-list]");
    if (!list) return;
    const template = list.querySelector("template[data-rule-template]");
    const add = list.querySelector("[data-add-rule]");
    let next = 0;
    for (const input of list.querySelectorAll("input[name='rule_index']")) {
      next = Math.max(next, Number(input.value) + 1 || 0);
    }
    list.addEventListener("click", (event) => {
      const remove = event.target.closest("[data-remove-rule]");
      if (remove) {
        remove.closest("[data-rule]").remove();
        countRules();
      }
    });
    //
    // The Access group's badges count what the rules and the deny list do, as
    // the server does: logging, denying and blocking apart.
    //
    const countRules = () => {
      const group = list.closest("details.form-group");
      const modes = [...list.querySelectorAll("select[name='rule_mode']")].map((s) => s.value);
      const counts = {
        log: modes.filter((m) => m === "log").length,
        deny: modes.filter((m) => m === "deny").length,
        block: modes.filter((m) => m === "block").length,
      };
      if (!group) return;
      const list_mode = group.querySelector("select[name='deny_mode']");
      const listed = group.querySelector("select[name='deny_from']");
      const ranges = group.querySelector("textarea[name='deny_ranges']");
      const denied =
        (listed && [...listed.selectedOptions].some((o) => o.value)) || (ranges && ranges.value.trim());
      if (denied && list_mode) counts[list_mode.value === "deny" ? "deny" : "log"] += 1;
      const paths_mode = group.querySelector("select[name='deny_paths_mode']");
      const path_lists = group.querySelector("select[name='deny_path_lists']");
      const own_paths = group.querySelector("textarea[name='deny_paths']");
      const paths =
        (path_lists && [...path_lists.selectedOptions].some((o) => o.value)) ||
        (own_paths && own_paths.value.trim());
      if (paths && paths_mode) counts[paths_mode.value] = (counts[paths_mode.value] || 0) + 1;
      const wanted = [
        [`${counts.log} logging`, "warning", counts.log],
        [`${counts.deny} denying`, "unknown", counts.deny],
        [`${counts.block} blocking`, "unknown", counts.block],
      ].filter(([, , n]) => n);
      for (const badge of group.querySelectorAll(":scope > summary .form-group-badge")) badge.remove();
      const summary = group.querySelector(":scope > summary");
      for (const [text, kind] of wanted) {
        const badge = document.createElement("span");
        badge.className = `status-badge status-badge-${kind} form-group-badge`;
        badge.textContent = text;
        summary.append(badge);
      }
    };
    //
    // A rule's folded line follows its name and mode as they are typed. Its
    // conditions are worded by the server, so that part says it has changed,
    // as a group's line does, until the next Validate writes it anew.
    //
    const follow = (event) => {
      const rule = event.target.closest("[data-rule]");
      if (!rule) return;
      const name = rule.querySelector("input[name='rule_name']").value.trim();
      rule.querySelector("[data-rule-title]").textContent = name || "New rule";
      const mode = rule.querySelector("select[name='rule_mode']").value;
      const deny = mode !== "log";
      const badge = rule.querySelector("[data-rule-badge]");
      const time = rule.querySelector("input[name='rule_block_for']").value.trim();
      badge.textContent =
        mode === "block" ? `Blocking ${time}`.trim() : { log: "Logging", deny: "Denying" }[mode] || "Logging";
      badge.classList.toggle("status-badge-unknown", deny);
      badge.classList.toggle("status-badge-warning", !deny);
      //
      // Greyed in place, never hidden (26-11-21): a field that comes and goes
      // moves the ones beside it. Read-only rather than disabled, since a
      // disabled field is not posted and the rules' columns would fall apart;
      // the server writes the time for a blocking rule only.
      //
      const blockFor = rule.querySelector("input[name='rule_block_for']");
      const idle = mode !== "block";
      blockFor.readOnly = idle;
      blockFor.classList.toggle("field-idle", idle);
      blockFor.tabIndex = idle ? -1 : 0;
      countRules();
      if (!["rule_name", "rule_mode", "rule_block_for"].includes(event.target.name)) {
        const line = rule.querySelector("[data-rule-summary]");
        line.textContent = "Changed — validate to see the result";
        line.classList.add("changed");
      }
    };
    list.addEventListener("input", follow);
    list.addEventListener("change", follow);
    //
    // Denied paths' Block for, greyed in place outside block as a rule's is
    // (B527, 26-11-21): read-only rather than hidden, so nothing beside it moves.
    //
    const idlePaths = () => {
      const row = document.querySelector("[data-denied-paths]");
      if (!row) return;
      const mode = row.querySelector("select[name='deny_paths_mode']");
      const blockFor = row.querySelector("input[name='deny_paths_block_for']");
      if (!mode || !blockFor) return;
      const idle = mode.value !== "block";
      blockFor.readOnly = idle;
      blockFor.classList.toggle("field-idle", idle);
      blockFor.tabIndex = idle ? -1 : 0;
    };
    const owner = list.closest("details.form-group");
    if (owner) {
      owner.addEventListener("change", (event) => {
        const named = event.target.name;
        if (named === "deny_paths_mode") idlePaths();
        const counted = ["deny_from", "deny_ranges", "deny_mode", "deny_path_lists", "deny_paths"];
        if ([...counted, "deny_paths_mode"].includes(named)) countRules();
      });
      owner.addEventListener("input", (event) => {
        if (["deny_ranges", "deny_paths"].includes(event.target.name)) countRules();
      });
    }
    if (!template || !add) return;
    add.addEventListener("click", () => {
      const html = template.innerHTML.replaceAll("__index__", String(next));
      next += 1;
      template.insertAdjacentHTML("beforebegin", html);
      const added = template.previousElementSibling;
      added.querySelector("input[name='rule_name']").focus();
      countRules();
    });
  };

  //
  // Path limits (B520). A limit's fields always post, so a new one is the
  // template as it stands; its folded line is worded here, from the four
  // fields, as the server words it.
  //
  const wireLimits = () => {
    const list = document.querySelector("[data-limit-list]");
    if (!list) return;
    const template = list.querySelector("template[data-limit-template]");
    const add = list.querySelector("[data-add-limit]");
    list.addEventListener("click", (event) => {
      const remove = event.target.closest("[data-remove-limit]");
      if (remove) remove.closest("[data-limit]").remove();
    });
    const follow = (event) => {
      const limit = event.target.closest("[data-limit]");
      if (!limit) return;
      const value = (name) => limit.querySelector(`[name='${name}']`).value.trim();
      limit.querySelector("[data-limit-title]").textContent = value("limit_path") || "New limit";
      limit.querySelector("[data-limit-summary]").textContent =
        `${value("limit_match")} · at most ${value("limit_requests") || "?"} per ${value("limit_window") || "?"}`;
    };
    list.addEventListener("input", follow);
    list.addEventListener("change", follow);
    if (!template || !add) return;
    add.addEventListener("click", () => {
      template.insertAdjacentHTML("beforebegin", template.innerHTML);
      template.previousElementSibling.querySelector("input[name='limit_path']").focus();
    });
  };

  //
  // "Everywhere" and "Nobody" are the empty choices, and each stops being true
  // the moment an address is written below it - so it leaves the list then
  // (2026-10-03), as the page rendered after a post already has it. Cleared
  // again with no group chosen, it comes back chosen, which is what an empty
  // pair means.
  //
  const EMPTY_CHOICES = [
    ["allow_from", "allow_ranges"],
    ["deny_from", "deny_ranges"],
    ["block_exempt_from", "block_exempt_ranges"],
  ];

  const wireEmptyChoices = () => {
    for (const [groupsName, rangesName] of EMPTY_CHOICES) {
      const groups = document.querySelector(`select[name='${groupsName}']`);
      const ranges = document.querySelector(`textarea[name='${rangesName}']`);
      const empty = groups && groups.querySelector("option[value='']");
      if (!ranges || !empty) continue;

      const apply = () => {
        const written = ranges.value.trim() !== "";
        empty.hidden = written;
        if (written) {
          empty.selected = false;
        } else if (groups.selectedOptions.length === 0) {
          empty.selected = true;
        }
      };
      ranges.addEventListener("input", apply);
      apply();
    }
  };

  //
  // A click chooses a group and a second click lets it go (26-11-14): with
  // blocklists the lists grew, and Ctrl+click was the only way to choose more
  // than one. The empty choice (Everywhere, Nobody) stands for none: choosing
  // it lets every group go, and letting the last group go chooses it again,
  // unless addresses are written beside it. Keys still move as a listbox's do,
  // and the same rule holds for what they leave chosen (B513): the empty choice
  // never stands beside a group.
  //
  const wireToggledChoices = () => {
    for (const [groupsName, rangesName] of EMPTY_CHOICES) {
      const groups = document.querySelector(`select[name='${groupsName}']`);
      if (!groups) continue;
      const ranges = document.querySelector(`textarea[name='${rangesName}']`);
      const empty = groups.querySelector("option[value='']");
      let wasEmpty = empty !== null && empty.selected;
      groups.addEventListener("change", () => {
        if (!empty) return;
        const chosen = Array.from(groups.options).some((o) => o !== empty && o.selected);
        if (empty.selected && chosen) {
          //
          // Both: the empty choice was just chosen over groups, or a group over it.
          //
          if (wasEmpty) {
            empty.selected = false;
          } else {
            for (const other of groups.options) other.selected = other === empty;
          }
        }
        wasEmpty = empty.selected;
      });
      groups.addEventListener("mousedown", (event) => {
        const option = event.target.closest("option");
        if (!option || option.disabled || event.button !== 0) return;
        event.preventDefault();
        const scrolled = groups.scrollTop;
        if (option === empty) {
          for (const other of groups.options) other.selected = other === empty;
        } else {
          option.selected = !option.selected;
          const chosen = Array.from(groups.options).some((o) => o !== empty && o.selected);
          const written = ranges && ranges.value.trim() !== "";
          if (empty) empty.selected = !chosen && !written;
        }
        groups.focus();
        groups.scrollTop = scrolled;
        groups.dispatchEvent(new Event("input", { bubbles: true }));
        groups.dispatchEvent(new Event("change", { bubbles: true }));
      });
    }
  };

  //
  // Leaving the editor after a change that was not sent asks first (B336): a
  // link, Back or a closed tab took typed work with it without a word. Sending
  // the form - Validate, Save, Save as draft - is not leaving.
  //
  const wireUnsaved = () => {
    const form = document.querySelector("form.preview-form");
    if (!form) return;
    let changed = false;
    const mark = () => {
      changed = true;
    };
    form.addEventListener("input", mark);
    form.addEventListener("change", mark);
    form.addEventListener("submit", () => {
      changed = false;
    });
    window.addEventListener("beforeunload", (event) => {
      if (!changed) return;
      event.preventDefault();
      event.returnValue = "";
    });
  };

  //
  // A link into the form at one field (`?open=…&focus=…`, B517, 12): the
  // group is drawn open, and the field is brought into view and focused.
  //
  const wireFocus = () => {
    const form = document.querySelector("form[data-focus]");
    if (!form) return;
    const field = form.querySelector(`[name='${CSS.escape(form.dataset.focus)}']:not([type=hidden])`);
    if (!field) return;
    field.scrollIntoView({ block: "center" });
    field.focus({ preventScroll: true });
  };

  //
  // The WAF's observed level means something only above the strictness
  // (B557): the options at or below it are greyed out, and follow the
  // strictness as it is chosen rather than as it was saved. A choice already
  // made is never emptied by the change - it stays chosen and the field is
  // marked idle, and the save says why it is refused, as the server always
  // does. The browser is a convenience here and never the control.
  //
  const wireObserveLevel = () => {
    const strictness = document.querySelector("select[name='waf_paranoia']");
    const observe = document.querySelector("select[name='waf_observe']");
    if (!strictness || !observe) return;

    const apply = () => {
      const level = parseInt(strictness.value, 10);
      let idle = false;
      for (const option of observe.options) {
        if (option.value === "") continue;
        const below = parseInt(option.value, 10) <= level;
        option.disabled = below && !option.selected;
        idle = idle || (below && option.selected);
      }
      observe.classList.toggle("field-idle", idle);
    };
    strictness.addEventListener("change", apply);
    observe.addEventListener("change", apply);
    apply();
  };

  window.addEventListener("DOMContentLoaded", () => {
    wireUnsaved();
    wireEmptyChoices();
    wireToggledChoices();
    wireRules();
    wireLimits();
    wireFocus();
    wireRecheck();
    wireShownWhen();
    wireCheckProposal();
    wireGroupSummaries();
    wire();
    wireBalanceKey();
    wireBackendTlsPolicy();
    wireProxyProtocol();
    wireOpenDns();
    wireOpenEverywhere();
    wireListenTlsPolicy();
    wireRedirectStatus();
    keepPosition();
    wireOwnSource();
    wireSlowStartHint();
    wireObserveLevel();
  });
})();
