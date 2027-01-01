(() => {
  "use strict";

  //
  // A pool's fields (B578): the first pool's under their plain names, a further
  // pool's as `pool-<n>-<name>`. Each pool's cards sit in one `[data-pool]`
  // that says its prefix, so a function about a pool is handed that element and
  // finds its own fields, never the first pool's.
  //
  const pools = () => Array.from(document.querySelectorAll("form [data-pool]"));
  const poolField = (root, name) =>
    root.querySelector(`[name='${CSS.escape((root.dataset.poolPrefix || "") + name)}']`);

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

  const wireBackendTlsPolicy = (root) => {
    const tls = poolField(root, "backend_tls");
    const policy = poolField(root, "backend_tls_policy");
    if (!tls || !policy) return;

    const label = policy.closest("label");
    //
    // The CA a pool is verified against (B276): only with that choice.
    //
    const authority = poolField(root, "backend_tls_ca");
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
  const wireBalanceKey = (root) => {
    const balance = poolField(root, "balance");
    const label = root.querySelector(".keyed-only");
    const key = label && poolField(root, "balance_key");
    if (!balance || !key) return;

    const keyed = (label.dataset.balances || "").split(" ").filter(Boolean);
    const apply = () => {
      key.disabled = !keyed.includes(balance.value);
    };
    balance.addEventListener("change", apply);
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
  const STAYS_ON_THIS_PAGE = ["check", "recheck", "try-block"];
  //
  // A further pool's test names its pool: `recheck:<n>` (B578).
  //
  const staysHere = (value) => STAYS_ON_THIS_PAGE.includes(String(value).split(":")[0]);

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
        if (pressed && staysHere(pressed)) {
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
  const wireSlowStartHint = (root) => {
    const interval = poolField(root, "health_interval");
    const shown = root.querySelector(".slow-start-interval");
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

  const wireShownWhen = (scope = document) => {
    const shaped = Array.from(scope.querySelectorAll("[data-show-when]"));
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
      for (const select of scope.querySelectorAll("select")) {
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
  const wireCheckProposal = (root) => {
    const protocol = document.querySelector("select[name='protocol']");
    const check = poolField(root, "health_type");
    if (!protocol || !check) return;
    const tls = poolField(root, "backend_tls");
    const path = poolField(root, "health_path");
    const status = poolField(root, "health_expect_status");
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
  const wireGroupSummaries = (scope = document) => {
    for (const group of scope.querySelectorAll("details.form-group")) {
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
  // *Check against recent traffic* is asked and answered the same way, in its
  // own block under *Dynamic blocking*.
  //
  const answeredIn = (button) => {
    if (button.value === "try-block") {
      return { block: "[data-block-trial]", busy: "Checking…" };
    }
    const pool = button.closest("[data-pool]");
    if (!pool || String(button.value).split(":")[0] !== "recheck") return null;
    return { block: `[data-pool='${CSS.escape(pool.dataset.pool)}'] .node-health`, busy: "Testing…" };
  };

  const wireRecheck = () => {
    const form = document.querySelector("form.preview-form");
    if (!form || !window.fetch || !window.DOMParser) return;

    let fallback = false;
    form.addEventListener("submit", (event) => {
      const button = event.submitter;
      const answered = !fallback && button ? answeredIn(button) : null;
      const here = answered && form.querySelector(answered.block);
      if (!here) return;
      event.preventDefault();

      //
      // Encoded the way the form itself posts: `FormData` alone would send
      // multipart, and the server should be asked in the same shape as before.
      //
      const body = new URLSearchParams(new FormData(form, button));
      const label = button.textContent;
      button.disabled = true;
      button.textContent = answered.busy;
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
      window.haproxyUi
        .ask(target, { method: "POST", body })
        .then((response) => {
          if (!response.ok || response.redirected) throw new Error(String(response.status));
          const fresh = response.page().querySelector(`form.preview-form ${answered.block}`);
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
  // Greyed and left as it was: a choice changed back finds what was written.
  //
  const idle = (field, quiet) => {
    field.classList.toggle("field-idle", quiet);
    if (field.tagName === "INPUT" || field.tagName === "TEXTAREA") field.readOnly = quiet;
    field.tabIndex = quiet ? -1 : 0;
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
        dropCovered();
        countRules();
      }
    });
    //
    // *Covered* is the server's comparison of the rules as they were; a change
    // to any of them can end it, so it goes until the next Validate.
    //
    const dropCovered = () => {
      for (const badge of list.querySelectorAll("[data-rule-covered]")) badge.remove();
    };
    //
    // The Access group's badges count what the rules and the deny list do, as
    // the server does: logging, denying and blocking apart.
    //
    const countRules = () => {
      const group = list.closest(".form-group");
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
      const summary = group.querySelector(":scope > summary, :scope > [data-badges]");
      for (const badge of summary.querySelectorAll(".form-group-badge")) badge.remove();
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
      idle(rule.querySelector("input[name='rule_block_for']"), mode !== "block");
      const header = rule.querySelector("input[name='rule_header']").value.trim();
      const match = rule.querySelector("select[name='rule_header_match']");
      idle(match, !header);
      idle(rule.querySelector("input[name='rule_header_value']"), !header || match.value === "present");
      dropCovered();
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
    const owner = list.closest(".form-group");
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
    ["maintenance_through_from", "maintenance_through_ranges"],
    ["waf_log_only_from", "waf_log_only_ranges"],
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
  // What a field says, or what it said as the page was drawn.
  //
  const valueOf = (field, drawn = false) => {
    if (field.type === "checkbox" || field.type === "radio") return drawn ? field.defaultChecked : field.checked;
    if (field.tagName !== "SELECT") return drawn ? field.defaultValue : field.value;
    const options = Array.from(field.options);
    const marked = drawn ? options.filter((option) => option.defaultSelected) : Array.from(field.selectedOptions);
    if (field.multiple) return JSON.stringify(marked.map((option) => option.value));
    const shown = marked.at(-1) || options.find((option) => !option.disabled);
    return shown ? shown.value : "";
  };

  //
  // Leaving the editor after a change that was not sent asks first (B336): a
  // link, Back or a closed tab took typed work with it without a word. Sending
  // the form - Validate, Save, Save as draft - is not leaving.
  //
  const wireUnsaved = () => {
    const form = document.querySelector("form.preview-form");
    if (!form) return () => {};
    //
    // Drawn again, by Validate or a refused Save, with what is not saved yet.
    // Or come back to, and the browser wrote in the fields what was there when
    // the page was left. One browser does so before the page is ready, and it
    // is told here, before anything else has touched them; another does so
    // after that, which is told as the page is shown.
    //
    const fields = Array.from(form.querySelectorAll("input[name]:not([type=hidden]), select[name], textarea[name]"));
    const restored = new Map();
    for (const field of fields) {
      const drawn = valueOf(field, true);
      if (valueOf(field) !== drawn) restored.set(field, drawn);
    }
    form.restored = restored;
    let changed = form.hasAttribute("data-changed") || restored.size > 0;
    const mark = () => {
      changed = true;
    };
    form.addEventListener("input", mark);
    form.addEventListener("change", mark);
    let submission;
    form.addEventListener("submit", (event) => {
      submission = event;
    });
    window.addEventListener("beforeunload", (event) => {
      // A test answered in place leaves the same work in the form.
      if (submission && !submission.defaultPrevented) return;
      if (form.hasAttribute("data-dirty") ? form.dataset.dirty !== "true" : !changed) return;
      event.preventDefault();
      event.returnValue = "";
    });
    return () => {
      const ready = new Map(fields.map((field) => [field, valueOf(field)]));
      window.addEventListener("pageshow", () => {
        changed ||= fields.some((field) => valueOf(field) !== ready.get(field));
      });
    };
  };

  //
  // A link into the form at one field (`?open=…&focus=…`, B517, 12): the
  // group is drawn open, and the field is brought into view and focused.
  // Without a field it is the opened group itself (26-12-27).
  //
  const wireFocus = () => {
    const opened = document.querySelector("form[data-open]");
    const group = opened && opened.querySelector(`[data-group='${CSS.escape(opened.dataset.open)}']`);
    if (group) {
      group.scrollIntoView({ block: "start" });
      group.querySelector("summary").focus({ preventScroll: true });
    }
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
    const mode = document.querySelector("select[name='waf_mode']");

    const apply = () => {
      const level = parseInt(strictness.value, 10);
      // Nothing of the rule set's applies while it is off (B628).
      let idle = Boolean(mode) && mode.value === "off";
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
    if (mode) mode.addEventListener("change", apply);
    apply();
  };

  //
  // Nobody is let through a page that is not up.
  //
  const wireLetThrough = () => {
    const on = document.querySelector("input[name='maintenance']");
    if (!on) return;
    const apply = () => {
      for (const name of ["maintenance_through_from", "maintenance_through_ranges"]) {
        const field = document.querySelector(`[name='${name}']`);
        if (field) idle(field, !on.checked);
      }
    };
    on.addEventListener("change", apply);
    apply();
  };

  //
  // What the two protections share, and what is the rule set's alone (B628).
  // What the engine not answering does is a blocking object's choice (A4,
  // B587): in `log` nothing is refused either way. The strictness and the
  // application belong to the rule set, and bodies too long to read to
  // whichever protection is on. A greyed field keeps its value for later.
  //
  const wireProtections = () => {
    const crs = document.querySelector("select[name='waf_mode']");
    const patching = document.querySelector("select[name='waf_patching']");
    const modes = [crs, patching].filter(Boolean);
    if (!modes.length) return;
    const idle = (name, on) => {
      const field = document.querySelector(`[name='${name}']:not([type=hidden])`);
      if (field) field.classList.toggle("field-idle", on);
    };
    const apply = () => {
      const values = modes.map((mode) => mode.value);
      idle("waf_engine_error", !values.includes("block"));
      idle("waf_large_bodies", values.every((value) => value === "off"));
      if (!crs) return;
      idle("waf_paranoia", crs.value === "off");
      idle("waf_application", crs.value === "off");
    };
    for (const mode of modes) mode.addEventListener("change", apply);
    apply();
  };

  //
  // Whose requests the WAF only logs: greyed while it refuses nobody's, and
  // the reader's own address one click away, since whoever tunes the WAF is
  // most often who is at the page. The button goes once the address is there.
  //
  const wireLogOnly = () => {
    const groups = document.querySelector("select[name='waf_log_only_from']");
    const ranges = document.querySelector("textarea[name='waf_log_only_ranges']");
    if (!groups || !ranges) return;
    const modes = Array.from(
      document.querySelectorAll("select[name='waf_mode'], select[name='waf_patching']"),
    );
    const add = document.querySelector("[data-own-address]");
    const written = () => ranges.value.split(/[\s,]+/).filter(Boolean);
    const apply = () => {
      const quiet = !modes.some((mode) => mode.value === "block");
      idle(groups, quiet);
      idle(ranges, quiet);
      if (add) add.hidden = quiet || written().includes(add.dataset.ownAddress);
    };
    if (add) {
      add.addEventListener("click", () => {
        ranges.value = [...written(), add.dataset.ownAddress].join("\n");
        ranges.dispatchEvent(new Event("input", { bubbles: true }));
        ranges.focus();
      });
    }
    ranges.addEventListener("input", apply);
    for (const mode of modes) mode.addEventListener("change", apply);
    apply();
  };

  //
  // What a pool needs once its cards are on the page: the first pool's at
  // load, a further pool's again when *Add backend* draws it.
  //
  //
  // The address that works in a browser, pasted as it is (26-12-25): the line
  // becomes `host:port` at once, 443 or 80 where the address says no port. A
  // user name, a query and a fragment go with the rest of the address, so none
  // of them reaches a draft. `https` turns *Backend TLS* on, verified, where
  // nothing is chosen and no other server in the list was there without it; a
  // choice is never changed, and verification never turned off. What a reader
  // could not see happen is said under the field.
  //
  const wirePastedAddress = (root) => {
    const servers = poolField(root, "servers");
    const note = root.querySelector("[data-pasted-address]");
    const protocol = document.querySelector("select[name='protocol']");
    if (!servers || !note) return;
    const tls = poolField(root, "backend_tls");
    const read = (word) => {
      if (!/^https?:\/\//i.test(word)) return null;
      try {
        return new URL(word);
      } catch {
        return null;
      }
    };
    const apply = () => {
      const lines = servers.value.split("\n");
      const said = [];
      let secure = false;
      let plain = false;
      let numeric = false;
      let pasted = false;
      const written = lines.map((line) => {
        const [word, ...rest] = line.trim().split(/\s+/);
        const url = read(word);
        if (!url || !url.hostname) {
          if (word) plain = true;
          return line;
        }
        pasted = true;
        if (url.protocol === "https:") {
          secure = true;
          if (/^\[|^[\d.]+$/.test(url.hostname)) numeric = true;
        } else plain = true;
        if (url.pathname !== "/") said.push(`The path ${url.pathname} was left out: a route's Rewrite sets it.`);
        const port = url.port || (url.protocol === "https:" ? "443" : "80");
        return [`${url.hostname}:${port}`, ...rest].join(" ");
      });
      if (!pasted) return;
      servers.value = written.join("\n");
      if (secure && tls && !tls.value && protocol && ["http", "https"].includes(protocol.value)) {
        if (plain) said.unshift("Backend TLS holds for every server here and is still off.");
        else {
          tls.value = "system";
          tls.dispatchEvent(new Event("change", { bubbles: true }));
          said.unshift(
            numeric
              ? "Backend TLS now verifies the certificate, which needs the server's name instead of its address."
              : "Backend TLS now verifies the certificate.",
          );
        }
      }
      note.textContent = said.join(" ");
      note.hidden = !said.length;
    };
    servers.addEventListener("input", (event) => {
      if (["insertFromPaste", "insertFromDrop"].includes(event.inputType)) apply();
    });
    servers.addEventListener("change", apply);
  };

  //
  // The certificate follows the hostnames (26-12-27): those that answer for
  // every name are listed first, and the best of them is chosen while nobody
  // has chosen one - exact names before a wildcard. A choice somebody made, or
  // the page was drawn with, is never changed. The rule is the engine's
  // `generate.covers`, where a wildcard stands for one label; a test holds the
  // two together. That no certificate fits is said when the field is left, not
  // while a name is half written.
  //
  const certificateCovers = (name, hostname) => {
    if (!name.startsWith("*.")) return name === hostname;
    const label = hostname.endsWith(name.slice(1)) ? hostname.slice(0, 1 - name.length) : "";
    return label !== "" && !label.includes(".");
  };

  //
  // An international name in the form it is stored in, and a certificate has it
  // (`proxy_model.ascii_hostname`); one the browser cannot write is as typed.
  //
  const asciiHostname = (name) => {
    if (!/[^\x00-\x7f]/.test(name)) return name;
    const wildcard = name.startsWith("*.") ? "*." : "";
    try {
      return wildcard + new URL(`http://${name.slice(wildcard.length)}`).hostname;
    } catch {
      return name;
    }
  };

  const wireCertificate = () => {
    const field = document.querySelector("input[name='hostnames']");
    const select = document.querySelector("select[name='certificate']");
    const protocol = document.querySelector("select[name='protocol']");
    const note = document.querySelector("[data-certificate-note]");
    if (!field || !select || !protocol || !note) return;
    const none = select.options[0];
    const offered = Array.from(select.options).slice(1);
    const names = new Map(
      offered.map((option) => [option, (option.dataset.names || "").toLowerCase().split(" ").filter(Boolean)]),
    );
    const known = offered.length > 0 && offered.every((option) => names.get(option).length > 0);
    const wanted = () => field.value.toLowerCase().split(/[\s,]+/).filter(Boolean);
    const answers = (option, hostname) => names.get(option).some((name) => certificateCovers(name, asciiHostname(hostname)));
    let proposed = null;

    const group = (label, options) => {
      const made = document.createElement("optgroup");
      made.label = label;
      made.append(...options);
      return made;
    };
    const follow = () => {
      const hostnames = protocol.value === "https" ? wanted() : [];
      const exact = (option) => hostnames.filter((hostname) => names.get(option).includes(asciiHostname(hostname))).length;
      const fits = offered
        .filter((option) => hostnames.length > 0 && hostnames.every((hostname) => answers(option, hostname)))
        .sort((one, other) => exact(other) - exact(one));
      const rest = offered.filter((option) => !fits.includes(option));
      const chosen = select.value;
      if (fits.length && rest.length) select.replaceChildren(none, group("Covers the hostnames", fits), group("Does not", rest));
      else select.replaceChildren(none, ...offered);
      select.value = chosen;
      if (protocol.value === "https" && (!chosen || chosen === proposed)) {
        proposed = fits.length ? fits[0].value : null;
        select.value = proposed || "";
      }
      if (fits.length || !hostnames.length) note.hidden = true;
      return { hostnames, fits };
    };
    const say = () => {
      const { hostnames, fits } = follow();
      if (!known || !hostnames.length || fits.length) return;
      const alone = hostnames.filter((hostname) => !offered.some((option) => answers(option, hostname)));
      note.textContent = `No certificate covers ${alone.length ? alone.join(", ") : "all of these hostnames"}.`;
      note.hidden = false;
    };
    field.addEventListener("input", follow);
    field.addEventListener("change", say);
    protocol.addEventListener("change", say);
    select.addEventListener("change", () => {
      proposed = null;
    });
    follow();
  };

  const wirePool = (root) => {
    wirePastedAddress(root);
    wireBalanceKey(root);
    wireBackendTlsPolicy(root);
    wireCheckProposal(root);
    wireSlowStartHint(root);
  };

  //
  // Routes and further pools (B578). A route card posts seven parallel lists,
  // so the fields its *Goes to* does not use are hidden - never disabled,
  // which would post nothing and move the next card's value onto this one -
  // and the first row and the first field of the second stay where they are
  // (mock v5). *Goes to* posts a pool's key and
  // shows its name, so the names follow the *Backend name* fields as they are
  // typed, and a pool a route goes to cannot be removed.
  //
  const wireRoutes = () => {
    const card = document.querySelector("[data-routes]");
    if (!card) return;
    const list = card.querySelector(".route-list");
    const routeTemplate = card.querySelector("template[data-route-template]");
    const poolTemplate = document.querySelector("template[data-pool-template]");
    const poolsEnd = document.querySelector("[data-pools-end]");
    //
    // A card or a pool added or removed is a change nobody typed: said to the
    // form as one, so leaving the page warns about it (`wireUnsaved`).
    //
    const changed = () => card.dispatchEvent(new Event("change", { bubbles: true }));

    //
    // Every *Goes to*, the template's included, so a card added later offers
    // the pools as they are now.
    //
    const targets = () => [
      ...list.querySelectorAll("select[data-route-to]"),
      ...(routeTemplate ? routeTemplate.content.querySelectorAll("select[data-route-to]") : []),
    ];
    const nameOf = (root) => {
      const input = root.querySelector("input[data-pool-name]");
      return input ? input.value.trim() || input.placeholder : "";
    };
    const used = (key) =>
      Array.from(list.querySelectorAll("select[data-route-to]")).some(
        (select) => select.value === `pool:${key}`,
      );

    const refreshRemovals = () => {
      for (const root of pools()) {
        const remove = root.querySelector("[data-remove-pool]");
        if (!remove) continue;
        remove.disabled = used(root.dataset.pool);
        remove.title = remove.disabled ? "A route goes to it" : "";
      }
    };

    const showName = (root) => {
      const name = nameOf(root);
      for (const title of root.querySelectorAll("[data-pool-title]")) title.textContent = name;
      if (root.dataset.pool === "0") {
        const fixed = card.querySelector("[data-first-backend-option]");
        if (fixed) fixed.textContent = name || "the first backend";
        sayDefault();
      }
      for (const select of targets()) {
        const option = select.querySelector(`option[value='pool:${CSS.escape(root.dataset.pool)}']`);
        if (option) option.textContent = name;
      }
    };

    const wireName = (root) => {
      const input = root.querySelector("input[data-pool-name]");
      if (input) input.addEventListener("input", () => showName(root));
    };

    //
    // With more than one pool every card says whose it is, the first's too;
    // with one, none does (B583).
    //
    const showLabels = () => {
      const many = pools().length > 1;
      for (const label of document.querySelectorAll("[data-pool] [data-pool-label]")) label.hidden = !many;
    };

    //
    // An empty *Backend name* is the proxy's name, or `<name>-<n>` for a
    // further pool: the placeholders say so, and follow *Name* as it is typed,
    // and with them every place that shows a pool's name.
    //
    const proxyName = document.querySelector("input[name='name']");
    const placeholders = () => {
      const proxy = (proxyName && proxyName.value.trim()) || "";
      for (const root of pools()) {
        const input = root.querySelector("input[data-pool-name]");
        if (!input) continue;
        const key = Number(root.dataset.pool) || 0;
        input.placeholder = key === 0 ? proxy || "shop-web" : `${proxy || "shop"}-${key + 1}`;
        showName(root);
      }
    };
    if (proxyName) proxyName.addEventListener("input", placeholders);

    //
    // `/` everything else: the first backend, its path rewritten or not
    // (B583), or a redirect of the whole site (B584). Its line says which.
    //
    const defaultCard = card.querySelector("details[data-route-default]");
    const defaultTo = card.querySelector("select[data-default-to]");
    const defaultSummary = card.querySelector("[data-default-summary]");
    const redirectsAll = () => Boolean(defaultTo) && defaultTo.value === "redirect";
    function sayDefault() {
      if (!defaultCard || !defaultSummary) return;
      const value = (name) => {
        const field = defaultCard.querySelector(`[name='${name}']`);
        return field ? field.value.trim() : "";
      };
      //
      // "everything" where no other route is (26-12-12): "else" says there is.
      //
      const everything = list.querySelector("details[data-route]") ? "everything else" : "everything";
      if (redirectsAll()) {
        const location = value("default_location");
        const keep = defaultCard.querySelector("input[name='default_keep']");
        const target = location && keep && keep.checked ? `${location.replace(/\/+$/, "")}/…` : location || "?";
        defaultSummary.textContent = `${everything} · ${value("default_status") || "301"} to ${target}`;
      } else {
        const server = value("default_server");
        const firstRoot = document.querySelector("form [data-pool='0']");
        const named = document.createElement("span");
        named.dataset.firstBackend = "";
        named.textContent = (firstRoot && nameOf(firstRoot)) || "the first backend";
        defaultSummary.replaceChildren(`${everything} → `, named, server ? ` · as ${server}` : "");
      }
    }

    //
    // The first pool is saved only while something goes to it (B584). Its own
    // fields are greyed meanwhile and keep what was written; the source
    // address, the PROXY header and the headers drawn on its card are the
    // object's and stay. Only what this greyed is lifted again.
    //
    const OBJECT_FIELDS = new Set(["source", "proxy_protocol", "request_headers", "response_headers"]);
    const refreshFirstPool = () => {
      const root = document.querySelector("form [data-pool='0']");
      if (!root) return;
      const used =
        !redirectsAll() ||
        Array.from(list.querySelectorAll("select[data-route-to]")).some(
          (select) => select.value === "pool:0",
        );
      for (const field of root.querySelectorAll("input:not([type=hidden]), select, textarea")) {
        if (OBJECT_FIELDS.has(field.name)) continue;
        if (!used && !field.classList.contains("field-idle")) {
          field.dataset.unused = "1";
          idle(field, true);
        } else if (used && field.dataset.unused) {
          delete field.dataset.unused;
          idle(field, false);
        }
      }
      const health = root.querySelectorAll(":scope > section")[1];
      if (health) health.classList.toggle("field-idle-group", !used);
      for (const button of root.querySelectorAll("button[name='action']")) button.disabled = !used;
    };

    const applyDefault = () => {
      if (!defaultCard) return;
      const redirect = redirectsAll();
      for (const label of defaultCard.querySelectorAll("[data-route-pool]")) label.hidden = redirect;
      for (const label of defaultCard.querySelectorAll("[data-route-redirect]")) label.hidden = !redirect;
      refreshFirstPool();
      sayDefault();
    };
    if (defaultCard && defaultTo) {
      defaultTo.addEventListener("change", applyDefault);
      defaultCard.addEventListener("input", sayDefault);
      defaultCard.addEventListener("change", sayDefault);
    }

    const wireCard = (route) => {
      const to = route.querySelector("select[data-route-to]");
      const path = route.querySelector("input[name='route_path']");
      const title = route.querySelector("[data-route-title]");
      const apply = () => {
        const redirect = to.value === "redirect";
        for (const label of route.querySelectorAll("[data-route-pool]")) label.hidden = redirect;
        for (const label of route.querySelectorAll("[data-route-redirect]")) label.hidden = !redirect;
        refreshRemovals();
        refreshFirstPool();
      };
      to.addEventListener("change", apply);
      const echo = route.querySelector("[data-path-echo]");
      const keep = route.querySelector("input[data-route-keep]");
      const kept = route.querySelector("input[name='route_keep']");
      if (keep && kept) keep.addEventListener("change", () => { kept.value = keep.checked ? "yes" : ""; });
      path.addEventListener("input", () => {
        if (echo) echo.textContent = path.value.trim() || "the path";
        title.textContent = path.value.trim() || "New route";
      });
      const summary = route.querySelector("[data-route-summary]");
      const mark = () => {
        if (!summary) return;
        summary.textContent = "Changed — validate to see the result";
        summary.classList.add("changed");
      };
      route.addEventListener("input", mark, { once: true });
      route.addEventListener("change", mark, { once: true });
      route.querySelector("[data-remove-route]").addEventListener("click", () => {
        route.remove();
        refreshRemovals();
        refreshFirstPool();
        sayDefault();
        changed();
      });
      apply();
    };

    for (const route of list.querySelectorAll("details[data-route]")) wireCard(route);
    applyDefault();
    for (const root of pools()) wireName(root);

    const addRoute = card.querySelector("[data-add-route]");
    if (addRoute && routeTemplate) {
      addRoute.addEventListener("click", () => {
        routeTemplate.insertAdjacentHTML("beforebegin", routeTemplate.innerHTML);
        const added = routeTemplate.previousElementSibling;
        wireCard(added);
        sayDefault();
        changed();
        added.querySelector("input[name='route_path']").focus();
      });
    }

    const removePool = (root) => {
      const remove = root.querySelector("[data-remove-pool]");
      if (!remove) return;
      remove.addEventListener("click", () => {
        if (used(root.dataset.pool)) return;
        for (const select of targets()) {
          const option = select.querySelector(`option[value='pool:${CSS.escape(root.dataset.pool)}']`);
          if (option) option.remove();
        }
        root.remove();
        showLabels();
        changed();
      });
    };
    for (const root of pools()) removePool(root);

    const addPool = card.querySelector("[data-add-pool]");
    if (addPool && poolTemplate && poolsEnd) {
      let next = Math.max(0, ...pools().map((root) => Number(root.dataset.pool) || 0)) + 1;
      addPool.addEventListener("click", () => {
        const key = String(next);
        next += 1;
        poolsEnd.insertAdjacentHTML("beforebegin", poolTemplate.innerHTML.replaceAll("__pool__", key));
        const root = poolsEnd.previousElementSibling;
        const name = root.querySelector("input[data-pool-name]");
        const proxy = document.querySelector("input[name='name']");
        if (name) name.placeholder = `${(proxy && proxy.value.trim()) || "shop"}-${Number(key) + 1}`;
        for (const select of targets()) {
          const option = document.createElement("option");
          option.value = `pool:${key}`;
          select.insertBefore(option, select.querySelector("option[value='redirect']"));
        }
        wireShownWhen(root);
        wireGroupSummaries(root);
        wirePool(root);
        wireName(root);
        removePool(root);
        showName(root);
        showLabels();
        refreshRemovals();
        changed();
        root.scrollIntoView({ block: "start" });
        //
        // The first field, the name: a backend is named before its servers
        // (26-12-12).
        //
        const named = root.querySelector("input[data-pool-name]");
        if (named) named.focus({ preventScroll: true });
      });
    }
    refreshRemovals();
  };

  window.addEventListener("DOMContentLoaded", () => {
    const ready = wireUnsaved();
    wireEmptyChoices();
    wireToggledChoices();
    wireRules();
    wireLimits();
    wireFocus();
    wireRecheck();
    wireShownWhen();
    for (const root of pools()) wirePool(root);
    wireGroupSummaries();
    wireRoutes();
    wire();
    wireProxyProtocol();
    wireOpenDns();
    wireOpenEverywhere();
    wireListenTlsPolicy();
    keepPosition();
    wireOwnSource();
    wireObserveLevel();
    wireProtections();
    wireLetThrough();
    wireLogOnly();
    wireCertificate();
    ready();
  });
})();
