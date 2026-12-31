(() => {
  "use strict";

  //
  // One field on the certificate form, drawn for whichever CA is chosen: the
  // DNS select under DNS-01, the NDES select under Microsoft AD CS, the key
  // type under CSR, and under HTTP-01 the Check HTTP-01 button beneath the
  // Challenge path title.
  //
  // The browser is a convenience here and never the control. What is hidden is
  // also disabled, so it is not submitted, and the server refuses a profile
  // that does not belong to the method - a submission with a field re-enabled
  // by hand is answered the same way as any other bad form.
  //
  const wire = (root) => {
    const methods = Array.from(root.querySelectorAll("input[name='method']"));
    const field = root.querySelector("[data-profile-field]");
    if (!methods.length || !field) return;
    const profile = field.querySelector("select[name='dns_profile']");
    const ndesProfile = field.querySelector("select[name='ndes_profile']");
    const keyType = field.querySelector("select[name='key_type']");
    const title = field.querySelector("#profile-field-title");
    const hints = Array.from(field.querySelectorAll("[data-profile-hint]"));
    if (!profile) return;
    // The answer to Check HTTP-01 has a row of its own, under the fields.
    const check = root.querySelector("[data-http01-check]");

    //
    // The CSR method (C9b) has no profile: the same field shows the key
    // type instead, under the same title element, so the page keeps its
    // height and the reader keeps their place.
    //
    const apply = () => {
      const chosen = methods.find((method) => method.checked);
      const method = chosen ? chosen.value : "dns-01";
      profile.disabled = method !== "dns-01";
      // HTTP-01 has no profile either: Check HTTP-01 takes the field (26-11-14).
      profile.hidden = method !== "dns-01";
      if (ndesProfile) {
        ndesProfile.disabled = method !== "ndes";
        ndesProfile.hidden = method !== "ndes";
      }
      if (keyType) {
        keyType.disabled = method !== "csr";
        keyType.hidden = method !== "csr";
      }
      if (title) {
        title.textContent =
          method === "csr" ? title.dataset.keyTitle
            : method === "ndes" ? title.dataset.ndesTitle
            : method === "http-01" ? title.dataset.http01Title
            : title.dataset.profileTitle;
      }
      hints.forEach((hint) => {
        hint.hidden = hint.dataset.profileHint !== method;
        // A hidden button must not be the form's default one.
        if (hint.tagName === "BUTTON") hint.disabled = hint.hidden;
      });
      if (check) check.hidden = method !== "http-01";
    };
    methods.forEach((method) => method.addEventListener("change", apply));
    apply();

    //
    // Enter in a field sends the form with its first button, which with
    // HTTP-01 chosen is Check HTTP-01. Enter stays the request's.
    //
    const form = field.closest("form");
    const request = form && form.querySelector(".deploy-button");
    if (form && request) {
      form.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" || event.target.tagName !== "INPUT") return;
        if (["submit", "button"].includes(event.target.type)) return;
        event.preventDefault();
        if (!request.disabled) form.requestSubmit(request);
      });
    }
  };

  //
  // The kind is two radios, drawn as the CA's are (2026-10-07); choosing one
  // opens the other form, and what is already filled in goes with it
  // (2026-10-06) - the names, the CA and its profile - so changing kind does
  // not empty the form. Disabled fields stay behind, the way a submission
  // leaves them.
  //
  const CARRIED = ["domain", "names", "method", "dns_profile", "ndes_profile", "key_type"];
  const carryForm = (root) => {
    const form = root.querySelector("input[name='domain']")?.form;
    if (!form) return;
    root.querySelectorAll("input[data-kind-href]").forEach((choice) => {
      choice.addEventListener("change", () => {
        if (!choice.checked) return;
        const target = new URL(choice.dataset.kindHref, window.location.href);
        const filled = new FormData(form);
        CARRIED.forEach((name) => {
          const value = String(filled.get(name) || "").trim();
          if (value) target.searchParams.set(name, value);
        });
        if (choice.closest("[data-drawer-content]")) window.haproxyUi.openDrawer(target, choice);
        else window.location.assign(target.toString());
      });
    });
  };

  //
  // The import page's two kinds (B276), the same way: the other form, with
  // the name carried. And a CA's source: the file is asked for only when
  // one is uploaded - the NDES CA is read on the manager.
  //
  const carryImport = (root) => {
    const form = root.querySelector("form[action='/certificates/import']");
    if (!form) return;
    form.querySelectorAll("input[data-kind-href]").forEach((choice) => {
      choice.addEventListener("change", () => {
        if (!choice.checked) return;
        const target = new URL(choice.dataset.kindHref, window.location.href);
        const name = String(new FormData(form).get("name") || "").trim();
        if (name) target.searchParams.set("name", name);
        if (choice.closest("[data-drawer-content]")) window.haproxyUi.openDrawer(target, choice);
        else window.location.assign(target.toString());
      });
    });
    const sources = Array.from(form.querySelectorAll("input[data-authority-source]"));
    const field = form.querySelector("[data-authority-file]");
    const file = field && field.querySelector("input[type='file']");
    if (!sources.length || !field || !file) return;
    const apply = () => {
      const chosen = sources.find((source) => source.checked);
      const ndes = chosen !== undefined && chosen.value === "ndes";
      field.hidden = ndes;
      file.disabled = ndes || file.dataset.sealing === "off";
    };
    sources.forEach((source) => source.addEventListener("change", apply));
    apply();
  };

  //
  // A BMC among the targets (pass Å): its certificate goes to it alone and
  // its key goes with it, so ticking one greys every other target and the CSR
  // choice, and the notes say why. Untick it and they come back. A disabled
  // box is not submitted; the server judges the targets either way.
  //
  const bmcAlone = (root) => {
    const bmcs = Array.from(root.querySelectorAll("[data-bmc-option] input[type='checkbox']"));
    if (!bmcs.length) return;
    const list = bmcs[0].closest("[data-receiver-options]");
    const boxes = Array.from(list.querySelectorAll("input[type='checkbox'][data-target-pick]"));
    const others = boxes.filter((box) => !bmcs.includes(box));
    const offAtFirst = new Set(boxes.filter((box) => box.disabled));
    const csr = root.querySelector("input[name='method'][value='csr']");
    const csrText = csr && csr.closest("label").querySelector("[data-bmc-csr]");
    const csrWords = csrText ? csrText.textContent : "";
    const note = root.querySelector("[data-bmc-note]");
    const submitNotes = Array.from(root.querySelectorAll("[data-bmc-submit], [data-bmc-hint]"));
    const setOff = (box, off) => {
      const row = box.closest(".target-row");
      box.disabled = off || offAtFirst.has(box);
      if (off) box.checked = false;
      row.classList.toggle("target-off", box.disabled);
      const apart = row.querySelector("[data-bmc-apart]");
      if (apart) apart.hidden = !off;
    };
    const apply = () => {
      const chosen = bmcs.find((box) => box.checked) || null;
      others.forEach((box) => setOff(box, chosen !== null));
      bmcs.forEach((box) => setOff(box, chosen !== null && box !== chosen));
      if (csr) {
        csr.disabled = chosen !== null || csr.dataset.offAtFirst === "1";
        if (csr.disabled && csr.checked) {
          const first = root.querySelector("input[name='method']:not(:disabled)");
          if (first) {
            first.checked = true;
            first.dispatchEvent(new Event("change"));
          }
        }
        if (csrText) csrText.textContent = chosen ? csrText.dataset.bmcCsr : csrWords;
      }
      if (note) note.hidden = chosen === null;
      submitNotes.forEach((line) => {
        const kind = line.dataset.bmcSubmit || line.dataset.bmcHint;
        line.hidden = (kind === "bmc") !== (chosen !== null);
      });
    };
    if (csr && csr.disabled) csr.dataset.offAtFirst = "1";
    bmcs.forEach((box) => box.addEventListener("change", apply));
    apply();
  };

  //
  // Wired on load and again after live.js has swapped in the page's content
  // while a certificate job runs: the fields, the radios and the form are new
  // elements, and what was typed has been carried into them.
  //
  const all = ({ target }) => {
    wire(target);
    bmcAlone(target);
    carryForm(target);
    carryImport(target);
  };
  window.addEventListener("DOMContentLoaded", all);
  document.addEventListener("haprion:redrawn", all);
})();
