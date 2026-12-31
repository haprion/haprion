(() => {
  "use strict";

  //
  // The confirm button is greyed until a target is ticked, the way the
  // registry's delete button is until a certificate is. The server refuses
  // an empty choice as well; this only saves the round trip.
  //
  const wire = ({ target }) => {
    const picks = Array.from(target.querySelectorAll("[data-target-pick]"));
    const submit = target.querySelector("[data-target-submit]");
    if (!submit || !picks.length) return;
    const update = () => {
      // A locked, pre-ticked target (already published) is not a choice.
      submit.disabled = !picks.some((pick) => pick.checked && !pick.disabled);
    };
    picks.forEach((pick) => pick.addEventListener("change", update));
    update();
  };

  // And again after live.js has swapped the page's content in.
  window.addEventListener("DOMContentLoaded", wire);
  document.addEventListener("haprion:redrawn", wire);
})();
