(() => {
  //
  // Wired on load and again after live.js has swapped in the page's content
  // while a certificate job runs: the rows, the count and the search are new
  // elements, and the ticks the reader made have been carried into them.
  //
  const wire = ({ target }) => {
    const options = Array.from(target.querySelectorAll("[data-receiver-option]"));
    if (!options.length) return;

    const count = target.querySelector("[data-receiver-count]");
    const search = target.querySelector("[data-receiver-search]");
    const empty = target.querySelector("[data-receiver-empty]");

    // Every ticked row in the list, clusters included: the list is one list now.
    const list = target.querySelector("[data-receiver-options]");
    const inputs = Array.from((list || target).querySelectorAll('input[type="checkbox"]'));
    const updateCount = () => {
      if (!count) return;
      const selected = inputs.filter((input) => input.checked).length;
      count.textContent = `${selected} selected`;
    };

    inputs.forEach((input) => input.addEventListener("change", updateCount));
    updateCount();

    if (!search) return;
    search.hidden = false;
    const input = search.querySelector("input");
    input.addEventListener("input", () => {
      const query = input.value.trim().toLocaleLowerCase();
      let visible = 0;
      options.forEach((option) => {
        const matches = option.textContent.toLocaleLowerCase().includes(query);
        option.hidden = !matches;
        if (matches) visible += 1;
      });
      if (empty) empty.hidden = visible !== 0;
    });
  };

  wire({ target: document });
  document.addEventListener("haprion:redrawn", wire);
})();
