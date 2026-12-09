(() => {
  const table = document.querySelector("[data-results-table]");
  if (!table) return;
  const rows = Array.from(table.querySelectorAll("[data-finding]"));
  const filters = document.querySelector("[data-results-filter]");
  if (!filters || !rows.length) return;

  const body = table.tBodies[0];
  const empty = table.querySelector("[data-empty-filter]");
  const count = document.querySelector("[data-visible-findings]");
  const severityOrder = ["info", "low", "medium", "high", "critical"];
  const numericFields = new Set(["port", "score", "severity"]);
  const headers = table.querySelectorAll("[data-sort-column]");

  function updateFilter(selected) {
    const level = selected.dataset.filter;
    let visible = 0;
    for (const row of rows) {
      const matches = level === "all" || row.dataset.severity === level;
      row.hidden = !matches;
      if (matches) visible++;
    }
    for (const button of filters.querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button === selected));
    }
    empty.hidden = visible > 0;
    count.textContent = `${visible} of ${rows.length} shown`;
  }

  function sortValue(row, key) {
    if (key === "severity") return severityOrder.indexOf(row.dataset.severity);
    const value = row.dataset[key];
    if (numericFields.has(key)) return value ? Number(value) : null;
    return value || null;
  }

  for (const header of headers) {
    const active = document.createElement("button");
    active.type = "button";
    active.className = "sort-control";
    active.textContent = header.textContent;
    header.replaceChildren(active);
    active.addEventListener("click", () => {
      const key = header.dataset.sortColumn;
      const previous = header.getAttribute("aria-sort");
      const descending = previous === "ascending" || (!previous && ["score", "severity"].includes(key));
      for (const other of headers) other.removeAttribute("aria-sort");
      header.setAttribute("aria-sort", descending ? "descending" : "ascending");
      rows.sort((a, b) => {
        const left = sortValue(a, key);
        const right = sortValue(b, key);
        if (left === right) return 0;
        if (left === null) return 1;
        if (right === null) return -1;
        const result = typeof left === "number"
          ? left - right
          : left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" });
        return descending ? -result : result;
      });
      body.prepend(...rows);
    });
  }
  filters.hidden = false;
  filters.addEventListener("click", (event) => {
    const selected = event.target.closest("[data-filter]");
    if (selected) updateFilter(selected);
  });
})();
