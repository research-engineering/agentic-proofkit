(() => {
  const search = /** @type {HTMLInputElement} */ (document.getElementById("proofkit-search"));
  const showIds = /** @type {HTMLInputElement} */ (document.getElementById("proofkit-show-ids"));
  const openDetails = /** @type {HTMLInputElement} */ (document.getElementById("proofkit-open-details"));
  const viewMode = /** @type {HTMLSelectElement | null} */ (document.getElementById("proofkit-view-mode"));
  const count = /** @type {HTMLElement} */ (document.getElementById("proofkit-visible-count"));
  const cards = Array.from(/** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll("[data-proofkit-card]")));
  const cardGroups = Array.from(/** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll("[data-proofkit-card-group]")));
  const cardSection = /** @type {HTMLElement | null} */ (document.querySelector("[data-proofkit-card-section]"));
  const tableSection = /** @type {HTMLElement | null} */ (document.querySelector("[data-proofkit-table-section]"));
  const rows = Array.from(/** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll("[data-proofkit-table-row]")));
  const filters = Array.from(/** @type {NodeListOf<HTMLSelectElement>} */ (document.querySelectorAll("[data-proofkit-filter]")));

  // Static records and queries use the same runtime's lowercase semantics.
  const searchKeys = new Map([...cards, ...rows].map(item => [item, (item.getAttribute("data-search") || "").toLowerCase()]));

  /** @param {HTMLElement} item @param {string} query */
  function matchesFilters(item, query) {
    const matchesSearch = query === "" || (searchKeys.get(item) || "").includes(query);
    const matchesFieldFilters = filters.every(filter => {
      const value = filter.value;
      return value === "" || JSON.parse(item.getAttribute("data-filter-" + filter.getAttribute("data-filter-key")) || "[]").includes(value);
    });
    return matchesSearch && matchesFieldFilters;
  }

  function applyFilters() {
    const query = (search.value || "").trim().toLowerCase();
    let visible = 0;
    for (const card of cards) {
      const shown = matchesFilters(card, query);
      card.hidden = !shown;
      if (shown) visible += 1;
    }
    for (const row of rows) row.hidden = !matchesFilters(row, query);
    for (const group of cardGroups) {
      const children = /** @type {NodeListOf<HTMLElement>} */ (group.querySelectorAll("[data-proofkit-card]"));
      group.hidden = Array.from(children).every(card => card.hidden);
    }
    const mode = viewMode ? viewMode.value : "cards";
    if (cardSection) cardSection.hidden = mode === "table";
    if (tableSection) tableSection.hidden = mode !== "table";
    document.documentElement.dataset.showIds = showIds.checked ? "true" : "false";
    count.textContent = String(visible);
  }

  function applyDetails() {
    for (const detail of document.querySelectorAll("details")) detail.open = openDetails.checked;
  }

  function installDownloads() {
    for (const button of document.querySelectorAll("[data-proofkit-download]")) {
      button.addEventListener("click", () => {
        const binary = atob(button.getAttribute("data-download-content") || "");
        const bytes = new Uint8Array(binary.length);
        for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
        const blob = new Blob([bytes], {type: "application/octet-stream"});
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = button.getAttribute("data-download-file") || "proofkit-rendered-view";
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(link.href);
      });
    }
  }

  /** @param {string} hash */
  function revealHierarchyTarget(hash) {
    const target = document.getElementById(hash.slice(1));
    if (!target?.closest("[hidden]")) return null;
    if (viewMode && viewMode.value !== "cards") {
      viewMode.value = "cards";
      applyFilters();
    }
    if (target.closest("[hidden]")) {
      search.value = "";
      for (const filter of filters) filter.value = "";
      applyFilters();
    }
    return target;
  }

  const hierarchyHashes = new Set();
  for (const link of document.querySelectorAll('.hierarchy a[href^="#"]')) {
    const hash = link.getAttribute("href") || "";
    hierarchyHashes.add(hash);
    link.addEventListener("click", () => revealHierarchyTarget(hash));
  }
  window.addEventListener("hashchange", () => {
    const hash = window.location.hash;
    if (hierarchyHashes.has(hash)) revealHierarchyTarget(hash)?.scrollIntoView({block: "start"});
  });
  search.addEventListener("input", applyFilters);
  document.addEventListener("focusin", (event) => {
    const focused = event.target;
    if (!(focused instanceof HTMLElement) || focused === document.body || focused === document.documentElement) return;
    const reveal = (center = false) => {
      const box = focused.getBoundingClientRect();
      if (box.top < 0 || box.bottom > document.documentElement.clientHeight || box.left < 0 || box.right > document.documentElement.clientWidth) {
        focused.scrollIntoView({block: center ? "center" : "nearest", inline: "nearest"});
      }
    };
    reveal();
    // Firefox can finish scrolling the search caret after Tab has moved focus.
    // Recheck once before paint unless the reader has since taken control.
    if (event.relatedTarget !== search || !focused.matches(":focus-visible")) return;
    const pending = new AbortController();
    for (const type of ["focusout", "keydown", "pointerdown", "touchstart", "wheel", "click"]) {
      document.addEventListener(type, () => pending.abort(), {capture: true, passive: true, signal: pending.signal});
    }
    requestAnimationFrame(() => {
      if (pending.signal.aborted) return;
      pending.abort();
      if (document.hasFocus() && document.activeElement === focused) reveal(true);
    });
  });
  showIds.addEventListener("change", applyFilters);
  openDetails.addEventListener("change", applyDetails);
  if (viewMode) viewMode.addEventListener("change", applyFilters);
  for (const filter of filters) filter.addEventListener("change", applyFilters);
  installDownloads();
  applyFilters();
})();
