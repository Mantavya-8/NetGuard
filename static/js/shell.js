(() => {
  const shell = document.querySelector("[data-shell]");
  const sidebarToggle = document.querySelector("[data-sidebar-toggle]");
  const sidebarClose = document.querySelector("[data-sidebar-close]");
  const palette = document.querySelector("[data-command-dialog]");
  const query = document.querySelector("[data-command-query]");
  const results = document.querySelector("[data-command-results]");
  const empty = document.querySelector("[data-command-empty]");
  const assetLink = document.querySelector("[data-command-assets]");
  const assetBase = assetLink.href;

  function setSidebar(open) {
    shell.classList.toggle("sidebar-open", open);
    sidebarToggle.setAttribute("aria-expanded", String(open));
    if (open) document.querySelector(".shell-brand").focus();
    if (!open && window.matchMedia("(max-width: 940px)").matches) sidebarToggle.focus();
  }

  sidebarToggle.addEventListener("click", () => {
    setSidebar(sidebarToggle.getAttribute("aria-expanded") === "false");
  });
  sidebarClose.addEventListener("click", () => setSidebar(false));

  const commands = Array.from(document.querySelectorAll("[data-command-link]"), (link) => ({
    label: link.textContent.trim(),
    href: link.href,
  }));

  function updateCommands() {
    const term = query.value.trim();
    const matches = commands.filter(({ label }) =>
      label.toLowerCase().includes(term.toLowerCase()),
    );
    results.replaceChildren(...matches.map(({ label, href }) => {
      const item = document.createElement("li");
      const link = document.createElement("a");
      link.textContent = label;
      link.href = href;
      item.appendChild(link);
      return item;
    }));
    empty.classList.toggle("hidden", matches.length > 0);
    const url = new URL(assetBase);
    if (term) url.searchParams.set("search", term);
    assetLink.href = url.href;
  }

  function openPalette() {
    if (palette.open) return;
    query.value = "";
    updateCommands();
    palette.showModal();
    query.focus();
  }

  document.querySelector("[data-command-open]").addEventListener("click", openPalette);
  query.addEventListener("input", updateCommands);
  query.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      (results.querySelector("a") || assetLink).focus();
    } else if (event.key === "Enter") {
      event.preventDefault();
      (results.querySelector("a") || assetLink).click();
    }
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openPalette();
    } else if (event.key === "Escape" && !palette.open && shell.classList.contains("sidebar-open")) {
      setSidebar(false);
    }
  });

  const notifications = document.querySelector("[data-notifications]");
  const badge = notifications.querySelector("[data-notification-count]");
  fetch(notifications.dataset.notificationSource)
    .then((response) => response.ok ? response.json() : [])
    .then((unread) => {
      if (Array.isArray(unread) && unread.length) {
        badge.textContent = String(unread.length);
        badge.classList.remove("hidden");
      }
    })
    .catch(() => {});
})();
