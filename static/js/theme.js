(() => {
  const root = document.documentElement;
  const storageKey = "netguard-theme";

  let theme = "dark";
  try {
    if (localStorage.getItem(storageKey) === "light") theme = "light";
  } catch {
    // Theme switching still works when browser storage is unavailable.
  }
  root.dataset.theme = theme;

  function updateToggle(toggle) {
    const light = root.dataset.theme === "light";
    toggle.textContent = light ? "Dark mode" : "Light mode";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector("[data-theme-toggle]");
    if (!toggle) return;
    updateToggle(toggle);
    toggle.addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
      try {
        localStorage.setItem(storageKey, root.dataset.theme);
      } catch {
        // The selected theme applies for the current page.
      }
      updateToggle(toggle);
    });
  });
})();
