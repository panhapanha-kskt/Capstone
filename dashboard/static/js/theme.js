"use strict";

(() => {
  const storageKey = "dns-detect-theme";
  const isTheme = value => value === "light" || value === "dark";
  const savedTheme = localStorage.getItem(storageKey);
  const initialTheme = isTheme(savedTheme) ? savedTheme : "light";

  function applyTheme(theme, persist) {
    document.documentElement.dataset.theme = theme;
    if (persist) localStorage.setItem(storageKey, theme);

    document.querySelectorAll("[data-theme-toggle]").forEach(button => {
      const dark = theme === "dark";
      button.setAttribute("aria-label", `Switch to ${dark ? "light" : "dark"} mode`);
      button.setAttribute("aria-pressed", String(dark));
      button.title = `Switch to ${dark ? "light" : "dark"} mode`;
      const icon = button.querySelector(".theme-icon");
      const label = button.querySelector(".theme-label");
      if (icon) icon.textContent = dark ? "☀" : "☾";
      if (label) label.textContent = dark ? "Light mode" : "Dark mode";
    });

    document.dispatchEvent(new CustomEvent("dns-theme-change", { detail: { theme } }));
  }

  applyTheme(initialTheme, false);

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-theme-toggle]").forEach(button => {
      button.addEventListener("click", () => {
        const nextTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
        applyTheme(nextTheme, true);
      });
    });
    applyTheme(document.documentElement.dataset.theme, false);
  });

  window.addEventListener("storage", event => {
    if (event.key === storageKey && isTheme(event.newValue)) applyTheme(event.newValue, false);
  });
})();
