"use strict";

(() => {
  const buttons = [...document.querySelectorAll("[data-mode-toggle]")];
  if (!buttons.length) return;

  let mode = null;
  let pending = false;

  function render() {
    buttons.forEach(button => {
      button.disabled = pending || mode === null;
      if (mode === null) {
        button.textContent = "Mode unavailable";
        button.title = "Could not read the dashboard mode";
        return;
      }

      const target = mode === "live" ? "demo" : "live";
      button.textContent = `${mode.toUpperCase()} → ${target.toUpperCase()}`;
      button.setAttribute("aria-label", `Current mode: ${mode}. Switch all dashboards to ${target} mode`);
      button.setAttribute("aria-pressed", String(mode === "demo"));
      button.title = `Switch all dashboards to ${target} mode`;
    });
  }

  async function refresh() {
    try {
      const response = await fetch("/api/state", { cache: "no-store" });
      if (!response.ok) throw new Error(`Mode status request failed (HTTP ${response.status})`);
      const state = await response.json();
      if (state.mode !== "live" && state.mode !== "demo") {
        throw new Error("Server returned an invalid dashboard mode");
      }
      mode = state.mode;
      document.documentElement.dataset.mode = mode;
      render();
    } catch (error) {
      console.error("Could not read dashboard mode", error);
      if (mode === null) render();
    }
  }

  async function switchMode() {
    if (pending || mode === null) return;
    const target = mode === "live" ? "demo" : "live";
    const message = target === "demo"
      ? "Switch all dashboards to DEMO mode? Live log processing will pause until you switch back. Demo alert and case changes are kept separately from live data."
      : "Switch all dashboards to LIVE mode? The dashboard will use your local pipeline data and resume log processing.";
    if (!window.confirm(message)) return;

    pending = true;
    render();
    try {
      const response = await fetch("/api/mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: target })
      });
      if (!(response.headers.get("content-type") || "").includes("application/json")) {
        throw new Error(`This server does not support runtime mode switching (HTTP ${response.status}). Restart the dashboard service and try again.`);
      }
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || `Mode switch failed (HTTP ${response.status})`);
      mode = result.mode;
      document.documentElement.dataset.mode = mode;
    } catch (error) {
      console.error("Could not switch dashboard mode", error);
      window.alert(`Could not switch dashboard mode: ${error.message}`);
      await refresh();
    } finally {
      pending = false;
      render();
    }
  }

  buttons.forEach(button => button.addEventListener("click", switchMode));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
  });
  refresh();
  window.setInterval(refresh, 3000);
})();
