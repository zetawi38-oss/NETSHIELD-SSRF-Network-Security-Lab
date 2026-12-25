/* NETSHIELD Landing Page Live Hydration (CSP-safe, zero inline JS) */
(function () {
  "use strict";

  async function hydrateHeroStatus() {
    const badge = document.getElementById("hero-health-badge");
    const sourceBadge = document.getElementById("hero-source-badge");
    const appIpEl = document.getElementById("svg-app-ip");
    const apiIpEl = document.getElementById("svg-api-ip");

    try {
      const res = await fetch("/api/overview");
      if (!res.ok) throw new Error("status " + res.status);
      const data = await res.json();

      if (badge) {
        const apiState = data.status && data.status.internal_api === "online"
          ? "Internal API Online"
          : "App Online (API Unreachable)";
        badge.textContent = "● " + apiState;
        badge.className = data.status && data.status.internal_api === "online"
          ? "badge badge-matcha"
          : "badge badge-warning";
      }

      if (sourceBadge && data.status) {
        sourceBadge.textContent = data.status.data_source === "live-docker-api"
          ? "Live Docker API"
          : "Live Probe + Metadata";
      }

      if (appIpEl && data.topology_summary) {
        appIpEl.textContent = "IP: " + (data.topology_summary.app_ip || "dynamic");
      }
      if (apiIpEl && data.topology_summary) {
        apiIpEl.textContent = "IP: " + (data.topology_summary.internal_api_ip || "dynamic");
      }
    } catch (_err) {
      if (badge) {
        badge.textContent = "● Lab Status Unavailable";
        badge.className = "badge badge-neutral";
      }
    }
  }

  document.addEventListener("DOMContentLoaded", hydrateHeroStatus);
})();
