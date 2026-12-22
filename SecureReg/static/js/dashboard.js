/*
 * dashboard.js - draws the security monitor charts with Chart.js.
 * Chart.js is served from static/js (no CDN): a compromised or hijacked CDN
 * could otherwise inject code into an admin-only page.
 */
(function () {
  "use strict";
  var canvas = document.getElementById("activity-chart");
  if (!canvas || typeof Chart === "undefined") return;

  var muted = getComputedStyle(document.documentElement).getPropertyValue("--muted").trim() || "#667085";
  Chart.defaults.color = muted;
  Chart.defaults.font.family = "system-ui, -apple-system, Segoe UI, Roboto, sans-serif";

  fetch(canvas.dataset.url, { credentials: "same-origin" })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      new Chart(canvas, {
        type: "line",
        data: {
          labels: d.labels,
          datasets: [
            { label: "Successful logins", data: d.login_success, borderColor: "#2b8a3e", backgroundColor: "rgba(43,138,62,.12)", fill: true, tension: .3 },
            { label: "Failed logins", data: d.login_failed, borderColor: "#c92a2a", backgroundColor: "rgba(201,42,42,.10)", fill: true, tension: .3 },
            { label: "Registrations", data: d.registrations, borderColor: "#3b5bdb", backgroundColor: "rgba(59,91,219,.08)", fill: false, tension: .3 }
          ]
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          interaction: { mode: "index", intersect: false },
          scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
        }
      });

      new Chart(document.getElementById("types-chart"), {
        type: "doughnut",
        data: {
          labels: d.by_type.labels,
          datasets: [{ data: d.by_type.counts,
            backgroundColor: ["#3b5bdb", "#c92a2a", "#2b8a3e", "#e67700", "#7048e8", "#1098ad", "#d6336c", "#868e96"] }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } }
      });
    });
})();
