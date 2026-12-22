/*
 * dashboard.js - security monitor charts (Chart.js, served from static/js:
 * no CDN, so a hijacked CDN cannot inject code into an admin-only page).
 * Redraws when live.js reports new events (at most every 15 s).
 */
(function () {
  "use strict";
  var canvas = document.getElementById("activity-chart");
  var typesCanvas = document.getElementById("types-chart");
  if (!canvas || typeof Chart === "undefined") return;

  var css = getComputedStyle(document.documentElement);
  function v(name, fallback) { return css.getPropertyValue(name).trim() || fallback; }
  var C = {
    muted: v("--muted", "#5b6b82"), line: v("--line", "#d3dce7"), cobalt: v("--cobalt", "#2747d8"),
    verified: v("--verified", "#0e8a6a"), flare: v("--flare", "#e0412f"), amber: v("--amber", "#c98a0b")
  };
  Chart.defaults.color = C.muted;
  Chart.defaults.borderColor = C.line;
  Chart.defaults.font.family = '"Plex Sans", system-ui, sans-serif';
  Chart.defaults.font.size = 12;
  Chart.defaults.plugins.legend.labels.boxWidth = 12;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) Chart.defaults.animation = false;

  function alpha(hex, a) {
    var n = parseInt(hex.replace("#", ""), 16);
    return "rgba(" + (n >> 16 & 255) + "," + (n >> 8 & 255) + "," + (n & 255) + "," + a + ")";
  }

  var activity = null, types = null, last = 0;

  function draw(d) {
    if (!activity) {
      activity = new Chart(canvas, {
        type: "line",
        data: { labels: d.labels, datasets: [
          { label: "Successful sign-ins", data: d.login_success, borderColor: C.verified, backgroundColor: alpha(C.verified, .12), fill: true, tension: .35, cubicInterpolationMode: "monotone", pointRadius: 0, borderWidth: 2 },
          { label: "Failed sign-ins", data: d.login_failed, borderColor: C.flare, backgroundColor: alpha(C.flare, .10), fill: true, tension: .35, cubicInterpolationMode: "monotone", pointRadius: 0, borderWidth: 2 },
          { label: "New accounts", data: d.registrations, borderColor: C.cobalt, fill: false, tension: .35, cubicInterpolationMode: "monotone", pointRadius: 0, borderWidth: 2, borderDash: [5, 4] }
        ] },
        options: {
          responsive: true, maintainAspectRatio: false,
          interaction: { mode: "index", intersect: false },
          plugins: { legend: { position: "bottom", align: "start" } },
          scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 8 } },
                    y: { beginAtZero: true, ticks: { precision: 0 } } }
        }
      });
      types = new Chart(typesCanvas, {
        type: "bar",
        data: { labels: d.by_type.labels, datasets: [{ data: d.by_type.counts, backgroundColor: alpha(C.cobalt, .8), borderRadius: 4, barThickness: 14 }] },
        options: {
          indexAxis: "y", responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } }
        }
      });
    } else {
      activity.data.labels = d.labels;
      activity.data.datasets[0].data = d.login_success;
      activity.data.datasets[1].data = d.login_failed;
      activity.data.datasets[2].data = d.registrations;
      activity.update();
      types.data.labels = d.by_type.labels;
      types.data.datasets[0].data = d.by_type.counts;
      types.update();
    }
  }

  function load() {
    last = Date.now();
    fetch(canvas.dataset.url, { credentials: "same-origin", headers: { "X-Live-Poll": "1" } })
      .then(function (r) { return r.json(); })
      .then(draw)
      .catch(function () { /* the live pill already reports connection problems */ });
  }

  document.addEventListener("live:events", function () {
    if (Date.now() - last > 15000) load();
  });
  load();
})();
