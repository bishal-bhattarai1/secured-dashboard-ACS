/*
 * live.js - keeps admin pages live: polls /monitoring/api/live/ and
 * - adds new events to the top of the feed,
 * - updates the scoreboard figures and the sidebar honeypot count.
 *
 * SECURITY
 * - Event data (usernames, paths...) can be attacker-controlled, so the feed
 *   is built with textContent only - never innerHTML - and cannot inject markup.
 * - Requests carry "X-Live-Poll: 1": the server does not count them as user
 *   activity, so an unattended admin screen still times out after 15 minutes.
 * - Polling pauses while the tab is hidden, and stops if the session ends.
 */
(function () {
  "use strict";
  var pill = document.getElementById("live");
  var side = document.getElementById("side-hp");
  var url = pill ? pill.getAttribute("data-url") : (side && side.getAttribute("data-live-url"));
  if (!url || !window.fetch) return;

  var feed = document.getElementById("feed");
  var text = document.getElementById("live-text");
  var toggle = document.getElementById("live-toggle");
  var scope = pill ? pill.getAttribute("data-scope") : "all";
  // Pages without a feed only need the counters.
  var after = pill ? parseInt(pill.getAttribute("data-after"), 10) || 0 : 2147483647;
  var interval = pill ? 4000 : 15000;
  var paused = false, timer = null, stopped = false;

  function setState(state, message) {
    if (!pill) return;
    pill.setAttribute("data-state", state);
    if (text) text.textContent = message;
  }

  function el(tag, cls, content) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (content !== undefined) n.textContent = content;
    return n;
  }

  function metaPart(label, value, href) {
    var span = el("span");
    span.appendChild(document.createTextNode(label + " "));
    var code = el("code", "", value);
    if (href) {   // built by the server from the account's id, never from the event's text
      var link = el("a");
      link.href = href;
      link.appendChild(code);
      code = link;
    }
    span.appendChild(code);
    return span;
  }

  function addEvent(e) {
    var li = el("li", "sev-" + (["info", "warning", "critical"].indexOf(e.severity) >= 0 ? e.severity : "info") + " fresh");
    li.appendChild(el("span", "feed-time", e.time));
    li.appendChild(el("span", "feed-what", e.label));
    var meta = el("span", "feed-meta");
    if (e.username) meta.appendChild(metaPart("user", e.username, e.user_url));
    if (e.ip) meta.appendChild(metaPart("IP", e.ip));
    if (e.browser) meta.appendChild(el("span", "", e.browser));
    if (e.path) meta.appendChild(el("span", "", e.path));
    if (e.admin_test) meta.appendChild(el("span", "", "admin test, not blocked"));
    li.appendChild(meta);
    feed.insertBefore(li, feed.firstChild);
  }

  function updateStats(stats) {
    var nodes = document.querySelectorAll("[data-stat]");
    Array.prototype.forEach.call(nodes, function (n) {
      var key = n.getAttribute("data-stat");
      if (!(key in stats)) return;
      var value = String(stats[key]);
      if (n === side) {
        n.textContent = stats[key] > 0 ? value : "";
        n.classList.toggle("hot", stats[key] > 0);
        return;
      }
      if (n.textContent !== value) {
        n.textContent = value;
        n.classList.toggle("zero", value === "0");
        n.classList.add("bumped");
        window.setTimeout(function () { n.classList.remove("bumped"); }, 1400);
      }
    });
  }

  function poll() {
    timer = null;
    if (paused || stopped || document.hidden) return schedule();
    var q = url + "?after=" + encodeURIComponent(after) + "&scope=" + encodeURIComponent(scope);
    fetch(q, { credentials: "same-origin", cache: "no-store", headers: { "X-Live-Poll": "1", "Accept": "application/json" } })
      .then(function (r) {
        var type = r.headers.get("Content-Type") || "";
        if (r.redirected || r.status === 401 || r.status === 403 || type.indexOf("application/json") < 0) {
          stopped = true;
          throw new Error("session");
        }
        return r.json();
      })
      .then(function (d) {
        updateStats(d.stats);
        if (feed && d.events.length) {
          var empty = feed.querySelector(".feed-empty");
          if (empty) empty.remove();
          for (var i = d.events.length - 1; i >= 0; i--) addEvent(d.events[i]);
          while (feed.children.length > 60) feed.removeChild(feed.lastChild);
          document.dispatchEvent(new CustomEvent("live:events", { detail: d.events.length }));
        }
        after = Math.max(after, d.last_id);
        setState("live", "Live, updated " + d.server_time);
      })
      .catch(function (err) {
        if (stopped) {
          setState("error", "Session ended. Reload to sign in again.");
          if (toggle) toggle.hidden = true;
        } else {
          setState("error", "Connection lost, retrying");
        }
      })
      .then(schedule);
  }

  function schedule() {
    if (stopped || timer) return;
    timer = window.setTimeout(poll, interval);
  }

  if (toggle) {
    toggle.addEventListener("click", function () {
      paused = !paused;
      toggle.textContent = paused ? "Resume" : "Pause";
      toggle.setAttribute("aria-pressed", paused ? "true" : "false");
      setState(paused ? "paused" : "live", paused ? "Paused" : "Live");
      if (!paused) { if (timer) { window.clearTimeout(timer); timer = null; } poll(); }
    });
  }
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !paused && !stopped) { if (timer) { window.clearTimeout(timer); timer = null; } poll(); }
  });
  poll();
})();
