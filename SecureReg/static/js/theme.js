/*
 * theme.js - light / dark mode button (templates/partials/theme_toggle.html).
 * Loaded in <head> without defer, so the page is never drawn in the wrong colours first.
 * Until the person chooses, the computer's own setting is followed. The choice is kept in
 * localStorage: only the word "light" or "dark", nothing personal.
 * Loaded as an external file: the CSP forbids inline scripts.
 */
(function () {
  "use strict";
  var root = document.documentElement, KEY = "theme";
  var system = window.matchMedia("(prefers-color-scheme: dark)");

  function saved() {
    try {
      var v = localStorage.getItem(KEY);
      return v === "dark" || v === "light" ? v : null;
    } catch (e) { return null; }               // storage switched off: follow the computer
  }

  function apply() {
    var theme = saved() || (system.matches ? "dark" : "light");
    set(theme);
  }

  function set(theme) {
    var changed = root.dataset.theme && root.dataset.theme !== theme;
    root.dataset.theme = theme;
    label();
    if (changed) document.dispatchEvent(new Event("themechange"));   // dashboard.js redraws its charts
  }

  function label() {
    var text = root.dataset.theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
    document.querySelectorAll(".theme-toggle").forEach(function (b) {
      b.setAttribute("aria-label", text);
      b.title = text;
    });
  }

  apply();
  system.addEventListener("change", apply);
  window.addEventListener("storage", function (e) { if (e.key === KEY) apply(); });   // other open tabs
  document.addEventListener("DOMContentLoaded", label);
  document.addEventListener("click", function (e) {
    if (!e.target.closest(".theme-toggle")) return;
    var next = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem(KEY, next); } catch (err) { /* still works for this page */ }
    set(next);
  });
})();
