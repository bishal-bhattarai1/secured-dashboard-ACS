/*
 * rail.js - lights up the checkpoint rail as the person fills in the form.
 *
 * Purely a guide: it reads what the other scripts already show (the strength
 * checklist, the passwords-match line, the CAPTCHA inputs). The server checks
 * everything again on submit.
 */
(function () {
  "use strict";
  var rail = document.getElementById("checkpoints");
  var form = document.querySelector("form[data-flow]");
  if (!rail || !form) return;
  var flow = form.getAttribute("data-flow");

  function $(id) { return document.getElementById(id); }
  function val(id) { var el = $(id); return el ? el.value.trim() : ""; }

  function humanDone() {
    var box = $("captcha-box");
    if (!box) return null;                       // no CAPTCHA on this form
    var type = val("captcha-type");
    if (type === "grid") return !!box.querySelector('.captcha-tile[aria-pressed="true"]');
    if (type === "slider") return val("captcha-telemetry") !== "";
    return val("id_captcha_answer").length >= 1;
  }

  var checks = {
    register: {
      details: function () {
        return /^[A-Za-z0-9_.\-]{3,30}$/.test(val("id_username")) && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(val("id_email"));
      },
      password: function () {
        var strong = document.querySelector('#strength-checklist [data-rule="strong_enough"]');
        var match = $("password-match");
        return !!(strong && strong.classList.contains("ok") && match && match.classList.contains("ok"));
      },
      email: function () { return false; }       // happens on the next page
    },
    login: {
      password: function () { return val("id_username") !== "" && val("id_password") !== ""; },
      human: humanDone,
      "2fa": function () { return false; }
    },
    change: {
      confirm: function () { return val("id_old_password") !== "" || /^\d{6}$/.test(val("id_code")); }
    }
  };
  checks.change.password = checks.register.password;
  checks = checks[flow];
  if (!checks) return;

  var STATUS = { done: "Passed", current: "In progress", todo: "", skip: "Not needed" };

  function update() {
    var items = rail.querySelectorAll(".checkpoint");
    var currentSet = false;
    Array.prototype.forEach.call(items, function (li) {
      var key = li.getAttribute("data-step");
      var before = li.getAttribute("data-state");
      if (before === "skip") return;
      var test = checks[key];
      var passed = test ? test() : false;
      var state;
      if (passed === null) state = "skip";
      else if (passed) state = "done";
      else if (!currentSet) { state = "current"; currentSet = true; }
      else state = "todo";

      if (state !== before) {
        li.setAttribute("data-state", state);
        if (state === "current") li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
        var status = li.querySelector("[data-status]");
        // The server has not checked the current password yet, so do not say it passed.
        if (status) status.textContent = key === "confirm" && state === "done" ? "Entered" : STATUS[state];
        if (state === "done") {                  // a short "gate opened" moment, in answer to the user
          li.classList.add("just-passed");
          window.setTimeout(function () { li.classList.remove("just-passed"); }, 450);
        }
      }
    });
  }

  ["input", "change", "click", "keyup", "pointerup"].forEach(function (ev) {
    form.addEventListener(ev, function () { window.setTimeout(update, 0); });
  });
  // The strength result arrives from the server a moment later: watch for it.
  if (window.MutationObserver) {
    var obs = new MutationObserver(update);
    ["strength-checklist", "password-match", "captcha-box"].forEach(function (id) {
      var el = $(id);
      if (el) obs.observe(el, { attributes: true, subtree: true, attributeFilter: ["class", "aria-pressed", "value"] });
    });
  }
  update();
})();
