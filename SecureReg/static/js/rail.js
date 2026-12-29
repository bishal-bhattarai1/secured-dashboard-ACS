/*
 * rail.js - lights up the checkpoint rail as the person fills in the form.
 *
 * Purely a guide: it reads what the other scripts already show (the strength
 * meter, the passwords-match line). The server checks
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

  var checks = {
    register: {
      details: function () {
        return /^[A-Za-z0-9_.\-]{3,30}$/.test(val("id_username")) && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(val("id_email"));
      },
      password: function () {
        var strong = $("strength");
        var match = $("password-match");
        return !!(strong && strong.classList.contains("ok") && match && match.classList.contains("ok"));
      },
      email: function () { return false; }       // happens on the next page
    },
    login: {
      password: function () { return val("id_username") !== "" && val("id_password") !== ""; },
      "2fa": function () { return false; }
    }
  }[flow];
  if (!checks) return;

  // Sign-in is only checked on the server, so do not claim that anything "passed" yet.
  var STATUS = flow === "login" ? { done: "Entered", current: "", todo: "", skip: "" }
                                : { done: "Passed", current: "In progress", todo: "", skip: "Not needed" };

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
        if (status) status.textContent = STATUS[state];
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
    ["strength", "password-match"].forEach(function (id) {
      var el = $(id);
      if (el) obs.observe(el, { attributes: true, subtree: true, attributeFilter: ["class", "aria-pressed", "value"] });
    });
  }
  update();
})();
