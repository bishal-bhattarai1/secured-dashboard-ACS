/*
 * otp.js - "Verify your email" page: counts down until a new code may be
 * requested. Only for convenience; the server enforces the same cooldown.
 */
(function () {
  "use strict";
  var btn = document.getElementById("resend-code");
  var note = document.getElementById("resend-note");
  if (!btn) return;
  var left = parseInt(btn.getAttribute("data-wait"), 10) || 0;

  function tick() {
    if (left <= 0) {
      btn.disabled = false;
      if (note) note.textContent = "";
      return;
    }
    btn.disabled = true;
    if (note) note.textContent = "You can ask for a new code in " + left + " s.";
    left -= 1;
    window.setTimeout(tick, 1000);
  }
  tick();

  // Keep only digits as the user types or pastes "123 456".
  var input = document.getElementById("id_code");
  if (input) {
    input.addEventListener("input", function () {
      var digits = input.value.replace(/\D/g, "").slice(0, 6);
      if (digits !== input.value) input.value = digits;
    });
  }
})();
