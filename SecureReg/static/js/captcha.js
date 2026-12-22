/*
 * captcha.js - refresh the CAPTCHA or switch between text and maths types
 * without reloading the page. The answer is never sent to the browser - only
 * a random key and the image URL (see captcha/views.py).
 */
(function () {
  "use strict";
  var box = document.getElementById("captcha-box");
  if (!box) return;

  var img = document.getElementById("captcha-image");
  var keyInput = document.getElementById("captcha-key");
  var typeInput = document.getElementById("captcha-type");
  var answer = document.getElementById("id_captcha_answer");
  var hint = document.getElementById("captcha-hint");
  var switchBtn = document.getElementById("captcha-switch");

  function load(kind) {
    fetch(box.dataset.newUrl + "?type=" + encodeURIComponent(kind), { credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 429) throw new Error("Too many requests - wait a minute.");
        return r.json();
      })
      .then(function (data) {
        img.src = data.image_url;
        keyInput.value = data.key;
        typeInput.value = data.kind;
        switchBtn.dataset.kind = data.kind;
        switchBtn.textContent = data.kind === "math" ? "Use text instead" : "Use a maths question";
        hint.textContent = data.kind === "math"
          ? "Solve the sum shown in the image."
          : "Type the characters in the image (not case-sensitive).";
        answer.value = "";
        answer.focus();
      })
      .catch(function (err) { hint.textContent = err.message; });
  }

  document.getElementById("captcha-refresh").addEventListener("click", function () {
    load(typeInput.value);
  });
  switchBtn.addEventListener("click", function () {
    load(switchBtn.dataset.kind === "math" ? "image" : "math");
  });
})();
