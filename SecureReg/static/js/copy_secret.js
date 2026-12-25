/*
 * copy_secret.js - "Copy key" button on the two-factor setup page.
 * The button stays hidden unless the browser offers the Clipboard API, so it never shows and then fails.
 * Loaded as an external file: the CSP forbids inline scripts.
 */
(function () {
  "use strict";
  var btn = document.getElementById("copy-secret");
  var note = document.getElementById("copy-note");
  if (!btn || !navigator.clipboard || !window.isSecureContext) return;
  btn.hidden = false;
  btn.addEventListener("click", function () {
    navigator.clipboard.writeText(btn.dataset.secret).then(function () {
      btn.textContent = "Copied";
      if (note) note.textContent = "";
      window.setTimeout(function () { btn.textContent = "Copy key"; }, 2000);
    }, function () {
      if (note) note.textContent = "Couldn't copy. Select the key and copy it by hand.";
    });
  });
})();
