/*
 * backup_codes.js - "Download" and "Copy" on the page that shows new 2FA backup codes.
 * The file is made in the browser from the codes on the page; nothing is sent anywhere.
 * Loaded as an external file: the CSP forbids inline scripts.
 */
(function () {
  "use strict";
  var list = document.getElementById("backup-codes");
  if (!list) return;
  var download = document.getElementById("download-codes"), copy = document.getElementById("copy-codes");
  var note = document.getElementById("codes-note");
  var codes = Array.prototype.map.call(list.querySelectorAll("code"), function (c) { return c.textContent; });
  var text = "SecureReg backup codes for " + list.dataset.username + "\r\n" +
             "Created " + new Date().toLocaleString() + ". Each code works once.\r\n\r\n" + codes.join("\r\n") + "\r\n";

  function flash(btn, message) {
    var label = btn.textContent;
    btn.textContent = message;
    btn.disabled = true;
    window.setTimeout(function () { btn.textContent = label; btn.disabled = false; }, 2000);
  }

  download.hidden = false;
  download.addEventListener("click", function () {
    var url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    var a = document.createElement("a");
    a.href = url;
    a.download = "securereg-backup-codes-" + list.dataset.username + ".txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    flash(download, "Downloaded");
  });

  // Hidden unless the browser offers the Clipboard API, so it never shows and then fails.
  if (!navigator.clipboard || !window.isSecureContext) return;
  copy.hidden = false;
  copy.addEventListener("click", function () {
    navigator.clipboard.writeText(text).then(function () {
      note.textContent = "";
      flash(copy, "Copied");
    }, function () {
      note.textContent = "Couldn't copy. Use Download, or select the codes and copy them by hand.";
    });
  });
})();
