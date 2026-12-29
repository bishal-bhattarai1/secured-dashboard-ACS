/*
 * strength.js - password UX: show/hide toggle, strong password generator,
 * live strength meter and "passwords match" indicator.
 *
 * SECURITY NOTE: everything here is for USABILITY only. The server repeats
 * every check (accounts/validators.py) because an attacker can bypass
 * client-side JavaScript entirely.
 * Loaded as an external file: the CSP forbids inline scripts.
 */
(function () {
  "use strict";

  // ---------- 1. Show / hide password toggles ----------
  document.querySelectorAll(".toggle-password").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.dataset.target);
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", String(show));
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  });

  var form = document.getElementById("register-form");
  var pw1 = document.getElementById("id_password1");
  var pw2 = document.getElementById("id_password2");
  if (!form || !pw1) return;

  // ---------- 2. Strong password generator ----------
  // SECURITY: crypto.getRandomValues is a CSPRNG. Math.random() is NOT and
  // must never be used for secrets. Rejection sampling avoids MODULO BIAS
  // (with plain `% n` some characters would be slightly more likely).
  var SETS = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*-_=+?"];
  var ALL = SETS.join("");

  function secureRandomInt(max) {
    var limit = Math.floor(0x100000000 / max) * max;   // largest multiple of max below 2^32
    var buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % max;
  }

  function generatePassword(length) {
    var chars = SETS.map(function (set) { return set[secureRandomInt(set.length)]; }); // one of each class
    while (chars.length < length) chars.push(ALL[secureRandomInt(ALL.length)]);
    for (var i = chars.length - 1; i > 0; i--) {   // Fisher-Yates shuffle with the CSPRNG
      var j = secureRandomInt(i + 1);
      var t = chars[i]; chars[i] = chars[j]; chars[j] = t;
    }
    return chars.join("");
  }

  var genBtn = document.getElementById("generate-password");
  if (genBtn) {
    genBtn.addEventListener("click", function () {
      var pwd = generatePassword(20);   // 20 chars from 70 symbols ~ 122 bits
      pw1.value = pwd;
      if (pw2) pw2.value = pwd;
      pw1.type = "text";               // show it so the user can save it
      var toggle = document.querySelector('.toggle-password[data-target="id_password1"]');
      if (toggle) {
        toggle.textContent = "Hide";
        toggle.setAttribute("aria-pressed", "true");
        toggle.setAttribute("aria-label", "Hide password");
      }
      var note = document.getElementById("generated-note");
      if (note) note.hidden = false;
      pw1.dispatchEvent(new Event("input"));
    });
  }

  // ---------- 3. Live strength meter ----------
  // Score 0-100 = effective bits of entropy (accounts/password_strength.py).
  var meter = document.getElementById("strength");
  var bar = document.getElementById("strength-bar");
  var label = document.getElementById("strength-label");
  var bitsEl = document.getElementById("strength-bits");
  var hint = document.getElementById("strength-hint");
  var EMPTY_HINT = hint.textContent;
  var times = document.getElementById("strength-times");
  var warningsEl = document.getElementById("strength-warnings");
  var suggestionsEl = document.getElementById("strength-suggestions");
  var BANDS = [[28, "Very weak"], [36, "Weak"], [60, "Fair"], [80, "Strong"], [Infinity, "Very strong"]];
  var REQUIRED = ["length", "not_common", "no_username", "strong_enough"];
  var TOP = ["password", "123456", "qwerty", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "abc123", "111111"];

  function level(score) {
    for (var i = 0; i < BANDS.length; i++) if (score < BANDS[i][0]) return i;
    return BANDS.length - 1;
  }

  // Quick local estimate (naive bits minus rough penalties) so the meter
  // reacts instantly; replaced by the server's authoritative result, which
  // knows the full 10k list, keyboard walks, leetspeak and so on.
  function localEstimate(p) {
    if (!p) return 0;
    var pool = 0;
    if (/[a-z]/.test(p)) pool += 26;
    if (/[A-Z]/.test(p)) pool += 26;
    if (/[0-9]/.test(p)) pool += 10;
    if (/[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(p)) pool += 33;
    if (/[^\x00-\x7f]/.test(p)) pool += 100;
    var bits = p.length * Math.log2(Math.max(pool, 1));
    var lower = p.toLowerCase();
    if (TOP.some(function (w) { return lower.indexOf(w) !== -1; })) bits -= 30;
    if (/(.)\1\1/.test(p)) bits -= 10;
    if (/(012|123|234|345|456|567|678|789|987|876|abc|bcd|cde|qwe|wer|asd|sdf|zxc|1qa|qaz)/i.test(p)) bits -= 10;
    if (/(19[5-9]\d|20[0-3]\d)/.test(p)) bits -= 7;
    return Math.max(0, Math.min(100, Math.round(bits)));
  }

  function fillList(el, items) {
    if (!el) return;
    el.textContent = "";
    (items || []).forEach(function (text) {
      var li = document.createElement("li");
      li.textContent = text;            // textContent, never innerHTML -> no XSS
      el.appendChild(li);
    });
  }

  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  function render(score, server) {
    var has = !!pw1.value;
    var lvl = server ? server.level : level(score);
    // Steps, a word, the entropy in bits and what to do next.
    meter.dataset.level = has ? lvl : "";
    Array.prototype.forEach.call(bar.children, function (step, i) { step.classList.toggle("on", has && i <= lvl); });
    label.textContent = has ? BANDS[lvl][1] : "";
    bitsEl.textContent = has ? Math.round(server ? server.entropy_bits : score) + " bits" : "";
    if (!has) hint.textContent = EMPTY_HINT;
    else if (lvl < 3) hint.textContent = "Keep going. It needs to reach Strong.";
    else if (!server) hint.textContent = "Looking good.";
    if (!server) {
      if (!has) {
        meter.classList.remove("ok");
        fillList(warningsEl, []); fillList(suggestionsEl, []);
        if (times) times.hidden = true;
      }
      return;
    }
    // Say what is missing only while something is; "ok" also lights the step in rail.js.
    var passed = has && REQUIRED.every(function (rule) { return server.checklist[rule]; });
    meter.classList.toggle("ok", passed);
    if (passed) hint.textContent = "Good to use.";
    else if (lvl >= 3) hint.textContent = "Almost there. One thing to fix:";
    if (times) {
      times.hidden = !has;
      setText("crack-online", server.crack_times.online);
      setText("crack-offline-slow", server.crack_times.offline_slow);
      setText("crack-offline-fast", server.crack_times.offline_fast);
    }
    // One problem and one tip at a time. The tips start with the broken rules (length, username)
    // and end with the general advice.
    var rulesMet = server.checklist.length && server.checklist.no_username;
    var tips = server.suggestions;
    fillList(warningsEl, has && !passed ? server.warnings.slice(0, 1) : []);
    fillList(suggestionsEl, has && !passed ? (rulesMet ? tips.slice(-1) : tips.slice(0, 1)) : []);
  }

  function csrfToken() {
    var el = form.querySelector('input[name="csrfmiddlewaretoken"]');
    return el ? el.value : "";
  }

  var timer = null;
  var seq = 0;
  function checkOnServer() {
    var mine = ++seq;
    var userEl = document.getElementById("id_username");
    var emailEl = document.getElementById("id_email");
    // SECURITY: POST + CSRF header; the password is never put in a URL.
    fetch(form.dataset.strengthUrl, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken() },
      body: JSON.stringify({ password: pw1.value, username: userEl ? userEl.value : "", email: emailEl ? emailEl.value : "" })
    }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) { if (data && mine === seq && pw1.value) render(data.score, data); })
      .catch(function () { /* offline or rate-limited: keep the local estimate */ });
  }

  pw1.addEventListener("input", function () {
    seq++;                                 // ignore any reply for an older value
    render(localEstimate(pw1.value));
    updateMatch();
    clearTimeout(timer);
    if (pw1.value) timer = setTimeout(checkOnServer, 250);   // debounce: one request per pause in typing
  });

  // The "no username/email" rule depends on those fields too.
  ["id_username", "id_email"].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("input", function () {
      clearTimeout(timer);
      if (pw1.value) timer = setTimeout(checkOnServer, 250);
    });
  });

  // ---------- 4. "Passwords match" indicator ----------
  var match = document.getElementById("password-match");
  function updateMatch() {
    if (!pw2 || !match) return;
    if (!pw2.value) { match.textContent = ""; match.className = "match"; return; }
    var ok = pw1.value === pw2.value;
    match.textContent = ok ? "✓ Passwords match" : "✗ Passwords do not match";
    match.className = "match " + (ok ? "ok" : "bad");
  }
  if (pw2) pw2.addEventListener("input", updateMatch);
})();
