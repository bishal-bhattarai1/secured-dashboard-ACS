/*
 * captcha.js - the CAPTCHA widget (templates/captcha/widget.html):
 *   - a pop-up (<dialog>) over a blurred page, opened by "Sign in" or by the public
 *     sign-up form's button. It loads a
 *     check of a random type from GET /captcha/new/ (base64 images, never the answer);
 *     the arrow button (a random check of a different type) appears only after
 *     SHOW_REFRESH_AFTER wrong answers, or if a check could not be loaded
 *   - "Verify" posts the form in the background, so a wrong answer keeps
 *     the pop-up, the password and the same check; a new check comes only when
 *     its tries are used up (CAPTCHA_MAX_ATTEMPTS) or it expires
 *   - photo grid: toggle tiles (buttons with aria-pressed - keyboard friendly)
 *   - slider: drag the piece with mouse/touch/pen, or arrow keys; records
 *     drag telemetry (duration, move events, vertical wobble) that the
 *     server uses to reject bot-like drags (captcha/service.py)
 * Everything is re-checked on the server. Loaded as an external file: the
 * CSP forbids inline scripts.
 */
(function () {
  "use strict";
  var box = document.getElementById("captcha-box");
  if (!box) return;

  var $ = function (id) { return document.getElementById(id); };
  var img = $("captcha-image"), piece = $("captcha-piece"), grid = $("captcha-grid");
  var slider = $("captcha-slider"), track = $("slider-track"), handle = $("slider-handle");
  var answer = $("id_captcha_answer"), answerWrap = $("captcha-answer-wrap");
  var keyInput = $("captcha-key"), typeInput = $("captcha-type"), telInput = $("captcha-telemetry");
  var prompt = $("captcha-prompt"), lead = $("captcha-lead"), example = $("captcha-example");
  var help = $("captcha-help"), info = $("captcha-info"), refresh = $("captcha-refresh");
  var SHOW_REFRESH_AFTER = 2, wrong = 0;        // wrong answers since the pop-up opened
  var verify = $("captcha-verify"), captchaError = $("captcha-error"), formError = $("login-error") || $("signup-error");
  var form = box.closest("form"), isLogin = form.dataset.flow === "login";
  var tiles = Array.prototype.slice.call(box.querySelectorAll(".captcha-tile"));

  var state = { type: "", width: 0, pieceY: 0, pieceSize: 0, pos: 0, drag: null, keys: null };

  function num(v) { var n = parseFloat(v); return isNaN(n) ? 0 : n; }

  // ---------------- slider ----------------
  function scale() { return state.width ? img.clientWidth / state.width : 1; }

  function place() {
    if (state.type !== "slider") return;
    var s = scale();
    piece.style.width = state.pieceSize * s + "px";      // CSSOM from JS is allowed by the CSP
    piece.style.top = state.pieceY * s + "px";
    piece.style.left = state.pos * s + "px";
    track.style.width = img.clientWidth + "px";
    handle.style.width = state.pieceSize * s + "px";
    handle.style.left = state.pos * s + "px";
  }

  function setPos(x) {
    var max = state.width - state.pieceSize;
    state.pos = Math.max(0, Math.min(max, x));
    answer.value = String(Math.round(state.pos));
    handle.setAttribute("aria-valuenow", String(Math.round(state.pos)));
    handle.setAttribute("aria-valuemax", String(Math.round(max)));
    place();
  }

  function stdDev(values) {
    if (values.length < 2) return 0;
    var mean = values.reduce(function (a, b) { return a + b; }, 0) / values.length;
    var v = values.reduce(function (a, b) { return a + (b - mean) * (b - mean); }, 0) / values.length;
    return Math.round(Math.sqrt(v) * 100) / 100;
  }

  function startDrag(e) {
    if (state.type !== "slider") return;
    e.preventDefault();
    (e.target.setPointerCapture ? e.target : handle).setPointerCapture(e.pointerId);
    state.drag = { x0: e.clientX, pos0: state.pos, t0: performance.now(), moves: 0, ys: [e.clientY] };
    handle.classList.add("dragging");
  }
  function moveDrag(e) {
    if (!state.drag) return;
    state.drag.moves++;
    state.drag.ys.push(e.clientY);
    setPos(state.drag.pos0 + (e.clientX - state.drag.x0) / scale());
  }
  function endDrag() {
    if (!state.drag) return;
    var d = state.drag;
    state.drag = null;
    handle.classList.remove("dragging");
    telInput.value = JSON.stringify({ input: "pointer", duration: Math.round(performance.now() - d.t0),
                                      moves: d.moves, y_var: stdDev(d.ys) });
  }
  [handle, piece].forEach(function (el) {
    el.addEventListener("pointerdown", startDrag);
    el.addEventListener("pointermove", moveDrag);
    el.addEventListener("pointerup", endDrag);
    el.addEventListener("pointercancel", endDrag);
  });

  // Keyboard alternative (accessibility): arrows move 2px, Shift+arrows 10px.
  handle.addEventListener("keydown", function (e) {
    var step = e.shiftKey ? 10 : 2, x = null;
    if (e.key === "ArrowRight" || e.key === "ArrowUp") x = state.pos + step;
    else if (e.key === "ArrowLeft" || e.key === "ArrowDown") x = state.pos - step;
    else if (e.key === "Home") x = 0;
    else if (e.key === "End") x = state.width;
    if (x === null) return;
    e.preventDefault();
    if (!state.keys) state.keys = { t0: performance.now(), count: 0 };
    state.keys.count++;
    setPos(x);
    telInput.value = JSON.stringify({ input: "keyboard", duration: Math.round(performance.now() - state.keys.t0),
                                      moves: state.keys.count, y_var: 0 });
  });

  // ---------------- photo grid ----------------
  tiles.forEach(function (tile) {
    tile.addEventListener("click", function () {
      showError(captchaError, "");
      var on = tile.getAttribute("aria-pressed") !== "true";
      tile.setAttribute("aria-pressed", String(on));
      answer.value = tiles.filter(function (t) { return t.getAttribute("aria-pressed") === "true"; })
                          .map(function (t) { return t.dataset.index; }).join(",");
    });
  });

  // ---------------- show one challenge ----------------
  function apply(data) {
    state.type = data.type;
    state.width = num(data.width);
    state.pieceY = num(data.piece_y);
    state.pieceSize = num(data.piece_size);
    state.pos = 0; state.drag = null; state.keys = null;

    box.dataset.type = data.type;               // the stylesheet lays out each type
    box.classList.remove("first-load");
    img.src = data.image;
    img.alt = data.alt;
    lead.textContent = data.lead;               // textContent: never HTML
    prompt.textContent = data.prompt;
    help.textContent = data.help;
    example.hidden = !data.example;
    if (data.example) example.src = data.example;
    keyInput.value = data.key;
    typeInput.value = data.type;
    answer.value = ""; telInput.value = "";

    answerWrap.hidden = data.type === "grid" || data.type === "slider";
    grid.hidden = data.type !== "grid";
    slider.hidden = piece.hidden = data.type !== "slider";
    if (data.type === "slider" && data.piece) piece.src = data.piece;
    tiles.forEach(function (t, i) {             // each button shows its ninth of the picture, so it can shrink when chosen
      t.setAttribute("aria-pressed", "false");
      t.style.backgroundImage = data.type === "grid" ? 'url("' + data.image + '")' : "none";
      t.style.backgroundPosition = (i % 3) * 50 + "% " + Math.floor(i / 3) * 50 + "%";
    });
    if (data.type === "slider") setPos(0);

    // Challenges expire after 2 minutes: swap in a fresh one shortly before.
    state.expiresAt = performance.now() + 110 * 1000;
    startExpiry();
  }

  function startExpiry() {
    clearTimeout(state.expiry);
    state.expiry = setTimeout(function () { load(false); }, Math.max(0, state.expiresAt - performance.now()));
  }

  function focusAnswer() {
    ({ grid: grid, slider: handle }[state.type] || answer).focus();
  }

  // Wrong answer, tries left: same check, with the answer still there to correct.
  function retry() {
    setBusy(false);
    startExpiry();
    telInput.value = ""; state.keys = null;     // the slider must be moved again
    focusAnswer();
    if (state.type === "text" || state.type === "math") answer.select();
  }

  // While busy, Verify is off. It must be on again when the pop-up closes: it is the
  // form's first submit button, so Enter in the username box depends on it.
  function setBusy(on) {
    verify.disabled = on;
    box.classList.toggle("busy", on);
  }

  function showError(el, message) {
    el.textContent = message || "";
    el.hidden = !message;
  }

  var loads = 0;
  function load(focusAfter) {
    var mine = ++loads;                         // ignore replies to older requests
    setBusy(true);
    fetch(box.dataset.newUrl, { credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 429) throw new Error("Too many new checks. Wait a minute, then try again.");
        if (!r.ok) throw new Error("Could not load a security check. Press the arrow to try again.");
        return r.json();
      })
      .then(function (data) {
        if (mine !== loads || !box.open) return;
        setBusy(false);
        apply(data);
        if (focusAfter) focusAnswer();
      })
      .catch(function (err) { if (mine === loads) { box.classList.remove("busy"); refresh.hidden = false; showError(captchaError, err.message); } });
  }

  // ---------------- pop-up ----------------
  function showHelp(on) {
    help.hidden = !on;
    info.setAttribute("aria-expanded", String(on));
  }
  info.addEventListener("click", function () { showHelp(help.hidden); });

  function openPopup() {
    showError(formError, "");
    showFieldErrors({});
    showError(captchaError, "");
    lead.textContent = "Security check";
    prompt.textContent = "Loading…";
    example.hidden = true;
    wrong = 0;
    refresh.hidden = true;
    showHelp(false);
    box.classList.add("first-load");
    box.showModal();                            // the browser traps focus and closes on Esc
    load(true);
  }
  box.addEventListener("close", function () {
    loads++;
    clearTimeout(state.expiry);
    setBusy(false);
    answer.value = ""; telInput.value = "";     // the next attempt needs a new check
    tiles.forEach(function (t) { t.setAttribute("aria-pressed", "false"); });
  });
  $("captcha-close").addEventListener("click", function () { box.close(); });
  // pointerdown, not click: a slider drag that ends outside must not close the pop-up.
  box.addEventListener("pointerdown", function (e) { if (e.target === box) box.close(); });
  refresh.addEventListener("click", function () {
    showError(captchaError, "");
    load(true);
  });

  // ---------------- send the form ----------------
  // Sign-up: put each message under its field, as templates/accounts/_field.html does.
  function showFieldErrors(errors) {
    form.querySelectorAll(".field.has-error").forEach(function (f) {
      f.classList.remove("has-error");
      f.querySelectorAll("small.error").forEach(function (e) { e.remove(); });
    });
    var first = null;
    Object.keys(errors).forEach(function (name) {
      var input = form.elements[name], field = input && input.closest(".field");
      if (!field) return;
      field.classList.add("has-error");
      errors[name].forEach(function (message) {
        var el = document.createElement("small");
        el.className = "error";
        el.textContent = message;               // textContent: never HTML
        field.appendChild(el);
      });
      first = first || input;
    });
    return first;
  }

  function backToForm(message, fieldErrors) {
    if (box.open) box.close();
    showError(formError, message);
    if (!isLogin) {                             // keep what was typed: only the marked fields need fixing
      (showFieldErrors(fieldErrors || {}) || form.elements.username).focus();
      return;
    }
    var password = $("id_password");
    password.value = "";
    form.dispatchEvent(new Event("change"));    // rail.js: the password step is open again
    password.focus();
  }

  function send() {
    if (!answer.value.trim() || (state.type === "slider" && !telInput.value)) {
      showError(captchaError, { grid: "Please select all matching images.", slider: "Please drag the piece into the gap." }[state.type] ||
                              "Please type your answer.");
      return;
    }
    showError(captchaError, "");
    setBusy(true);
    clearTimeout(state.expiry);
    fetch(form.action, { method: "POST", body: new FormData(form), credentials: "same-origin",
                         headers: { "X-Requested-With": "fetch" } })
      .then(function (r) {
        if (r.status === 429) return { error: "Too many attempts. Please wait a minute and try again." };
        if ((r.headers.get("Content-Type") || "").indexOf("application/json") !== 0) {
          window.location.reload();             // e.g. blocked, or signed in from another tab
          return null;
        }
        return r.json();
      })
      .then(function (data) {
        if (!data) return;
        if (data.redirect) { window.location.assign(data.redirect); return; }
        if (data.expired) { window.location.reload(); return; }
        if (data.captcha_error) {
          if (!box.open) return;
          showError(captchaError, data.captcha_error);
          if (++wrong >= SHOW_REFRESH_AFTER) refresh.hidden = false;
          if (data.captcha_new) load(true); else retry();
          return;
        }
        backToForm(data.error, data.field_errors);
      })
      .catch(function () { backToForm("Could not reach the server. Check your connection and try again."); });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (box.open) { if (!verify.disabled) send(); }
    else if (form.reportValidity()) openPopup();
  });

  if (box.open) box.close();                    // the server renders it open for browsers without JavaScript
  img.addEventListener("load", place);
  window.addEventListener("resize", place);
})();
