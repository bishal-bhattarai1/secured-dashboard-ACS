/*
 * captcha.js - the CAPTCHA widget (templates/captcha/widget.html):
 *   - tabs to switch type (text / maths / shapes / slider) + "New" refresh,
 *     loading GET /captcha/new/?type=... (base64 images, never the answer)
 *   - shape grid: toggle tiles (buttons with aria-pressed - keyboard friendly)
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
  var prompt = $("captcha-prompt"), hardNote = $("captcha-hard");
  var tabs = Array.prototype.slice.call(box.querySelectorAll(".captcha-tab"));
  var tiles = Array.prototype.slice.call(box.querySelectorAll(".captcha-tile"));

  var state = { type: box.dataset.type, width: 0, pieceY: 0, pieceSize: 0, pos: 0, drag: null, keys: null };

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

  // ---------------- shape grid ----------------
  tiles.forEach(function (tile) {
    tile.addEventListener("click", function () {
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

    if (data.image) img.src = data.image;
    if (data.alt !== undefined) img.alt = data.alt;
    if (data.prompt !== undefined) prompt.textContent = data.prompt;   // textContent: never HTML
    if (data.key) keyInput.value = data.key;
    typeInput.value = data.type;
    hardNote.hidden = !data.hard;
    answer.value = ""; telInput.value = "";

    answerWrap.hidden = data.type === "grid" || data.type === "slider";
    grid.hidden = data.type !== "grid";
    slider.hidden = piece.hidden = data.type !== "slider";
    if (data.type === "slider" && data.piece) piece.src = data.piece;
    tiles.forEach(function (t) { t.setAttribute("aria-pressed", "false"); });
    tabs.forEach(function (t) {
      var on = t.dataset.type === data.type;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;               // roving tabindex: one tab stop for the tab list
    });
    if (data.type === "slider") setPos(0);

    // Challenges expire after 2 minutes: swap in a fresh one shortly before.
    clearTimeout(state.expiry);
    state.expiry = setTimeout(function () { load(state.type, false); }, 110 * 1000);
  }

  function load(type, focusAfter) {
    prompt.textContent = "Loading…";
    fetch(box.dataset.newUrl + "?type=" + encodeURIComponent(type), { credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 429) throw new Error("Too many new challenges - wait a minute, then press New.");
        if (!r.ok) throw new Error("Could not load a security check. Press New to try again.");
        return r.json();
      })
      .then(function (data) {
        apply(data);
        if (focusAfter) {
          var target = { grid: tiles[0], slider: handle }[data.type] || answer;
          if (target) target.focus();
        }
      })
      .catch(function (err) { prompt.textContent = err.message; });
  }

  // ---------------- tabs + refresh ----------------
  tabs.forEach(function (tab, i) {
    tab.addEventListener("click", function () { load(tab.dataset.type, true); });
    tab.addEventListener("keydown", function (e) {   // arrow keys move between tabs (ARIA tabs pattern)
      var j = null;
      if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
      else if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") j = 0;
      else if (e.key === "End") j = tabs.length - 1;
      if (j === null) return;
      e.preventDefault();
      tabs[j].focus();
    });
  });
  $("captcha-refresh").addEventListener("click", function () { load(state.type, true); });


  // ---------------- initial state from the server-rendered markup ----------------
  apply({ type: box.dataset.type, width: box.dataset.width, piece_y: box.dataset.pieceY,
          piece_size: box.dataset.pieceSize, hard: !hardNote.hidden });
  img.addEventListener("load", place);
  window.addEventListener("resize", place);
})();
