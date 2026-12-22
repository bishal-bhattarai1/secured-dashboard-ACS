"""
captcha/generator.py - renders CAPTCHA challenges with Pillow (bundled TTF font).

Four challenge types, all drawn on the SERVER so the answer never has to be
in the page:

  text   - 5 random characters (7 when hard), each glyph a random size and
           rotation, overlapping their neighbours, with noise lines, arcs,
           dots and a sine-wave warp to break OCR character segmentation.
  math   - "7 + 4 x 2 = ?" rendered as a lightly distorted image, so the
           question cannot be read from the HTML. Easier for people who
           struggle with distorted letters.
  grid   - 3x3 tiles of generated shapes (circle, square, triangle, star) in
           random colours, sizes and rotations over noisy backgrounds:
           "Select all TRIANGLES". Answer = the sorted tile indices.
  slider - random background with a puzzle-piece hole; the user drags the
           piece into the gap. Answer = the hole's x position (checked with a
           tolerance, see service.py).

generate(kind, hard) returns (answer, payload) where payload is
{"prompt", "alt", "image": PNG bytes, "piece": PNG bytes or None, ...}.

SECURITY:
- Every secret value (text, numbers, target shape, tile layout, hole
  position) comes from `secrets` (the OS CSPRNG). Python's `random` is
  predictable, so it is used ONLY for visual jitter, seeded from `secrets`.
- The text alphabet omits look-alikes (0/O, 1/I/l): fewer human errors, and
  still 32^5 ~ 33.5 million combinations (32^7 ~ 34 billion when hard).
"""
import io
import math
import random
import secrets

from django.conf import settings
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I/l
WIDTH, HEIGHT = 240, 80
SHAPES = ("circle", "square", "triangle", "star")
GRID, TILE = 3, 80
SLIDER_W, SLIDER_H, PIECE = 300, 160, 56          # PIECE = bounding box of the piece incl. knobs


# ----------------------------------------------------------------- helpers
def _rnd():
    return random.Random(secrets.randbits(64))     # visual jitter only, never secrets


def _font(size):
    try:
        return ImageFont.truetype(str(settings.CAPTCHA_FONT), size)
    except OSError:
        return ImageFont.load_default(size=size)


def _png(img):
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _rand_colour(rnd, lo, hi):
    return tuple(rnd.randint(lo, hi) for _ in range(3))


def _noise(draw, rnd, w, h, lines=6, arcs=3, dots=350):
    for _ in range(lines):   # crossing lines confuse character segmentation
        draw.line([(rnd.randint(0, w), rnd.randint(0, h)), (rnd.randint(0, w), rnd.randint(0, h))],
                  fill=_rand_colour(rnd, 60, 160), width=rnd.randint(1, 2))
    for _ in range(arcs):
        x, y = rnd.randint(-40, w - 40), rnd.randint(-20, h - 20)
        draw.arc([x, y, x + rnd.randint(60, 160), y + rnd.randint(30, 80)], rnd.randint(0, 180),
                 rnd.randint(180, 360), fill=_rand_colour(rnd, 40, 140), width=2)
    for _ in range(dots):    # speckle noise
        draw.point((rnd.randint(0, w - 1), rnd.randint(0, h - 1)), fill=_rand_colour(rnd, 0, 255))


def _sine_wave(img, rnd, amplitude, background):
    """Shift every pixel column up/down along a sine wave (no numpy needed)."""
    w, h = img.size
    period = rnd.uniform(60, 110)
    phase = rnd.uniform(0, 2 * math.pi)
    out = Image.new(img.mode, (w, h), background)
    for x in range(w):
        dy = int(round(amplitude * math.sin(2 * math.pi * x / period + phase)))
        out.paste(img.crop((x, 0, x + 1, h)), (x, dy))
    return out


def _draw_glyphs(img, rnd, text, size_range, rotation, advance, y_jitter):
    """
    Paste each character as its own rotated, randomly sized glyph.
    `advance` = horizontal step as a fraction of the font size: below ~0.75
    neighbouring glyphs overlap, which defeats segment-then-classify OCR.
    """
    w, h = img.size
    sizes = [rnd.randint(*size_range) for _ in text]
    total = sum(s * advance for s in sizes)
    x = max(4, (w - total) / 2 - sizes[0] * 0.15)
    for ch, size in zip(text, sizes):
        glyph = Image.new("RGBA", (size + 20, size + 20), (0, 0, 0, 0))
        ImageDraw.Draw(glyph).text((10, 5), ch, font=_font(size), fill=(*_rand_colour(rnd, 0, 110), 255))
        if rotation and ch != " ":
            glyph = glyph.rotate(rnd.uniform(-rotation, rotation), resample=Image.BICUBIC, expand=True)
        centre_y = (h - glyph.height) / 2
        y = int(centre_y + rnd.uniform(-y_jitter, y_jitter))
        img.paste(glyph, (int(x - (glyph.width - size) / 2), y), glyph)
        x += size * advance


# ----------------------------------------------------------------- text
def random_text(length=None):
    length = length or settings.CAPTCHA_LENGTH
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def render_text_image(text, hard=False):
    rnd = _rnd()
    w = WIDTH + (50 if hard else 0)
    bg = _rand_colour(rnd, 230, 255)
    img = Image.new("RGB", (w, HEIGHT), bg)
    _noise(ImageDraw.Draw(img), rnd, w, HEIGHT, lines=10 if hard else 6, arcs=5 if hard else 3,
           dots=700 if hard else 350)
    _draw_glyphs(img, rnd, text, (34, 46), rotation=32 if hard else 28, advance=0.66 if hard else 0.72, y_jitter=10)
    _noise(ImageDraw.Draw(img), rnd, w, HEIGHT, lines=5 if hard else 3, arcs=2 if hard else 1,
           dots=500 if hard else 250)
    img = _sine_wave(img, rnd, amplitude=rnd.uniform(7, 9) if hard else rnd.uniform(4, 6), background=bg)
    return _png(img.filter(ImageFilter.SMOOTH))


# ----------------------------------------------------------------- math
def _evaluate(nums, ops):
    """Evaluate with normal precedence: x before + and -."""
    terms, signs, cur = [], [], nums[0]
    for op, n in zip(ops, nums[1:]):
        if op == "x":
            cur *= n
        else:
            terms.append(cur)
            signs.append(op)
            cur = n
    terms.append(cur)
    total = terms[0]
    for sign, t in zip(signs, terms[1:]):
        total = total + t if sign == "+" else total - t
    return total


def math_question(hard=False):
    """Return (question_text, answer_text), e.g. ("7 + 4 x 2 = ?", "15"). Answer is 0-99."""
    top = 15 if hard else 9
    while True:
        nums = [secrets.randbelow(top) + 1 for _ in range(3)]
        ops = [secrets.choice("+-x") for _ in range(2)]
        answer = _evaluate(nums, ops)
        if 0 <= answer <= 99:
            question = f"{nums[0]} {ops[0]} {nums[1]} {ops[1]} {nums[2]} = ?"
            return question, str(answer)


def render_math_image(question, hard=False):
    rnd = _rnd()
    bg = _rand_colour(rnd, 235, 255)
    img = Image.new("RGB", (max(WIDTH + 40, int(len(question) * 34 * 0.62) + 40), HEIGHT), bg)
    _noise(ImageDraw.Draw(img), rnd, img.width, HEIGHT, lines=5 if hard else 3, arcs=2, dots=400 if hard else 200)
    _draw_glyphs(img, rnd, question.replace("-", "\u2212"), (28, 34), rotation=14 if hard else 8,
                 advance=0.62, y_jitter=5 if hard else 3)
    img = _sine_wave(img, rnd, amplitude=rnd.uniform(3, 5) if hard else rnd.uniform(2, 3), background=bg)
    return _png(img.filter(ImageFilter.SMOOTH))


# ----------------------------------------------------------------- grid
def _shape_layer(shape, size, colour, rotation):
    layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    m = size * 0.12
    box = [m, m, size - m, size - m]
    fill = (*colour, 255)
    if shape == "circle":
        d.ellipse(box, fill=fill)
    elif shape == "square":
        d.rectangle([size * 0.2, size * 0.2, size * 0.8, size * 0.8], fill=fill)
    elif shape == "triangle":
        d.polygon([(size / 2, m), (size - m, size - m * 1.6), (m, size - m * 1.6)], fill=fill)
    else:   # five-pointed star
        cx = cy = size / 2
        outer, inner = size / 2 - m, (size / 2 - m) * 0.42
        pts = []
        for k in range(10):
            r = outer if k % 2 == 0 else inner
            a = -math.pi / 2 + k * math.pi / 5
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
        d.polygon(pts, fill=fill)
    if shape != "circle":
        layer = layer.rotate(rotation, resample=Image.BICUBIC, expand=False)
    return layer


def render_grid(target, layout, hard=False):
    rnd = _rnd()
    img = Image.new("RGB", (GRID * TILE, GRID * TILE), (255, 255, 255))
    for idx, shape in enumerate(layout):
        tile = Image.new("RGB", (TILE, TILE), _rand_colour(rnd, 205, 250))
        td = ImageDraw.Draw(tile)
        _noise(td, rnd, TILE, TILE, lines=3 if hard else 2, arcs=1, dots=180 if hard else 90)
        size = rnd.randint(40, 62) if hard else rnd.randint(46, 62)
        layer = _shape_layer(shape, size, _rand_colour(rnd, 20, 150), rnd.uniform(-35, 35))
        tile.paste(layer, (rnd.randint(2, TILE - size - 2), rnd.randint(2, TILE - size - 2)), layer)
        _noise(ImageDraw.Draw(tile), rnd, TILE, TILE, lines=2 if hard else 1, arcs=0, dots=60 if hard else 30)
        img.paste(tile, ((idx % GRID) * TILE, (idx // GRID) * TILE))
    d = ImageDraw.Draw(img)
    for k in range(1, GRID):   # tile borders
        d.line([(k * TILE, 0), (k * TILE, GRID * TILE)], fill=(255, 255, 255), width=3)
        d.line([(0, k * TILE), (GRID * TILE, k * TILE)], fill=(255, 255, 255), width=3)
    return _png(img)


def grid_challenge(hard=False):
    """Return (target_shape, layout list of 9 shapes, sorted target indices)."""
    target = secrets.choice(SHAPES)
    others = [s for s in SHAPES if s != target]
    count = 2 + secrets.randbelow(3)   # 2-4 correct tiles
    positions = set()
    while len(positions) < count:
        positions.add(secrets.randbelow(GRID * GRID))
    layout = [target if i in positions else secrets.choice(others) for i in range(GRID * GRID)]
    return target, layout, sorted(positions)


# ----------------------------------------------------------------- slider
def _piece_mask(size=PIECE):
    """Jigsaw-style piece: a square body with a round knob on the top and right."""
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    body = (6, 12, size - 12, size - 6)            # left, top, right, bottom
    d.rectangle(body, fill=255)
    r = 7
    cx = (body[0] + body[2]) / 2
    d.ellipse([cx - r, body[1] - r - 3, cx + r, body[1] + r - 3], fill=255)                 # top knob
    cy = (body[1] + body[3]) / 2
    d.ellipse([body[2] - r + 3, cy - r, body[2] + r + 3, cy + r], fill=255)                 # right knob
    return mask


def _slider_background(rnd):
    img = Image.new("RGB", (SLIDER_W, SLIDER_H))
    c1, c2 = _rand_colour(rnd, 60, 200), _rand_colour(rnd, 60, 200)
    d = ImageDraw.Draw(img)
    for y in range(SLIDER_H):   # vertical gradient
        t = y / SLIDER_H
        d.line([(0, y), (SLIDER_W, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(c1, c2)))
    for _ in range(14):         # random shapes give the hole edges something to cut through
        x, y, s = rnd.randint(-20, SLIDER_W), rnd.randint(-20, SLIDER_H), rnd.randint(15, 60)
        box = [x, y, x + s, y + s]
        colour = _rand_colour(rnd, 30, 240)
        (d.ellipse if rnd.random() < 0.5 else d.rectangle)(box, fill=colour)
    _noise(d, rnd, SLIDER_W, SLIDER_H, lines=6, arcs=3, dots=600)
    return img.filter(ImageFilter.SMOOTH)


def _cut_hole(img, mask, x, y, strength):
    shade = Image.new("RGB", (PIECE, PIECE), (0, 0, 0))
    region = img.crop((x, y, x + PIECE, y + PIECE))
    darker = Image.blend(region, shade, strength)
    img.paste(darker, (x, y), mask)
    outline = mask.filter(ImageFilter.FIND_EDGES)
    img.paste(Image.new("RGB", (PIECE, PIECE), (255, 255, 255)), (x, y), outline)


def render_slider(x, y, hard=False):
    rnd = _rnd()
    bg = _slider_background(rnd)
    mask = _piece_mask()
    piece = Image.new("RGBA", (PIECE, PIECE), (0, 0, 0, 0))
    piece.paste(bg.crop((x, y, x + PIECE, y + PIECE)), (0, 0), mask)
    edge = mask.filter(ImageFilter.FIND_EDGES)
    piece.paste(Image.new("RGBA", (PIECE, PIECE), (255, 255, 255, 255)), (0, 0), edge)

    if hard:   # a fainter decoy hole defeats naive "find the dark square" solvers
        while True:
            dx = PIECE + secrets.randbelow(SLIDER_W - 2 * PIECE)
            if abs(dx - x) > PIECE:
                break
        _cut_hole(bg, mask, dx, secrets.randbelow(SLIDER_H - PIECE), 0.3)
    _cut_hole(bg, mask, x, y, 0.55)
    return _png(bg), _png(piece)


def slider_position():
    """Hole x (secret) and y. x leaves room for the piece's start position at the left."""
    x = PIECE + 20 + secrets.randbelow(SLIDER_W - 2 * PIECE - 30)
    y = 8 + secrets.randbelow(SLIDER_H - PIECE - 16)
    return x, y


# ----------------------------------------------------------------- entry point
PROMPTS = {
    "text": "Type the characters in the image (not case-sensitive).",
    "math": "Solve the sum in the image (multiply before adding or subtracting).",
    "slider": "Drag the puzzle piece into the gap, or focus the slider and use the arrow keys.",
}
ALTS = {
    "text": "Security check: distorted characters. If you cannot read them, choose the Maths tab or press New.",
    "math": "Security check: a short arithmetic question.",
    "grid": "Security check: a 3 by 3 grid of shapes. Use the tile buttons to select the matching ones.",
    "slider": "Security check: a picture with a puzzle-piece shaped gap.",
}


def generate(kind, hard=False):
    """Return (answer, payload) for a new challenge. The answer must never reach the browser."""
    payload = {"alt": ALTS.get(kind, ALTS["text"]), "piece": None}
    if kind == "math":
        question, answer = math_question(hard)
        payload.update(prompt=PROMPTS["math"], image=render_math_image(question, hard))
    elif kind == "grid":
        target, layout, positions = grid_challenge(hard)
        payload.update(prompt=f"Select all {target.upper()}S", image=render_grid(target, layout, hard))
        answer = ",".join(map(str, positions))
    elif kind == "slider":
        x, y = slider_position()
        image, piece = render_slider(x, y, hard)
        payload.update(prompt=PROMPTS["slider"], image=image, piece=piece, piece_y=y, piece_size=PIECE,
                       width=SLIDER_W, height=SLIDER_H)
        answer = str(x)
    else:
        answer = random_text(settings.CAPTCHA_HARD_LENGTH if hard else settings.CAPTCHA_LENGTH)
        payload.update(prompt=PROMPTS["text"], image=render_text_image(answer, hard))
    return answer, payload
