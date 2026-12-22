"""
captcha/generator.py - renders CAPTCHA images with Pillow.

Two challenge types:
  * image - distorted random text (each glyph rotated, offset, recoloured,
            with noise lines, arcs and dots to defeat simple OCR).
  * math  - an arithmetic question ("7 + 4 = ?") ALSO rendered as an image,
            so a bot cannot just read the question from the HTML. It is easier
            for people who struggle to read distorted letters (accessibility).

SECURITY:
- Text comes from `secrets` (CSPRNG). Python's `random` is predictable: an
  attacker who sees enough outputs could predict future challenges. `random`
  is used ONLY for visual jitter, where predictability does not matter.
- The alphabet omits look-alike characters (0/O, 1/I/l) to reduce human
  errors without making the space small: 32^6 ~ 1.07 billion combinations.
"""
import io
import random
import secrets

from django.conf import settings
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
WIDTH, HEIGHT = 240, 80


def random_text(length=None):
    length = length or settings.CAPTCHA_LENGTH
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def math_question():
    """Return (question_text, answer_text) for a small arithmetic problem."""
    op = secrets.choice(["+", "-", "x"])
    if op == "x":
        a, b = secrets.randbelow(8) + 2, secrets.randbelow(8) + 2
        return f"{a} x {b} = ?", str(a * b)
    a, b = secrets.randbelow(40) + 10, secrets.randbelow(9) + 1
    if op == "+":
        return f"{a} + {b} = ?", str(a + b)
    return f"{a} - {b} = ?", str(a - b)


def _font(size):
    try:
        return ImageFont.truetype(str(settings.CAPTCHA_FONT), size)
    except OSError:
        return ImageFont.load_default(size=size)


def _noise(draw, rnd):
    for _ in range(6):   # crossing lines confuse character segmentation
        draw.line([(rnd.randint(0, WIDTH), rnd.randint(0, HEIGHT)), (rnd.randint(0, WIDTH), rnd.randint(0, HEIGHT))],
                  fill=(rnd.randint(60, 160), rnd.randint(60, 160), rnd.randint(60, 160)), width=rnd.randint(1, 2))
    for _ in range(3):
        x, y = rnd.randint(-40, WIDTH - 40), rnd.randint(-20, HEIGHT - 20)
        draw.arc([x, y, x + rnd.randint(60, 160), y + rnd.randint(30, 80)], rnd.randint(0, 180),
                 rnd.randint(180, 360), fill=(rnd.randint(40, 140), rnd.randint(40, 140), rnd.randint(40, 140)), width=2)
    for _ in range(350):  # speckle noise
        draw.point((rnd.randint(0, WIDTH - 1), rnd.randint(0, HEIGHT - 1)),
                   fill=(rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(0, 255)))


def render_text_image(text, distort=True):
    rnd = random.Random(secrets.randbits(64))   # visual jitter only
    img = Image.new("RGB", (WIDTH, HEIGHT), (rnd.randint(230, 255), rnd.randint(230, 255), rnd.randint(230, 255)))
    draw = ImageDraw.Draw(img)
    if distort:
        _noise(draw, rnd)

    step = (WIDTH - 20) / max(len(text), 1)
    x = 10
    for ch in text:
        size = rnd.randint(34, 44) if distort else 34
        glyph = Image.new("RGBA", (size + 20, size + 20), (0, 0, 0, 0))
        ImageDraw.Draw(glyph).text((10, 5), ch, font=_font(size),
                                   fill=(rnd.randint(0, 110), rnd.randint(0, 110), rnd.randint(0, 110), 255))
        if distort and ch != " ":
            glyph = glyph.rotate(rnd.uniform(-30, 30), resample=Image.BICUBIC, expand=True)
        y = rnd.randint(0, max(HEIGHT - glyph.height, 1)) if distort else (HEIGHT - glyph.height) // 2
        img.paste(glyph, (int(x + (rnd.randint(-3, 3) if distort else 0)), y), glyph)
        x += step

    if distort:
        _noise(ImageDraw.Draw(img), rnd)
        img = img.filter(ImageFilter.SMOOTH)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate(kind):
    """Return (answer, png_bytes) for a new challenge of the given kind."""
    if kind == "math":
        question, answer = math_question()
        return answer, render_text_image(question, distort=False)
    text = random_text()
    return text, render_text_image(text, distort=True)
