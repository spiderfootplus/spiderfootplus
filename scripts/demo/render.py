"""Turn an asciicast (v2) into an animated GIF.

The recording is replayed through a terminal emulator (pyte) and the screen
is drawn whenever it changes. Timing is the recording's own; a pause longer
than --max-idle seconds is shortened to that.

usage: render.py IN.cast OUT.gif [--fps 10] [--max-idle 2.5] [--font-size 15] [--hold 4]

Needs `pip install pyte Pillow`. See record.py for how the README's demo
(assets/demo/scan.gif) is made.
"""
import argparse
import json

import pyte
from PIL import Image, ImageDraw, ImageFont

BG = (13, 17, 23)
FG = (201, 209, 217)
NAMED = {
    "black": (72, 79, 88), "red": (255, 123, 114), "green": (63, 185, 80),
    "brown": (210, 153, 34), "yellow": (210, 153, 34), "blue": (88, 166, 255),
    "magenta": (188, 140, 255), "cyan": (57, 197, 207), "white": (177, 186, 196),
    "brightblack": (110, 118, 129), "brightred": (255, 161, 152),
    "brightgreen": (86, 211, 100), "brightbrown": (227, 179, 65),
    "brightyellow": (227, 179, 65), "brightblue": (121, 192, 255),
    "brightmagenta": (210, 168, 255), "brightcyan": (86, 212, 221),
    "brightwhite": (240, 246, 252),
}


def colour(value, default):
    if value == "default":
        return default
    if value in NAMED:
        return NAMED[value]
    if len(value) == 6:
        try:
            return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            return default
    return default


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("out")
    ap.add_argument("--fps", type=float, default=10)
    ap.add_argument("--max-idle", type=float, default=2.5)
    ap.add_argument("--font-size", type=int, default=15)
    ap.add_argument("--font", default=r"C:\Windows\Fonts\CascadiaMono.ttf")
    ap.add_argument("--hold", type=float, default=4.0, help="seconds to hold the last frame")
    args = ap.parse_args()

    with open(args.cast, encoding="utf-8") as f:
        header = json.loads(f.readline())
        events = [json.loads(line) for line in f if line.strip()]
    cols, rows = header["width"], header["height"]

    font = ImageFont.truetype(args.font, args.font_size)
    try:
        bold = ImageFont.truetype(args.font, args.font_size)
        bold.set_variation_by_name("Bold")
    except Exception:
        bold = font
    cw = round(font.getlength("M"))
    ascent, descent = font.getmetrics()
    ch = ascent + descent + 3
    pad = 14
    size = (cols * cw + 2 * pad, rows * ch + 2 * pad)

    screen = pyte.Screen(cols, rows)
    stream = pyte.Stream(screen)

    def draw():
        img = Image.new("RGB", size, BG)
        d = ImageDraw.Draw(img)
        for y in range(rows):
            line = screen.buffer[y]
            for x in range(cols):
                c = line[x]
                fg = colour(c.fg, FG)
                bg = colour(c.bg, BG)
                if c.reverse:
                    fg, bg = bg, fg
                px, py = pad + x * cw, pad + y * ch
                if bg != BG:
                    d.rectangle([px, py, px + cw, py + ch], fill=bg)
                if c.data and c.data != " ":
                    d.text((px, py + 1), c.data, font=bold if c.bold else font, fill=fg)
        if not screen.cursor.hidden:
            px, py = pad + screen.cursor.x * cw, pad + screen.cursor.y * ch
            d.rectangle([px, py + ch - 3, px + cw - 1, py + ch - 1], fill=FG)
        return img

    step = 1.0 / args.fps
    frames, times = [], []
    last_text = None
    i = 0
    t = 0.0
    end = events[-1][0] if events else 0.0
    while t <= end + step:
        fed = False
        while i < len(events) and events[i][0] <= t:
            stream.feed(events[i][2])
            i += 1
            fed = True
        if fed or last_text is None:
            text = (tuple(screen.display), screen.cursor.x, screen.cursor.y, screen.cursor.hidden)
            if text != last_text:
                frames.append(draw())
                times.append(t)
                last_text = text
        t += step

    durations = []
    for n in range(len(frames)):
        nxt = times[n + 1] if n + 1 < len(times) else times[n] + args.hold
        durations.append(int(min(nxt - times[n], args.max_idle if n + 1 < len(times) else args.hold) * 1000))

    # One palette for every frame, so the file stays small and colours do not shift.
    sample = Image.new("RGB", (size[0], size[1] * min(len(frames), 8)))
    pick = [frames[int(k * (len(frames) - 1) / max(min(len(frames), 8) - 1, 1))] for k in range(min(len(frames), 8))]
    for k, fr in enumerate(pick):
        sample.paste(fr, (0, k * size[1]))
    palette = sample.quantize(colors=64, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    paletted = [fr.quantize(palette=palette, dither=Image.Dither.NONE) for fr in frames]
    paletted[0].save(
        args.out, save_all=True, append_images=paletted[1:], duration=durations,
        loop=0, optimize=False, disposal=1,
    )
    print(f"{len(frames)} frames, {sum(durations) / 1000:.1f} s, {size[0]}x{size[1]}")


if __name__ == "__main__":
    main()
