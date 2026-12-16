#!/usr/bin/env python3
"""Draws Ronda's mark, banner and social image.

    python3 assets/brand/build.py

Needs Google Chrome (or CHROME=/path/to/chromium) and loads two fonts from Google Fonts.
"""

import os
import pathlib
import random
import subprocess
import tempfile

HERE = pathlib.Path(__file__).parent
CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
MINT, BLUE, AMBER = (63, 255, 212), (1, 178, 255), "#ffb547"


def blend(position):
    """Indev's colours, from mint (0) to blue (1)."""
    return "#%02x%02x%02x" % tuple(round(a + (b - a) * position) for a, b in zip(MINT, BLUE))


def mark():
    """One round on a grid of 4 by 4: bright where the watch is, fading behind it."""
    ring = [(0, 0), (1, 0), (2, 0), (3, 0), (3, 1), (3, 2), (3, 3), (2, 3), (1, 3), (0, 3), (0, 2), (0, 1)]
    tiles = []
    for step, (x, y) in enumerate(ring):
        age = (3 - step) % 12
        if age == 11:
            color, opacity = AMBER, 1
        else:
            color, opacity = blend(min(age / 7, 1)), round(1 - age * 0.075, 3)
        tiles.append(f'<path d="M{x * 8} {y * 8}h8v8h-8z" fill="{color}" opacity="{opacity}"/>')
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" shape-rendering="crispEdges" role="img" aria-label="Ronda">{"".join(tiles)}</svg>\n'


def walk(corners):
    path = [corners[0]]
    for x, y in corners[1:]:
        while path[-1] != (x, y):
            a, b = path[-1]
            path.append((a + (x > a) - (x < a), b + (y > b) - (y < b)))
    return path


def field(width, height, size, corners, found, label):
    """Dim tiles are packages, the lit ones the round, the amber one what it found."""
    chance = random.Random(7)
    path = walk(corners)
    tiles = []
    for y in range(height // size + 1):
        for x in range(width // size + 1):
            # Room for the label next to the find.
            if (x, y) in path or y == found[1] and found[0] <= x <= found[0] + label:
                continue
            opacity = chance.uniform(0.02, 0.15) * min(1, max(0, (x * size / width - 0.55) * 6))
            if opacity > 0.004:
                tiles.append(f'<path d="M{x * size} {y * size}h{size - 2}v{size - 2}h-{size - 2}z" fill="#7fb4e6" opacity="{opacity:.3f}"/>')
    for age, (x, y) in enumerate(reversed(path)):
        share = age / len(path)
        tiles.append(f'<path d="M{x * size} {y * size}h{size - 2}v{size - 2}h-{size - 2}z" fill="{blend(share)}" opacity="{(1 - share) ** 1.3:.3f}"/>')
    x, y = found
    tiles.append(f'<path d="M{x * size} {y * size}h{size - 2}v{size - 2}h-{size - 2}z" fill="{AMBER}"/>')
    return f'<svg class="field" width="{width}" height="{height}">{"".join(tiles)}</svg>'


def page(width, height, size, corners, found, label, scale, what):
    x, y = found
    indev = (HERE / "indev-mark.svg").read_text()
    return f"""<!doctype html><meta charset="utf-8">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@500&family=Space+Grotesk:wght@300..700&display=block">
<style>
* {{ margin: 0; box-sizing: border-box }}
body {{ width: {width}px; height: {height}px; overflow: hidden; position: relative; background: #020713; color: #effcff; font-family: "Space Grotesk" }}
.field {{ position: absolute; inset: 0 }}
.found {{ position: absolute; left: {(x + 1) * size}px; width: {label * size - 2}px; top: {y * size}px; height: {size - 2}px; display: flex; align-items: center; justify-content: center; font: 500 {21 * scale}px "IBM Plex Mono"; color: {AMBER}; white-space: nowrap }}
main {{ position: absolute; inset: 0; padding: {52 * scale}px {60 * scale}px; display: flex; flex-direction: column }}
.name {{ display: flex; align-items: center; gap: {24 * scale}px; font-size: {104 * scale}px; font-weight: 620; letter-spacing: -0.05em; line-height: 1 }}
.name svg {{ width: {round(19 * scale) * 4}px; height: {round(19 * scale) * 4}px }}
.what {{ margin-top: {24 * scale}px; font-size: {31 * scale}px; line-height: 1.28; letter-spacing: -0.015em; font-weight: 440 }}
footer {{ margin-top: auto; display: flex; align-items: center; gap: {18 * scale}px; font-size: {24 * scale}px; color: #b9cad3 }}
.indev {{ display: flex; align-items: center; color: #effcff; font-weight: 620; letter-spacing: -0.04em; font-size: {30 * scale}px }}
.indev svg {{ width: {34 * scale}px; height: {34 * scale}px; margin-right: {10 * scale}px }}
.indev i {{ font: 500 {14 * scale}px "IBM Plex Mono"; color: #3fffd4; align-self: flex-end; margin: 0 0 {5 * scale}px {2 * scale}px }}
.rule {{ width: 1px; height: {26 * scale}px; background: #3a5069 }}
</style>
{field(width, height, size, corners, found, label)}
<div class="found">7.0.6 → 7.1.2</div>
<main>
<div class="name">{mark()}ronda</div>
<p class="what">{what}</p>
<footer><span class="indev">{indev}indev<i>.id</i></span><span class="rule"></span><span>From Developer to Developer</span></footer>
</main>"""


def draw(name, width, height, *rest):
    with tempfile.TemporaryDirectory() as folder:
        source = pathlib.Path(folder, "page.html")
        source.write_text(page(width, height, *rest), encoding="utf-8")
        subprocess.run([
            CHROME, "--headless", "--hide-scrollbars", "--force-device-scale-factor=2", f"--user-data-dir={folder}/profile",
            "--virtual-time-budget=8000", f"--window-size={width},{height}", f"--screenshot={HERE / name}", source.as_uri(),
        ], check=True, stderr=subprocess.DEVNULL)


(HERE / "ronda-mark.svg").write_text(mark())
draw("banner.png", 1280, 400, 40, [(31, 8), (31, 1), (20, 1), (20, 7), (23, 7), (23, 5)], (23, 4), 5, 1,
     "Watches the open-source software you run.<br>Tells you what to fix first.")
draw("social.png", 1280, 640, 40, [(31, 14), (31, 2), (21, 2), (21, 12), (24, 12), (24, 8)], (24, 7), 6, 1.25,
     "Watches the open-source<br>software you run.<br>Tells you what to fix first.")
