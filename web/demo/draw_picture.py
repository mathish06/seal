# SPDX-License-Identifier: AGPL-3.0-or-later
# ruff: noqa: PLR0913, PLR0917, PLR2004 (a drawing is made of coordinates)
"""Draw the picture of the demo page: a seal on an ice floe, 64 by 44 pixels.

A BMP without compression, so that changing one pixel changes the three bytes of that pixel
and nothing else. Run: python3 demo/draw_picture.py public/demo/picture.bmp
"""

import struct
import sys
from pathlib import Path

WIDTH, HEIGHT = 64, 44
Color = tuple[int, int, int]
NIGHT: Color = (6, 21, 40)
DUSK: Color = (13, 44, 84)
HAZE: Color = (27, 78, 134)
SUN: Color = (255, 214, 120)
SEA: Color = (15, 58, 110)
GLINT: Color = (74, 160, 214)
ICE: Color = (232, 243, 250)
SHADE: Color = (168, 203, 226)
BACK: Color = (31, 95, 214)
BODY: Color = (38, 142, 232)
BELLY: Color = (92, 212, 246)
INK: Color = (4, 12, 26)

picture = [[NIGHT] * WIDTH for _ in range(HEIGHT)]


def ellipse(cx: float, cy: float, rx: float, ry: float, color: Color, below: int = HEIGHT) -> None:
    for y in range(min(HEIGHT, below)):
        for x in range(WIDTH):
            if ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1:
                picture[y][x] = color


def row(y: int, start: int, end: int, color: Color) -> None:
    for x in range(max(0, start), min(WIDTH, end)):
        picture[y][x] = color


def scenery() -> None:
    for y in range(HEIGHT):
        row(y, 0, WIDTH, NIGHT if y < 12 else DUSK if y < 22 else HAZE if y < 30 else SEA)
    for x, y in ((5, 4), (4, 17), (22, 3), (33, 6), (58, 3), (61, 11), (9, 15), (29, 12)):
        picture[y][x] = ICE
    ellipse(49, 12, 5.4, 5.4, SUN)
    for y, start, end in ((31, 44, 56), (33, 47, 53), (35, 2, 7), (40, 56, 62), (42, 3, 10)):
        row(y, start, end, GLINT)


def floe() -> None:
    for y, start, end in ((34, 9, 54), (35, 7, 57), (36, 6, 58), (37, 7, 57)):
        row(y, start, end, ICE)
    for y, start, end in ((38, 9, 55), (39, 12, 51), (40, 17, 45)):
        row(y, start, end, SHADE)


def seal() -> None:
    ellipse(32, 30, 17, 5.6, BACK, below=35)  # the body, lying down
    ellipse(20.5, 23, 7.2, 11.5, BACK, below=35)  # the raised chest
    ellipse(19, 13, 6.6, 5.6, BACK)  # the head
    ellipse(31, 31, 14, 4.2, BODY, below=35)
    ellipse(19.6, 23, 5.4, 10.4, BODY, below=35)
    ellipse(18.4, 13, 5.2, 4.4, BODY)
    ellipse(17.6, 27, 3.6, 7.4, BELLY, below=35)
    ellipse(12.6, 14.8, 2.9, 2.2, BELLY)  # the muzzle
    for y, start, end in ((27, 50, 55), (28, 48, 56), (29, 47, 53), (30, 46, 51), (31, 46, 50)):
        row(y, start, end, BACK)  # the tail
    for y, start, end in ((31, 24, 28), (32, 23, 30), (33, 22, 33), (34, 21, 35)):
        row(y, start, end, BACK)  # the flipper
    for x, y in ((10, 13), (11, 13), (10, 14), (16, 11), (17, 11), (16, 12), (17, 12), (12, 16)):
        picture[y][x] = INK
    for x, y in ((16, 11), (13, 16), (9, 17), (8, 18), (12, 18), (11, 19)):
        picture[y][x] = ICE  # the glint in the eye, and the whiskers


def bmp() -> bytes:
    stride = (WIDTH * 3 + 3) // 4 * 4
    header = struct.pack("<2sIHHI", b"BM", 54 + stride * HEIGHT, 0, 0, 54)
    size = stride * HEIGHT
    info = struct.pack("<IiiHHIIiiII", 40, WIDTH, HEIGHT, 1, 24, 0, size, 2835, 2835, 0, 0)
    rows = [b"".join(bytes(color[::-1]) for color in line) for line in reversed(picture)]
    return header + info + b"".join(line.ljust(stride, b"\0") for line in rows)


if __name__ == "__main__":
    scenery()
    floe()
    seal()
    Path(sys.argv[1]).write_bytes(bmp())
