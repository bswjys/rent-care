"""집수리노트 앱 아이콘 생성 — 토스 블루 배경 + 흰 집 + 렌치 배지.

  python3 make_icons.py  → icon-192.png, icon-512.png, apple-touch-icon.png,
                           icon-maskable-512.png
"""
from PIL import Image, ImageDraw
import numpy as np

S = 1024
BLUE_TOP = (76, 155, 255)
BLUE_BOTTOM = (27, 100, 218)
WHITE = (255, 255, 255, 255)
BLUE = (47, 127, 239, 255)
DEEP = (27, 100, 218, 255)


def gradient(size=S):
    yy, xx = np.mgrid[0:size, 0:size]
    t = (xx * 0.55 + yy * 0.45) / (size - 1)
    arr = np.zeros((size, size, 3), dtype=np.uint8)
    for i in range(3):
        arr[..., i] = (BLUE_TOP[i] + (BLUE_BOTTOM[i] - BLUE_TOP[i]) * t).astype(np.uint8)
    return Image.fromarray(arr, "RGB").convert("RGBA")


def rounded_mask(size, radius):
    m = Image.new("L", (size, size), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, size - 1, size - 1], radius=radius, fill=255)
    return m


def draw_mark(img):
    """아이콘 그림을 그려 넣는다 (1024 캔버스 기준)."""
    d = ImageDraw.Draw(img)
    # 집 지붕
    d.polygon([(512, 212), (808, 464), (216, 464)], fill=WHITE)
    # 집 몸통
    d.rounded_rectangle([292, 448, 732, 796], radius=56, fill=WHITE)
    # 문
    d.rounded_rectangle([452, 572, 572, 796], radius=28, fill=BLUE)
    # 렌치 배지
    d.ellipse([612, 604, 772, 764], fill=WHITE)
    # 렌치(대각선 막대 + 양끝 열린 고리)
    d.line([(662, 714), (724, 652)], fill=DEEP, width=30)
    d.arc([640, 692, 700, 752], start=300, end=210, fill=DEEP, width=24)
    d.arc([684, 620, 744, 680], start=120, end=30, fill=DEEP, width=24)
    return img


def make(size, radius_ratio=0.226, scale=1.0, out="icon.png"):
    canvas = gradient(S)
    mark = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw_mark(mark)
    if scale != 1.0:
        inner = int(S * scale)
        small = mark.resize((inner, inner), Image.LANCZOS)
        mark = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        off = (S - inner) // 2
        mark.paste(small, (off, off), small)
    canvas.alpha_composite(mark)
    # 둥근 모서리(마스크) — maskable 은 꽉 채운다
    if radius_ratio:
        canvas.putalpha(rounded_mask(S, int(S * radius_ratio)))
    canvas = canvas.resize((size, size), Image.LANCZOS)
    canvas.save(out, "PNG")
    print("saved", out, size)


if __name__ == "__main__":
    make(192, 0.226, 1.0, "icon-192.png")
    make(512, 0.226, 1.0, "icon-512.png")
    make(180, 0.226, 1.0, "apple-touch-icon.png")
    make(512, 0, 0.80, "icon-maskable-512.png")
