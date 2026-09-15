"""Render key.svg at each target size, retaining antialiased transparency."""
from __future__ import annotations

import io
import struct
from pathlib import Path

import resvg_py
from PIL import Image


ROOT = Path(__file__).resolve().parent
SVG = ROOT / "key.svg"
ICON_SIZES = (16, 20, 24, 28, 32, 40, 48, 56, 60, 64, 72, 80, 96, 128, 160, 192, 256)


def render(size: int) -> Image.Image:
    png = resvg_py.svg_to_bytes(
        svg_path=str(SVG),
        width=size * 4,
        height=size * 4,
    )
    # Pillow resamples RGBA in premultiplied space, avoiding background fringes.
    return Image.open(io.BytesIO(png)).convert("RGBA").resize(
        (size, size), Image.Resampling.LANCZOS
    )


def ico_entry(image: Image.Image) -> bytes:
    size = image.width
    rgba = image.convert("RGBA")
    pixels = bytearray()
    for y in range(size - 1, -1, -1):
        for x in range(size):
            r, g, b, a = rgba.getpixel((x, y))
            pixels += bytes((b, g, r, a))
    mask_row = (size + 31) // 32 * 4
    mask = bytearray(mask_row * size)
    for y in range(size):
        for x in range(size):
            if rgba.getpixel((x, size - 1 - y))[3] == 0:
                mask[y * mask_row + x // 8] |= 0x80 >> (x % 8)
    header = struct.pack(
        "<IIIHHIIIIII", 40, size, size * 2, 1, 32, 0,
        len(pixels) + len(mask), 0, 0, 0, 0,
    )
    return header + pixels + mask


def write_ico() -> None:
    sizes = ICON_SIZES
    images = [ico_entry(render(size)) for size in sizes]
    output = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    offset = 6 + len(images) * 16
    for size, image in zip(sizes, images):
        output += struct.pack(
            "<BBBBHHII", 0 if size == 256 else size,
            0 if size == 256 else size, 0, 0, 1, 32,
            len(image), offset,
        )
        offset += len(image)
    for image in images:
        output += image
    (ROOT / "key.ico").write_bytes(output)


def write_bmp(path: Path, *, white_background: bool = False) -> None:
    # Render the sign-in option at its actual size: no low-quality GDI resize.
    size = 72
    image = render(size)
    if white_background:
        background = Image.new("RGBA", image.size, "white")
        Image.alpha_composite(background, image).convert("RGB").save(path, format="BMP")
        return
    # Use a Win32-loadable BITMAPINFOHEADER and write all four BGRA channels.
    # LoadImage rejects V4/V5 BMP headers; Pillow's RGB writer discards alpha.
    # Store straight alpha; the DIB-section consumer preserves and premultiplies it.
    pixels = image.tobytes("raw", "BGRA", 0, -1)
    header = struct.pack("<IiiHHIIiiII",
                         40, size, size, 1, 32, 0, len(pixels), 0, 0, 0, 0)
    offset = 14 + len(header)
    path.write_bytes(struct.pack("<2sIHHI", b"BM", offset + len(pixels), 0, 0, offset)
                     + header + pixels)


def main() -> None:
    write_ico()
    render(1024).save(ROOT / "key.png")
    write_bmp(ROOT.parent / "CredentialProvider" / "tileimage.bmp", white_background=True)
    write_bmp(ROOT.parent / "CredentialProviderFilter" / "tileimage.bmp")


if __name__ == "__main__":
    main()
