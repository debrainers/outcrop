"""Generate the Outcrop icon and banner.

The mark is a ring split by a diagonal seam. The lower half is verdigris and
the upper half is sand. Small ICO frames use a thicker ring without the seam.
"""

from pathlib import Path
import math

from PIL import Image, ImageChops, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
S = 1024

INK = (23, 26, 24, 255)
SAND = (233, 231, 224, 255)
SAND_DIM = (201, 198, 189, 255)
VERDIGRIS = (119, 183, 170, 255)
PAPER = (242, 239, 230, 255)
MUTED = (95, 106, 98, 255)
FAINT = (138, 147, 139, 255)

SANS_SEMIBOLD = HERE / "fonts" / "IBMPlexSans-SemiBold.ttf"
MONO_REGULAR = HERE / "fonts" / "IBMPlexMono-Regular.ttf"


def render_icon(detail: bool = True) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((0, 0, S - 1, S - 1), radius=224, fill=INK)

    outer = 372 if detail else 390
    inner = 196 if detail else 178
    draw.ellipse((512 - outer, 512 - outer, 512 + outer, 512 + outer), fill=SAND)
    draw.ellipse((512 - inner, 512 - inner, 512 + inner, 512 + inner), fill=INK)

    mask = Image.new("L", (S, S), 0)
    md = ImageDraw.Draw(mask)
    md.ellipse((512 - outer, 512 - outer, 512 + outer, 512 + outer), fill=255)
    md.ellipse((512 - inner, 512 - inner, 512 + inner, 512 + inner), fill=0)

    angle = math.radians(-14)
    dx, dy = math.cos(angle), math.sin(angle)
    nx, ny = -dy, dx
    far = 3000
    p1 = (512 - dx * far, 512 - dy * far)
    p2 = (512 + dx * far, 512 + dy * far)
    poly = [
        p1,
        p2,
        (p2[0] + nx * far, p2[1] + ny * far),
        (p1[0] + nx * far, p1[1] + ny * far),
    ]
    overlay = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(overlay).polygon(poly, fill=VERDIGRIS)
    overlay.putalpha(ImageChops.multiply(overlay.getchannel("A"), mask))
    img.alpha_composite(overlay)

    if detail:
        seam = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        sd = ImageDraw.Draw(seam)
        sd.line((p1[0], p1[1], p2[0], p2[1]), fill=INK, width=12)
        seam.putalpha(ImageChops.multiply(seam.getchannel("A"), mask))
        img.alpha_composite(seam)

    return img


def resize_rgba(image: Image.Image, size: tuple[int, int]) -> Image.Image:
    """Downscale without dark fringes in the transparent corners."""
    image = image.convert("RGBA")
    flat = Image.alpha_composite(Image.new("RGBA", image.size, INK), image)
    alpha = image.getchannel("A").resize(size, Image.LANCZOS)
    flat = flat.resize(size, Image.LANCZOS)
    flat.putalpha(alpha)
    return flat


def draw_tracked(
    draw: ImageDraw.ImageDraw,
    xy: tuple[float, float],
    text: str,
    font: ImageFont.FreeTypeFont,
    fill: tuple[int, int, int, int],
    tracking: float,
) -> None:
    x, y = xy
    for char in text:
        draw.text((x, y), char, font=font, fill=fill)
        x += font.getlength(char) + tracking


def render_banner(icon: Image.Image) -> Image.Image:
    width, height = 1280, 400
    banner = Image.new("RGBA", (width, height), PAPER)
    draw = ImageDraw.Draw(banner)

    mark = icon.resize((252, 252), Image.LANCZOS)
    banner.alpha_composite(mark, (74, 74))

    wordmark = ImageFont.truetype(str(SANS_SEMIBOLD), 104)
    tagline = ImageFont.truetype(str(MONO_REGULAR), 20)
    version = ImageFont.truetype(str(MONO_REGULAR), 14)

    draw_tracked(draw, (410, 92), "OUTCROP", wordmark, INK, 13)
    draw.rounded_rectangle((414, 226, 530, 231), radius=2, fill=VERDIGRIS)
    draw_tracked(draw, (414, 250), "WINDOWS PE WORKBENCH", tagline, MUTED, 2.8)
    draw.text((1220, 354), "v0.1.0", font=version, fill=FAINT, anchor="ra")
    return banner


def main() -> None:
    detailed = render_icon(detail=True)
    simple = render_icon(detail=False)

    detailed.save(HERE / "outcrop-icon.png")
    resize_rgba(detailed, (256, 256)).save(HERE / "outcrop-icon-256.png")

    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    frames = []
    for size in sizes:
        source = simple if size[0] <= 32 else detailed
        frames.append(resize_rgba(source, size))
    detailed.save(
        HERE / "outcrop.ico",
        format="ICO",
        sizes=sizes,
        append_images=frames,
    )

    render_banner(detailed).save(HERE / "outcrop-banner.png")
    print("wrote outcrop-icon.png, outcrop-icon-256.png, outcrop.ico, outcrop-banner.png")


if __name__ == "__main__":
    main()
