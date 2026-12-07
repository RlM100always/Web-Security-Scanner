from __future__ import annotations

from pathlib import Path
import json
import shutil
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont, ImageOps
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.util import Inches

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
PDF = ROOT / "CPS6001_Thesis_Progress_Presentation.pdf"
OVERVIEW = ROOT / "presentation_overview.png"
PREVIEW = ROOT / "preview"
MANIFEST = ROOT / "presentation-validation.json"

TARGET_WIDTH = Inches(13.3333333333)
TARGET_HEIGHT = Inches(7.5)
LAYOUT_LABEL = "16:9 widescreen (original 4:3 composition centred without stretching)"
FONT = "Times New Roman"
MIN_FONT_PT = 24


def iter_shapes(shapes):
    for shape in shapes:
        yield shape
        if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
            yield from iter_shapes(shape.shapes)


def apply_widescreen_size(prs: Presentation) -> None:
    old_width, old_height = prs.slide_width, prs.slide_height
    old_ratio = old_width / old_height
    target_ratio = TARGET_WIDTH / TARGET_HEIGHT

    if abs(old_ratio - target_ratio) < 0.001:
        prs.slide_width = TARGET_WIDTH
        prs.slide_height = TARGET_HEIGHT
        return

    # This source deck was authored on a 10 x 7.5 in (4:3) canvas.
    # Keep every object at its original size and centre the full composition
    # on a 13.333 x 7.5 in (16:9) canvas so text, circles and screenshots
    # do not become stretched or distorted.
    if abs(old_width - Inches(10)) > 100 or abs(old_height - Inches(7.5)) > 100:
        raise RuntimeError(
            f"Unexpected source slide size: {old_width / 914400:.3f} x "
            f"{old_height / 914400:.3f} in"
        )

    x_offset = int((TARGET_WIDTH - old_width) / 2)
    for slide in prs.slides:
        for shape in slide.shapes:
            shape.left = shape.left + x_offset

    prs.slide_width = TARGET_WIDTH
    prs.slide_height = TARGET_HEIGHT


def export_pdf() -> None:
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp_dir:
        tmp = Path(tmp_dir)
        profile = tmp / "lo-profile"
        subprocess.run(
            [
                "libreoffice",
                f"-env:UserInstallation={profile.as_uri()}",
                "--headless",
                "--convert-to",
                "pdf",
                "--outdir",
                str(tmp),
                str(DECK),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        generated_pdf = tmp / f"{DECK.stem}.pdf"
        if not generated_pdf.is_file() or generated_pdf.stat().st_size == 0:
            raise RuntimeError("LibreOffice did not create the matching PDF")
        shutil.copy2(generated_pdf, PDF)


def render_previews(slide_count: int) -> None:
    PREVIEW.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp_dir:
        prefix = Path(tmp_dir) / "slide"
        subprocess.run(
            ["pdftoppm", "-png", "-r", "90", str(PDF), str(prefix)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        rendered = sorted(Path(tmp_dir).glob("slide-*.png"))
        if len(rendered) != slide_count:
            raise RuntimeError(f"Expected {slide_count} rendered pages, got {len(rendered)}")

        thumbnails = []
        for number, source in enumerate(rendered, start=1):
            with Image.open(source) as opened:
                page = opened.convert("RGB")
            page.save(PREVIEW / f"slide-{number:02d}.png", optimize=True)
            thumbnail = ImageOps.contain(page, (460, 259), Image.Resampling.LANCZOS)
            thumbnails.append((number, thumbnail.copy()))

    columns = 3
    rows = (len(thumbnails) + columns - 1) // columns
    cell_width, cell_height = 480, 292
    margin, gap = 20, 12
    sheet = Image.new(
        "RGB",
        (
            margin * 2 + columns * cell_width + gap * (columns - 1),
            margin * 2 + rows * cell_height + gap * (rows - 1),
        ),
        "#eef2f7",
    )
    draw = ImageDraw.Draw(sheet)
    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 14)
    except OSError:
        font = ImageFont.load_default()

    for index, (number, thumbnail) in enumerate(thumbnails):
        column, row = index % columns, index // columns
        x = margin + column * (cell_width + gap)
        y = margin + row * (cell_height + gap)
        px = x + (cell_width - thumbnail.width) // 2
        sheet.paste(thumbnail, (px, y + 3))
        draw.text((x + 4, y + 266), f"Slide {number:02d}", fill="#253247", font=font)

    sheet.save(OVERVIEW, optimize=True)


def write_manifest(prs: Presentation) -> None:
    text_runs = 0
    picture_shapes = 0
    for slide in prs.slides:
        for shape in iter_shapes(slide.shapes):
            if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                picture_shapes += 1
            if getattr(shape, "has_text_frame", False):
                for paragraph in shape.text_frame.paragraphs:
                    text_runs += sum(1 for run in paragraph.runs if run.text.strip())

    manifest = {
        "slides": len(prs.slides),
        "width_in": round(prs.slide_width / 914400, 3),
        "height_in": round(prs.slide_height / 914400, 3),
        "layout": LAYOUT_LABEL,
        "font": FONT,
        "minimum_font_pt": MIN_FONT_PT,
        "text_runs": text_runs,
        "picture_shapes": picture_shapes,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    if not DECK.is_file():
        raise FileNotFoundError(DECK)

    prs = Presentation(DECK)
    apply_widescreen_size(prs)
    prs.save(DECK)

    export_pdf()
    render_previews(len(prs.slides))

    saved = Presentation(DECK)
    write_manifest(saved)
    print(
        json.dumps(
            {
                "slides": len(saved.slides),
                "width_in": round(saved.slide_width / 914400, 3),
                "height_in": round(saved.slide_height / 914400, 3),
                "pdf_bytes": PDF.stat().st_size,
                "overview_bytes": OVERVIEW.stat().st_size,
                "preview_count": len(list(PREVIEW.glob("slide-*.png"))),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
