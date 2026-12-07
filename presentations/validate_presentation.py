from __future__ import annotations

from pathlib import Path
import json

from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
PDF = ROOT / "CPS6001_Thesis_Progress_Presentation.pdf"
OVERVIEW = ROOT / "presentation_overview.png"
MANIFEST = ROOT / "presentation-validation.json"
OUTPUT = ROOT / "format-validation.json"

FONT = "Times New Roman"
MIN_FONT_PT = 24
EXPECTED_SLIDES = 18
EXPECTED_WIDTH_IN = 13.33
EXPECTED_HEIGHT_IN = 7.5
EXPECTED_LAYOUT = "16:9 widescreen (original 4:3 composition centred without stretching)"


def iter_shapes(shapes):
    for shape in shapes:
        yield shape
        if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
            yield from iter_shapes(shape.shapes)


def main() -> None:
    for path in (DECK, PDF, OVERVIEW, MANIFEST):
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Required presentation file is missing or empty: {path.name}")

    prs = Presentation(DECK)
    slides = len(prs.slides)
    width_in = round(prs.slide_width / 914400, 2)
    height_in = round(prs.slide_height / 914400, 2)

    if slides != EXPECTED_SLIDES:
        raise RuntimeError(f"Expected {EXPECTED_SLIDES} slides; found {slides}")
    if width_in != EXPECTED_WIDTH_IN or height_in != EXPECTED_HEIGHT_IN:
        raise RuntimeError(f"Expected 16:9 13.33 x 7.5 in; found {width_in} x {height_in} in")

    text_runs = 0
    picture_shapes = 0
    errors = []

    for slide_number, slide in enumerate(prs.slides, start=1):
        for shape in iter_shapes(slide.shapes):
            if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                picture_shapes += 1
            if (shape.left < 0 or shape.top < 0 or
                    shape.left + shape.width > prs.slide_width or
                    shape.top + shape.height > prs.slide_height):
                errors.append(f"Slide {slide_number}: shape '{shape.name}' is outside the slide bounds")
            if not getattr(shape, "has_text_frame", False):
                continue
            for paragraph in shape.text_frame.paragraphs:
                for run in paragraph.runs:
                    if not run.text.strip():
                        continue
                    text_runs += 1
                    font_name = run.font.name
                    font_size = run.font.size.pt if run.font.size is not None else None
                    if font_name != FONT:
                        errors.append(
                            f"Slide {slide_number}: expected {FONT}, found {font_name!r}"
                        )
                    if font_size is None or font_size < MIN_FONT_PT:
                        errors.append(
                            f"Slide {slide_number}: text below {MIN_FONT_PT} pt ({font_size})"
                        )

    if text_runs == 0:
        errors.append("No authored text runs were found")

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("slides") != EXPECTED_SLIDES:
        errors.append("presentation-validation.json has an unexpected slide count")
    if manifest.get("font") != FONT:
        errors.append("presentation-validation.json does not confirm Times New Roman")
    if manifest.get("minimum_font_pt") != MIN_FONT_PT:
        errors.append("presentation-validation.json does not confirm a 24 pt minimum")
    if manifest.get("layout") != EXPECTED_LAYOUT:
        errors.append("presentation-validation.json does not confirm the 16:9 widescreen layout")

    from pypdf import PdfReader
    reader = PdfReader(str(PDF))
    pdf_pages = len(reader.pages)
    if pdf_pages != EXPECTED_SLIDES:
        errors.append(f"PDF has {pdf_pages} pages; expected {EXPECTED_SLIDES}")
    if pdf_pages:
        page = reader.pages[0]
        pdf_ratio = float(page.mediabox.width) / float(page.mediabox.height)
        if abs(pdf_ratio - (16 / 9)) > 0.002:
            errors.append(f"PDF page ratio is {pdf_ratio:.4f}; expected 16:9")

    report = {
        "status": "passed" if not errors else "failed",
        "slides": slides,
        "pdf_pages": pdf_pages,
        "width_in": width_in,
        "height_in": height_in,
        "aspect_ratio": round(prs.slide_width / prs.slide_height, 4),
        "font": FONT,
        "minimum_font_pt": MIN_FONT_PT,
        "text_runs_checked": text_runs,
        "picture_shapes": picture_shapes,
        "pdf_bytes": PDF.stat().st_size,
        "overview_bytes": OVERVIEW.stat().st_size,
        "errors": errors,
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))

    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
