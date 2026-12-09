from __future__ import annotations

from pathlib import Path
import json

from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
PDF = ROOT / "CPS6001_Thesis_Progress_Presentation.pdf"
OVERVIEW = ROOT / "presentation_overview.png"
MANIFEST = ROOT / "presentation-validation.json"
OUTPUT = ROOT / "format-validation.json"

FONT = "Times New Roman"
MIN_FONT_PT = 28
EXPECTED_SLIDES = 22
EXPECTED_WIDTH_IN = 13.33
EXPECTED_HEIGHT_IN = 7.5
EXPECTED_LAYOUT = "16:9 widescreen with full-width content reflow and 28 pt minimum text"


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
    width_in = round(prs.slide_width / 914400, 2)
    height_in = round(prs.slide_height / 914400, 2)
    errors = []
    text_runs = 0
    picture_shapes = 0
    text_boxes = []

    if len(prs.slides) != EXPECTED_SLIDES:
        errors.append(f"Expected {EXPECTED_SLIDES} slides; found {len(prs.slides)}")
    if width_in != EXPECTED_WIDTH_IN or height_in != EXPECTED_HEIGHT_IN:
        errors.append(f"Expected 16:9 13.33 x 7.5 in; found {width_in} x {height_in} in")

    for slide_number, slide in enumerate(prs.slides, start=1):
        for shape in iter_shapes(slide.shapes):
            if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                picture_shapes += 1
            if (shape.left < 0 or shape.top < 0 or
                    shape.left + shape.width > prs.slide_width or
                    shape.top + shape.height > prs.slide_height):
                errors.append(f"Slide {slide_number}: shape '{shape.name}' is outside slide bounds")
            if not getattr(shape, "has_text_frame", False):
                continue
            if shape.text.strip():
                text_boxes.append((slide_number, shape.shape_id, shape.left, shape.top, shape.width, shape.height))
            for paragraph in shape.text_frame.paragraphs:
                for run in paragraph.runs:
                    if not run.text.strip():
                        continue
                    text_runs += 1
                    font_size = run.font.size.pt if run.font.size is not None else None
                    if run.font.name != FONT:
                        errors.append(f"Slide {slide_number}: expected {FONT}, found {run.font.name!r}")
                    if font_size is None or font_size < MIN_FONT_PT:
                        errors.append(f"Slide {slide_number}: text below {MIN_FONT_PT} pt ({font_size})")

        slide_boxes = [box for box in text_boxes if box[0] == slide_number]
        for index, first in enumerate(slide_boxes):
            for second in slide_boxes[index + 1:]:
                overlap_x = max(0, min(first[2] + first[4], second[2] + second[4]) - max(first[2], second[2]))
                overlap_y = max(0, min(first[3] + first[5], second[3] + second[5]) - max(first[3], second[3]))
                if overlap_x > 13716 and overlap_y > 13716:
                    errors.append(f"Slide {slide_number}: text boxes {first[1]} and {second[1]} overlap")

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("slides") != EXPECTED_SLIDES:
        errors.append("presentation-validation.json has an unexpected slide count")
    if manifest.get("font") != FONT:
        errors.append("presentation-validation.json does not confirm Times New Roman")
    if manifest.get("minimum_font_pt") != MIN_FONT_PT:
        errors.append("presentation-validation.json does not confirm a 28 pt minimum")
    if manifest.get("layout") != EXPECTED_LAYOUT:
        errors.append("presentation-validation.json does not confirm full-width 16:9 reflow")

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
        "slides": len(prs.slides),
        "pdf_pages": pdf_pages,
        "width_in": width_in,
        "height_in": height_in,
        "aspect_ratio": round(prs.slide_width / prs.slide_height, 4),
        "font": FONT,
        "minimum_font_pt": MIN_FONT_PT,
        "text_runs_checked": text_runs,
        "picture_shapes": picture_shapes,
        "text_box_overlap_errors": sum("overlap" in error for error in errors),
        "errors": errors,
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
