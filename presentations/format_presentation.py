from __future__ import annotations

from pathlib import Path
import json

from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR
from pptx.dml.color import RGBColor
from pptx.util import Inches, Pt
from pptx.oxml.xmlchemy import OxmlElement
from pptx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
WHITE = RGBColor(255, 255, 255)
BG = RGBColor(23, 35, 38)          # #172326
TITLE_PANEL = RGBColor(32, 56, 64) # #203840
ACCENT = RGBColor(208, 164, 97)    # #D0A461
FONT = "Times New Roman"

TITLE_REPLACEMENTS = {
    5: "Proposal objectives: build and evidence",
    7: "A practical catalogue with clear limits",
    8: "Evaluation starts with expected results",
    12: "A completed scan shows policy and evidence",
    14: "Mobile navigation is part of the product",
    15: "Evaluation measures detection and misses",
    16: "Controlled demo: 20 of 20 checks detected",
    17: "What remains: research analysis",
    18: "A working platform; research continues",
}

def set_default_run_properties(paragraph) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    def_rpr = p_pr.find(qn("a:defRPr"))
    if def_rpr is None:
        def_rpr = OxmlElement("a:defRPr")
        p_pr.append(def_rpr)
    for tag in ("a:latin", "a:ea", "a:cs"):
        node = def_rpr.find(qn(tag))
        if node is None:
            node = OxmlElement(tag)
            def_rpr.append(node)
        node.set("typeface", FONT)
    solid = def_rpr.find(qn("a:solidFill"))
    if solid is None:
        solid = OxmlElement("a:solidFill")
        def_rpr.insert(0, solid)
    else:
        for child in list(solid):
            solid.remove(child)
    rgb = OxmlElement("a:srgbClr")
    rgb.set("val", "FFFFFF")
    solid.append(rgb)

def style_text_frame(text_frame, title: bool = False) -> None:
    for paragraph in text_frame.paragraphs:
        set_default_run_properties(paragraph)
        for run in paragraph.runs:
            run.font.name = FONT
            run.font.color.rgb = WHITE
            if title:
                run.font.size = Pt(32)
                run.font.bold = True
    # Set a Times New Roman default for newly edited text in the same shape.
    body = text_frame._txBody
    for p in body.findall(".//" + qn("a:p")):
        p_pr = p.find(qn("a:pPr"))
        if p_pr is None:
            p_pr = OxmlElement("a:pPr")
            p.insert(0, p_pr)
        def_rpr = p_pr.find(qn("a:defRPr"))
        if def_rpr is None:
            def_rpr = OxmlElement("a:defRPr")
            p_pr.append(def_rpr)
        for tag in ("a:latin", "a:ea", "a:cs"):
            node = def_rpr.find(qn(tag))
            if node is None:
                node = OxmlElement(tag)
                def_rpr.append(node)
            node.set("typeface", FONT)

def iter_shapes(shapes):
    for shape in shapes:
        yield shape
        if getattr(shape, "shape_type", None) == 6:  # GROUP
            yield from iter_shapes(shape.shapes)

def set_text_in_shape(shape, old: str, new: str) -> bool:
    if not getattr(shape, "has_text_frame", False):
        return False
    tf = shape.text_frame
    changed = False
    for paragraph in tf.paragraphs:
        for run in paragraph.runs:
            if old in run.text:
                run.text = run.text.replace(old, new)
                changed = True
    if not changed and old in tf.text:
        tf.text = tf.text.replace(old, new)
        changed = True
    return changed

def add_title_panel(slide, title_shape, cover: bool) -> None:
    if cover:
        left, top, width, height = Inches(0.55), Inches(1.26), Inches(5.82), Inches(2.12)
        accent_left, accent_top, accent_width, accent_height = Inches(0.55), Inches(1.26), Inches(0.06), Inches(2.12)
        title_shape.left = Inches(0.75)
        title_shape.top = Inches(1.39)
        title_shape.width = Inches(5.48)
        title_shape.height = Inches(1.90)
    else:
        left, top, width, height = Inches(0.55), Inches(0.42), Inches(8.90), Inches(0.91)
        accent_left, accent_top, accent_width, accent_height = Inches(0.55), Inches(0.42), Inches(0.06), Inches(0.91)
        title_shape.left = Inches(0.70)
        title_shape.top = Inches(0.51)
        title_shape.width = Inches(8.62)
        title_shape.height = Inches(0.76)

    panel = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    panel.name = "Title Background Panel"
    panel.fill.solid()
    panel.fill.fore_color.rgb = TITLE_PANEL
    panel.line.fill.background()
    panel._element.addprevious(title_shape._element)

    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, accent_left, accent_top, accent_width, accent_height)
    accent.name = "Title Panel Accent"
    accent.fill.solid()
    accent.fill.fore_color.rgb = ACCENT
    accent.line.fill.background()
    accent._element.addprevious(title_shape._element)

    title_shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    title_shape.text_frame.margin_left = Inches(0.02)
    title_shape.text_frame.margin_right = Inches(0.02)
    title_shape.text_frame.margin_top = Inches(0.01)
    title_shape.text_frame.margin_bottom = Inches(0.01)

def find_title_shape(slide, slide_number: int):
    candidates = []
    for shape in iter_shapes(slide.shapes):
        if not getattr(shape, "has_text_frame", False) or not shape.text.strip():
            continue
        x = shape.left / 914400
        y = shape.top / 914400
        w = shape.width / 914400
        if slide_number == 1:
            if 1.20 <= y <= 1.70 and x < 1.10 and w >= 5.0:
                candidates.append(shape)
        else:
            if 0.45 <= y <= 0.80 and x < 1.0 and w >= 7.0:
                candidates.append(shape)
    if not candidates:
        raise RuntimeError(f"Could not locate main title on slide {slide_number}")
    return max(candidates, key=lambda s: s.width)

def main():
    if not DECK.exists():
        raise FileNotFoundError(DECK)

    prs = Presentation(DECK)
    if len(prs.slides) != 18:
        raise RuntimeError(f"Expected 18 slides, found {len(prs.slides)}")

    # Remove any panels if the formatter is rerun.
    for slide in prs.slides:
        for shape in list(slide.shapes):
            if shape.name in {"Title Background Panel", "Title Panel Accent"}:
                shape._element.getparent().remove(shape._element)

    # Update the controlled-pair slide with the latest verified GitHub Actions artifact.
    slide16 = prs.slides[15]
    replacements = {
        "PRELIMINARY RESULT · ONE LOCAL FIXTURE PAIR": "CONTROLLED EVALUATION · 05 DECEMBER 2026",
        "Early paired result: promising, still preliminary": TITLE_REPLACEMENTS[16],
        "397 ms": "2.856 s",
        "488 ms": "3.314 s",
        "Both below the 60 s fixture gate.": "Both below 60 s; 3 pages scanned per target.",
        "N = 1 controlled pair": "N = 1 controlled pair",
        "Fixture measurements only · not a live-site benchmark": "Detection 100% · Precision 100% · FN 0",
        "The 289 ms run on slide 12 is a separate application capture.": "The 289 ms app capture on slide 12 is a separate scan.",
    }
    slide16_shapes = list(iter_shapes(slide16.shapes))
    for old, new in replacements.items():
        if old == new:
            continue
        changed = any(set_text_in_shape(shape, old, new) for shape in slide16_shapes)
        already_updated = any(
            getattr(shape, "has_text_frame", False) and new in shape.text_frame.text
            for shape in slide16_shapes
        )
        if not changed and not already_updated:
            raise RuntimeError(f"Expected slide 16 text not found: {old}")

    # Make every slide use the dark background so white text remains readable.
    for slide in prs.slides:
        slide.background.fill.solid()
        slide.background.fill.fore_color.rgb = BG

    # Format all text and add a title panel to every slide.
    for i, slide in enumerate(prs.slides, 1):
        title_shape = find_title_shape(slide, i)
        if i in TITLE_REPLACEMENTS:
            title_shape.text_frame.text = TITLE_REPLACEMENTS[i]
        add_title_panel(slide, title_shape, cover=(i == 1))

        for shape in iter_shapes(slide.shapes):
            if getattr(shape, "has_text_frame", False):
                style_text_frame(shape.text_frame, title=(shape._element is title_shape._element))
            if getattr(shape, "has_table", False):
                for row in shape.table.rows:
                    for cell in row.cells:
                        style_text_frame(cell.text_frame, title=False)

    # Set the presentation theme's major/minor fonts to Times New Roman as well.
    from lxml import etree
    ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
    for part in prs.part.package.iter_parts():
        if "theme" not in str(part.partname).lower() or not str(part.partname).endswith(".xml"):
            continue
        try:
            root = etree.fromstring(part.blob)
        except Exception:
            continue
        for node in root.xpath(".//a:majorFont/a:latin | .//a:minorFont/a:latin | .//a:majorFont/a:ea | .//a:minorFont/a:ea | .//a:majorFont/a:cs | .//a:minorFont/a:cs", namespaces=ns):
            node.set("typeface", FONT)
        part._blob = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

    prs.save(DECK)

    # Validate the saved deck rather than trusting the in-memory object.
    check = Presentation(DECK)
    if len(check.slides) != 18:
        raise RuntimeError("Slide count changed during formatting")
    report = {"slides": len(check.slides), "font": FONT, "title_size_pt": 32, "title_panels": 0, "text_runs": 0}
    for i, slide in enumerate(check.slides, 1):
        panels = [s for s in slide.shapes if s.name == "Title Background Panel"]
        if len(panels) != 1:
            raise RuntimeError(f"Slide {i} must have exactly one title panel; found {len(panels)}")
        report["title_panels"] += 1
        title = find_title_shape(slide, i)
        for run in [r for p in title.text_frame.paragraphs for r in p.runs]:
            if run.font.name != FONT or run.font.size is None or round(run.font.size.pt) != 32:
                raise RuntimeError(f"Slide {i} title font validation failed")
        for shape in iter_shapes(slide.shapes):
            if getattr(shape, "has_text_frame", False):
                for paragraph in shape.text_frame.paragraphs:
                    for run in paragraph.runs:
                        report["text_runs"] += 1
                        if run.font.name != FONT:
                            raise RuntimeError(f"Slide {i} has a non-Times New Roman run: {run.font.name}")
                        if run.font.color.rgb != WHITE:
                            raise RuntimeError(f"Slide {i} has a non-white text run: {run.font.color.rgb}")
    (ROOT / "format-validation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
