from pathlib import Path
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from docx import Document

ROOT = Path(__file__).resolve().parent
PPTX = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
DOCX = ROOT / "CPS6001_Thesis_Progress_Speech.docx"
OUT = ROOT / "SPEECH_SOURCE_EXTRACT.txt"


def clean(text):
    return " ".join((text or "").replace("\v", "\n").split()).strip()


def shape_text(shape):
    parts = []
    if getattr(shape, "has_text_frame", False):
        value = clean(shape.text_frame.text)
        if value:
            parts.append(value)
    if getattr(shape, "has_table", False):
        for row in shape.table.rows:
            values = [clean(cell.text) for cell in row.cells]
            values = [v for v in values if v]
            if values:
                parts.append(" | ".join(values))
    if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
        for child in shape.shapes:
            parts.extend(shape_text(child))
    return parts


def extract_pptx():
    prs = Presentation(PPTX)
    out = [
        "POWERPOINT SOURCE",
        f"Slides: {len(prs.slides)}",
        f"Page size: {prs.slide_width / 914400:.2f} x {prs.slide_height / 914400:.2f} inches",
        ""
    ]
    for i, slide in enumerate(prs.slides, 1):
        out.append("=" * 78)
        out.append(f"SLIDE {i}")
        out.append("=" * 78)
        shapes = sorted(slide.shapes, key=lambda s: (s.top, s.left, s.shape_id))
        found = False
        for shape in shapes:
            texts = shape_text(shape)
            if texts:
                found = True
                for value in texts:
                    out.append(f"[{shape.name} | x={shape.left/914400:.2f}, y={shape.top/914400:.2f}] {value}")
            elif shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                out.append(f"[IMAGE] {shape.name} | x={shape.left/914400:.2f}, y={shape.top/914400:.2f}, w={shape.width/914400:.2f}, h={shape.height/914400:.2f}")
        if not found:
            out.append("[No editable text found]")
        out.append("")

    # Also capture notes text from the package where present.
    try:
        from zipfile import ZipFile
        from xml.etree import ElementTree as ET
        with ZipFile(PPTX) as zf:
            note_files = sorted(
                n for n in zf.namelist()
                if n.startswith("ppt/notesSlides/notesSlide") and n.endswith(".xml")
            )
            if note_files:
                out += ["", "EXISTING POWERPOINT SPEAKER NOTES"]
                ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
                for name in note_files:
                    root = ET.fromstring(zf.read(name))
                    vals = [clean(t.text) for t in root.findall(".//a:t", ns) if clean(t.text)]
                    vals = [v for v in vals if not v.isdigit()]
                    if vals:
                        out.append(name + ": " + " | ".join(vals))
    except Exception as exc:
        out.append(f"[Notes extraction warning: {exc}]")
    return out


def extract_docx():
    doc = Document(DOCX)
    out = ["", "", "EXISTING SPEECH DOCUMENT", f"Paragraphs: {len(doc.paragraphs)}", ""]
    for i, para in enumerate(doc.paragraphs, 1):
        value = clean(para.text)
        if value:
            style = para.style.name if para.style else "Unknown"
            out.append(f"[P{i} | {style}] {value}")
    for ti, table in enumerate(doc.tables, 1):
        out.append(f"[TABLE {ti}]")
        for row in table.rows:
            values = [clean(cell.text) for cell in row.cells]
            if any(values):
                out.append(" | ".join(values))
    return out


def main():
    if not PPTX.is_file():
        raise FileNotFoundError(PPTX)
    if not DOCX.is_file():
        raise FileNotFoundError(DOCX)
    lines = extract_pptx() + extract_docx()
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Extracted {len(lines)} lines into {OUT.name}")


if __name__ == "__main__":
    main()
