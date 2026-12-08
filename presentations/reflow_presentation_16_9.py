from __future__ import annotations

from pathlib import Path
import json
import shutil
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont, ImageOps
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
PDF = ROOT / "CPS6001_Thesis_Progress_Presentation.pdf"
OVERVIEW = ROOT / "presentation_overview.png"
PREVIEW = ROOT / "preview"
MANIFEST = ROOT / "presentation-validation.json"
VALIDATION = ROOT / "format-validation.json"

SW, SH = 13.3333333333, 7.5
FONT = "Times New Roman"
MIN_FONT_PT = 28
LAYOUT_LABEL = "16:9 widescreen with full-width content reflow and 28 pt minimum text"

# Each entry is (shape_id, x, y, width, height), in inches.
LAYOUTS: dict[int, list[tuple[int, float, float, float, float]]] = {
1: [
    (2,.65,.42,12.03,.95),(3,.95,.58,11.43,.62),
    (4,1.25,2.05,1.25,1.30),(5,1.37,2.39,1.01,.58),
    (6,2.85,1.88,9.55,.72),(7,2.87,2.60,9.55,.68),(8,2.87,3.30,9.55,.55),
    (9,.80,4.48,3.75,1.52),(10,1.02,4.62,3.30,.55),(11,1.02,5.24,3.30,.62),
    (12,4.79,4.48,3.75,1.52),(13,5.01,4.62,3.30,.55),(14,5.01,5.24,3.30,.62),
    (15,8.78,4.48,3.75,1.52),(16,9.00,4.62,3.30,.55),(17,9.00,5.24,3.30,.62),
    (18,.80,6.52,11.73,.55),
],
2: [
    (6,.80,1.42,5.70,3.78),(7,1.05,1.64,5.20,.58),(8,1.05,2.34,5.20,2.62),
    (9,6.83,1.42,5.70,3.78),(10,7.08,1.64,5.20,.58),(11,7.08,2.34,5.20,2.62),
    (12,.80,5.58,2.78,.92),(13,.90,5.66,2.58,.76),
    (14,3.78,5.58,2.78,.92),(15,3.88,5.66,2.58,.76),
    (16,6.76,5.58,2.78,.92),(17,6.86,5.66,2.58,.76),
    (18,9.74,5.58,2.78,.92),(19,9.84,5.66,2.58,.76),
],
3: [
    (6,.80,1.55,3.75,2.62),(7,1.02,1.73,3.31,.58),(8,1.02,2.40,3.31,1.58),
    (9,4.79,1.55,3.75,2.62),(10,5.01,1.73,3.31,.58),(11,5.01,2.40,3.31,1.58),
    (12,8.78,1.55,3.75,2.62),(13,9.00,1.73,3.31,.58),(14,9.00,2.40,3.31,1.58),
    (15,.80,4.55,11.73,1.42),(16,1.05,4.72,11.23,.58),(17,1.05,5.38,11.23,.48),
],
4: [
    (6,.80,1.42,11.73,1.30),(7,1.05,1.58,11.23,.52),(8,1.05,2.15,11.23,.48),
    (9,.80,3.02,5.70,2.82),(10,1.05,3.22,5.20,.58),(11,1.05,3.92,5.20,1.72),
    (12,6.83,3.02,5.70,2.82),(13,7.08,3.22,5.20,.58),(14,7.08,3.92,5.20,1.72),
],
5: [
    (6,.72,1.55,1.78,1.18),(7,.82,1.65,1.58,.98),
    (8,2.77,1.55,1.78,1.18),(9,2.87,1.65,1.58,.98),
    (10,4.82,1.55,1.78,1.18),(11,4.92,1.65,1.58,.98),
    (12,6.87,1.55,1.78,1.18),(13,6.97,1.65,1.58,.98),
    (14,8.92,1.55,1.78,1.18),(15,9.02,1.65,1.58,.98),
    (16,10.97,1.55,1.78,1.18),(17,11.07,1.65,1.58,.98),
    (18,.80,3.35,5.70,1.65),(19,1.05,3.52,5.20,.58),(20,1.05,4.20,5.20,.58),
    (21,6.83,3.35,5.70,1.65),(22,7.08,3.52,5.20,.58),(23,7.08,4.20,5.20,.58),
    (24,.80,5.55,11.73,.78),
],
6: [
    (6,.80,1.52,1.82,2.42),(7,1.17,1.78,1.08,1.08),(8,.91,3.02,1.60,.78),
    (9,2.78,1.52,1.82,2.42),(10,3.15,1.78,1.08,1.08),(11,2.89,3.02,1.60,.78),
    (12,4.76,1.52,1.82,2.42),(13,5.13,1.78,1.08,1.08),(14,4.87,3.02,1.60,.78),
    (15,6.74,1.52,1.82,2.42),(16,7.11,1.78,1.08,1.08),(17,6.85,3.02,1.60,.78),
    (18,8.72,1.52,1.82,2.42),(19,9.09,1.78,1.08,1.08),(20,8.83,3.02,1.60,.78),
    (21,10.70,1.52,1.82,2.42),(22,11.07,1.78,1.08,1.08),(23,10.81,3.02,1.60,.82),
    (24,.80,4.32,3.00,1.78),(25,1.75,4.48,1.10,1.10),(26,1.00,5.62,2.60,.48),
    (27,4.05,4.62,8.38,1.25),(28,.80,6.42,11.73,.78),
],
7: [
    (6,1.35,1.55,1.90,1.90),(7,1.45,2.20,1.70,.60),
    (8,5.72,1.55,1.90,1.90),(9,5.82,2.20,1.70,.60),
    (10,10.08,1.55,1.90,1.90),(11,10.18,2.20,1.70,.60),
    (12,1.35,3.95,1.90,1.90),(13,1.45,4.60,1.70,.60),
    (14,5.72,3.95,1.90,1.90),(15,5.82,4.60,1.70,.60),
    (16,10.08,3.95,1.90,1.90),(17,10.18,4.60,1.70,.60),
    (18,.80,6.42,11.73,.58),
],
8: [
    (6,.80,1.45,5.70,3.02),(7,1.05,1.64,5.20,.58),(8,1.05,2.34,5.20,1.82),
    (9,6.83,1.45,5.70,3.02),(10,7.08,1.64,5.20,.58),(11,7.08,2.34,5.20,1.82),
    (12,1.20,4.82,3.35,.96),(13,1.32,4.90,3.11,.80),
    (14,4.99,4.82,3.35,.96),(15,5.11,4.90,3.11,.80),
    (16,8.78,4.82,3.35,.96),(17,8.90,4.90,3.11,.80),
    (18,.80,6.12,11.73,.78),
],
9: [
    (6,1.00,1.95,3.25,3.70),(7,1.32,2.90,2.61,1.72),
    (8,4.72,1.48,7.80,4.92),(9,4.98,1.68,7.28,.60),(10,4.98,2.38,7.28,3.82),
],
10: [
    (6,.75,1.82,2.25,1.16),(7,.86,1.92,2.03,.96),
    (8,3.15,1.82,2.25,1.16),(9,3.26,1.92,2.03,.96),
    (10,5.55,1.82,2.25,1.16),(11,5.66,1.92,2.03,.96),
    (12,7.95,1.82,2.25,1.16),(13,8.06,1.92,2.03,.96),
    (14,10.35,1.82,2.25,1.16),(15,10.46,1.92,2.03,.96),
    (16,.80,4.00,11.73,1.72),(17,1.05,4.18,11.23,.58),(18,1.05,4.88,11.23,.58),
],
11: [
    (6,.75,1.42,8.42,3.15),(7,.82,1.49,8.28,3.01),
    (8,9.45,1.42,3.08,1.02),(9,9.60,1.51,2.78,.42),(10,9.60,1.96,2.78,.40),
    (11,9.45,2.58,3.08,1.02),(12,9.60,2.67,2.78,.42),(13,9.60,3.12,2.78,.40),
    (14,9.45,3.74,3.08,1.02),(15,9.60,3.83,2.78,.42),(16,9.60,4.28,2.78,.40),
    (17,9.45,4.90,3.08,1.02),(18,9.60,4.99,2.78,.42),(19,9.60,5.44,2.78,.40),
    (20,.95,4.68,8.05,1.18),
],
12: [
    (6,.75,1.48,8.42,2.61),(7,.82,1.55,8.28,2.47),
    (8,9.45,1.48,3.08,1.20),(9,9.60,1.58,2.78,.48),(10,9.60,2.08,2.78,.48),
    (11,9.45,2.98,3.08,1.20),(12,9.60,3.08,2.78,.48),(13,9.60,3.58,2.78,.48),
    (14,9.45,4.48,3.08,1.20),(15,9.60,4.58,2.78,.48),(16,9.60,5.08,2.78,.48),
    (17,.95,4.32,8.05,1.18),
],
13: [
    (6,1.35,1.12,10.63,5.83),(7,1.42,1.19,10.49,5.66),(8,.80,6.88,11.73,.50),
],
14: [
    (6,.75,1.42,8.42,3.32),(7,.82,1.49,8.28,3.12),
    (8,9.45,1.42,3.08,1.20),(9,9.60,1.52,2.78,.48),(10,9.60,2.02,2.78,.48),
    (11,9.45,2.92,3.08,1.20),(12,9.60,3.02,2.78,.48),(13,9.60,3.52,2.78,.48),
    (14,9.45,4.42,3.08,1.20),(15,9.60,4.52,2.78,.48),(16,9.60,5.02,2.78,.48),
    (17,.95,4.82,8.05,1.10),
],
15: [
    (6,.75,1.48,8.42,2.82),(7,.82,1.55,8.28,2.61),
    (8,9.45,1.48,3.08,1.20),(9,9.60,1.58,2.78,.48),(10,9.60,2.08,2.78,.48),
    (11,9.45,2.98,3.08,1.20),(12,9.60,3.08,2.78,.48),(13,9.60,3.58,2.78,.48),
    (14,9.45,4.48,3.08,1.20),(15,9.60,4.58,2.78,.48),(16,9.60,5.08,2.78,.48),
    (17,.95,4.50,8.05,1.18),
],
16: [
    (6,1.35,1.12,10.63,5.83),(7,1.42,1.19,10.49,5.66),(8,.80,6.88,11.73,.50),
],
17: [
    (6,.75,1.48,2.85,1.66),(7,.85,1.64,2.65,.55),(8,.85,2.30,2.65,.58),
    (9,3.75,1.48,2.85,1.66),(10,3.85,1.64,2.65,.55),(11,3.85,2.30,2.65,.58),
    (12,6.75,1.48,2.85,1.66),(13,6.85,1.64,2.65,.55),(14,6.85,2.30,2.65,.58),
    (15,9.75,1.48,2.85,1.66),(16,9.85,1.64,2.65,.55),(17,9.85,2.30,2.65,.58),
    (18,.75,3.62,2.85,1.66),(19,.85,3.78,2.65,.55),(20,.85,4.44,2.65,.58),
    (21,3.75,3.62,2.85,1.66),(22,3.85,3.78,2.65,.55),(23,3.85,4.44,2.65,.58),
    (24,6.75,3.62,2.85,1.66),(25,6.85,3.78,2.65,.55),(26,6.85,4.44,2.65,.58),
    (27,9.75,3.62,2.85,1.66),(28,9.85,3.78,2.65,.55),(29,9.85,4.44,2.65,.58),
    (30,.80,5.75,11.73,1.02),
],
18: [
    (6,.80,1.38,3.75,1.48),(7,.95,1.54,3.45,.52),(8,.95,2.08,3.45,.58),
    (9,4.79,1.38,3.75,1.48),(10,4.94,1.54,3.45,.52),(11,4.94,2.08,3.45,.58),
    (12,8.78,1.38,3.75,1.48),(13,8.93,1.54,3.45,.52),(14,8.93,2.08,3.45,.58),
    (15,.80,3.18,5.70,2.52),(16,1.05,3.36,5.20,.58),(17,1.05,4.05,5.20,1.48),
    (18,6.83,3.18,5.70,2.52),(19,7.08,3.36,5.20,.58),(20,7.08,4.05,5.20,1.48),
    (21,.80,5.98,11.73,.92),
],
}

HEADER = [
    (2,.65,.24,11.55,.82),
    (3,.95,.32,10.95,.64),
    (4,12.35,.30,.70,.70),
    (5,12.35,.34,.70,.56),
]


def place(slide, shape_id: int, x: float, y: float, w: float, h: float) -> None:
    shape = next((s for s in slide.shapes if s.shape_id == shape_id), None)
    if shape is None:
        raise RuntimeError(f"Missing shape id {shape_id}")
    shape.left = Inches(x)
    shape.top = Inches(y)
    shape.width = Inches(w)
    shape.height = Inches(h)


def apply_layout(prs: Presentation) -> None:
    old_w, old_h = prs.slide_width, prs.slide_height
    if abs(old_w / old_h - 4/3) < .002:
        offset = int((Inches(SW) - old_w) / 2)
        for slide in prs.slides:
            for shape in slide.shapes:
                shape.left = shape.left + offset
    elif abs(old_w / old_h - 16/9) > .002:
        raise RuntimeError(f"Unexpected source ratio: {old_w / old_h:.4f}")
    prs.slide_width = Inches(SW)
    prs.slide_height = Inches(SH)

    if len(prs.slides) != 18:
        raise RuntimeError(f"Expected 18 slides, found {len(prs.slides)}")

    for slide_no, slide in enumerate(prs.slides, start=1):
        if slide_no > 1:
            for sid,x,y,w,h in HEADER:
                place(slide,sid,x,y,w,h)
            title = next(s for s in slide.shapes if s.shape_id == 3)
            for p in title.text_frame.paragraphs:
                for run in p.runs:
                    if run.text.strip():
                        run.font.size = Pt(32)
        for sid,x,y,w,h in LAYOUTS[slide_no]:
            place(slide,sid,x,y,w,h)

    # Use right-arrow geometry so labels sit fully inside the filled body.
    arrow_ids = {
        2:{12,14,16,18},
        5:{6,8,10,12,14,16},
        8:{12,14,16},
        10:{6,8,10,12,14},
    }
    for slide_no, ids in arrow_ids.items():
        for shape in prs.slides[slide_no-1].shapes:
            if shape.shape_id in ids and getattr(shape._element, "spPr", None) is not None:
                geom = shape._element.spPr.prstGeom
                if geom is not None:
                    geom.set("prst", "rightArrow")

    # Increase every authored text run to at least 28 pt.
    for slide in prs.slides:
        for shape in slide.shapes:
            if not getattr(shape, "has_text_frame", False):
                continue
            tf = shape.text_frame
            tf.word_wrap = True
            tf.auto_size = MSO_AUTO_SIZE.NONE
            tf.margin_left = Inches(.045)
            tf.margin_right = Inches(.045)
            tf.margin_top = Inches(.018)
            tf.margin_bottom = Inches(.018)
            for para in tf.paragraphs:
                para.line_spacing = 1.0
                para.space_after = Pt(5)
                for run in para.runs:
                    if not run.text.strip():
                        continue
                    run.font.name = FONT
                    if run.font.size is None or run.font.size.pt < MIN_FONT_PT:
                        run.font.size = Pt(MIN_FONT_PT)

    body_ids = {
        2:{8,11},3:{8,11,14,17},4:{8,11,14},5:{20,23,24},
        6:{27,28},8:{8,11,18},9:{10},10:{18},18:{17,20,21},
    }
    for slide_no, slide in enumerate(prs.slides, start=1):
        for shape in slide.shapes:
            if not getattr(shape, "has_text_frame", False):
                continue
            shape.text_frame.vertical_anchor = (
                MSO_ANCHOR.TOP if shape.shape_id in body_ids.get(slide_no,set())
                else MSO_ANCHOR.MIDDLE
            )


def export_pdf() -> None:
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp_dir:
        tmp = Path(tmp_dir)
        profile = tmp / "lo-profile"
        subprocess.run([
            "libreoffice", f"-env:UserInstallation={profile.as_uri()}",
            "--headless", "--convert-to", "pdf", "--outdir", str(tmp), str(DECK)
        ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        generated = tmp / f"{DECK.stem}.pdf"
        if not generated.is_file() or generated.stat().st_size == 0:
            raise RuntimeError("LibreOffice did not create the PDF")
        shutil.copy2(generated, PDF)


def render_previews(slide_count: int) -> None:
    PREVIEW.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp_dir:
        prefix = Path(tmp_dir) / "slide"
        subprocess.run(["pdftoppm","-png","-r","100",str(PDF),str(prefix)],
                       check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        rendered = sorted(Path(tmp_dir).glob("slide-*.png"))
        if len(rendered) != slide_count:
            raise RuntimeError(f"Expected {slide_count} previews, found {len(rendered)}")
        thumbs=[]
        for number,source in enumerate(rendered,start=1):
            with Image.open(source) as opened:
                page=opened.convert("RGB")
            page.save(PREVIEW/f"slide-{number:02d}.png",optimize=True)
            thumbs.append((number,ImageOps.contain(page,(460,259),Image.Resampling.LANCZOS).copy()))
    cols=3; rows=(len(thumbs)+cols-1)//cols
    cw,ch=480,292; margin,gap=20,12
    sheet=Image.new("RGB",(margin*2+cols*cw+gap*(cols-1),margin*2+rows*ch+gap*(rows-1)),"#eef2f7")
    draw=ImageDraw.Draw(sheet)
    try: font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",14)
    except OSError: font=ImageFont.load_default()
    for index,(number,thumb) in enumerate(thumbs):
        col,row=index%cols,index//cols
        x=margin+col*(cw+gap); y=margin+row*(ch+gap)
        sheet.paste(thumb,(x+(cw-thumb.width)//2,y+3))
        draw.text((x+4,y+266),f"Slide {number:02d}",fill="#253247",font=font)
    sheet.save(OVERVIEW,optimize=True)


def validate(prs: Presentation) -> dict:
    errors=[]; text_runs=0; pictures=0; text_boxes=[]
    for slide_no,slide in enumerate(prs.slides,start=1):
        for shape in slide.shapes:
            x,y,w,h=shape.left,shape.top,shape.width,shape.height
            if x < -1000 or y < -1000 or x+w > prs.slide_width+1000 or y+h > prs.slide_height+1000:
                errors.append(f"Slide {slide_no}: {shape.name} is outside slide bounds")
            if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                pictures+=1
            if not getattr(shape,"has_text_frame",False):
                continue
            if shape.text.strip():
                text_boxes.append((slide_no,shape.shape_id,shape.name,x,y,w,h))
            for para in shape.text_frame.paragraphs:
                for run in para.runs:
                    if not run.text.strip():
                        continue
                    text_runs+=1
                    size=run.font.size.pt if run.font.size else None
                    if run.font.name != FONT:
                        errors.append(f"Slide {slide_no}: font {run.font.name!r} is not {FONT}")
                    if size is None or size < MIN_FONT_PT:
                        errors.append(f"Slide {slide_no}: text size {size} pt is below {MIN_FONT_PT}")
        boxes=[b for b in text_boxes if b[0]==slide_no]
        for i,a in enumerate(boxes):
            for b in boxes[i+1:]:
                ix=max(0,min(a[3]+a[5],b[3]+b[5])-max(a[3],b[3]))
                iy=max(0,min(a[4]+a[6],b[4]+b[6])-max(a[4],b[4]))
                if ix>Inches(.015) and iy>Inches(.015):
                    errors.append(f"Slide {slide_no}: text boxes {a[1]} and {b[1]} overlap")
    if len(prs.slides)!=18:
        errors.append(f"Expected 18 slides, found {len(prs.slides)}")
    if abs(prs.slide_width/prs.slide_height-16/9)>.002:
        errors.append("Deck is not 16:9")
    from pypdf import PdfReader
    reader=PdfReader(str(PDF)); pdf_pages=len(reader.pages)
    if pdf_pages!=18:
        errors.append(f"PDF has {pdf_pages} pages")
    pdf_ratio=float(reader.pages[0].mediabox.width)/float(reader.pages[0].mediabox.height)
    if abs(pdf_ratio-16/9)>.002:
        errors.append(f"PDF ratio is {pdf_ratio:.4f}")
    report={
        "status":"passed" if not errors else "failed",
        "slides":len(prs.slides),"pdf_pages":pdf_pages,
        "width_in":round(prs.slide_width/914400,3),"height_in":round(prs.slide_height/914400,3),
        "aspect_ratio":round(prs.slide_width/prs.slide_height,4),
        "font":FONT,"minimum_font_pt":MIN_FONT_PT,
        "text_runs_checked":text_runs,"picture_shapes":pictures,
        "text_box_overlap_errors":sum("overlap" in e for e in errors),
        "errors":errors,
    }
    VALIDATION.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    MANIFEST.write_text(json.dumps({
        "slides":len(prs.slides),"width_in":round(prs.slide_width/914400,3),
        "height_in":round(prs.slide_height/914400,3),"layout":LAYOUT_LABEL,
        "font":FONT,"minimum_font_pt":MIN_FONT_PT,
        "text_runs":text_runs,"picture_shapes":pictures,
    },indent=2)+"\n",encoding="utf-8")
    if errors:
        raise RuntimeError("Presentation validation failed:\n"+"\n".join(errors))
    return report


def main() -> None:
    if not DECK.is_file():
        raise FileNotFoundError(DECK)
    prs=Presentation(DECK)
    apply_layout(prs)
    prs.save(DECK)
    export_pdf()
    render_previews(len(prs.slides))
    report=validate(Presentation(DECK))
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
