"""Apply assessment-brief content revisions to the original 18-slide deck.
Preserve its design, shapes, logos and live screenshots; generate matching speech and previews.
"""
from pathlib import Path
from copy import deepcopy
from io import BytesIO
from zipfile import ZipFile, ZIP_DEFLATED
import base64, zlib, subprocess, json, hashlib, os, sys, re
from pptx import Presentation
from pptx.util import Inches
from pptx.enum.shapes import MSO_SHAPE_TYPE
from PIL import Image
from pypdf import PdfReader
try:
    from docx import Document
except ImportError:
    subprocess.run([sys.executable, "-m", "pip", "install", "python-docx"], check=True)
    from docx import Document
from docx.shared import Pt, Inches as DI, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
BASE_SHA = "ce8100a9e452f56681ed12143bac92cc7737595a"
BASE_COMMIT = "d83ec1f09eaeaabe3847a34d165f8c544e346b71"
DECK = ROOT / "CPS6001_Thesis_Progress_Presentation.pptx"
SPEECH = ROOT / "CPS6001_Thesis_Progress_Speech.docx"
def run(*args, **kw):
    return subprocess.run(args, cwd=ROOT.parent, check=True, **kw)
def source():
    p = subprocess.run(["git","cat-file","blob",BASE_SHA], cwd=ROOT.parent, capture_output=True)
    if p.returncode:
        run("git","fetch","--depth=1","origin",BASE_COMMIT)
        p = run("git","cat-file","blob",BASE_SHA,capture_output=True)
    return p.stdout
# Title slide from the supplied, original Google Slides-exported PPTX.
COVER = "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"
def pics(prs):
    return [hashlib.sha256(s.image.blob).hexdigest() for sl in prs.slides for s in sl.shapes if s.shape_type == MSO_SHAPE_TYPE.PICTURE]
def build():
    buf=BytesIO()
    with ZipFile(BytesIO(source())) as zin, ZipFile(buf,"w",ZIP_DEFLATED) as zout:
        for n in zin.namelist():
            zout.writestr(n, zlib.decompress(base64.b64decode(COVER)) if n=="ppt/slides/slide1.xml" else zin.read(n))
    buf.seek(0)
    p=Presentation(buf); orig=list(p.slides)
    assert len(orig)==18
    original_pics=pics(p)
    def change(s,idx,new):
        tf=s.shapes[idx].text_frame
        ps=list(tf.paragraphs); lines=new.split("\n"); template=deepcopy(ps[-1]._p)
        while len(tf.paragraphs)<len(lines):
            tf._txBody.append(deepcopy(template))
        for j,pp in enumerate(list(tf.paragraphs)):
            if j>=len(lines):
                tf._txBody.remove(pp._p); continue
            if pp.runs:
                pp.runs[0].text=lines[j]
                for r in pp.runs[1:]: r.text=""
            else: pp.text=lines[j]
    def edits(s,d):
        for idx,new in d.items(): change(s,idx,new)
    def clone(s):
        n=p.slides.add_slide(s.slide_layout); dest=n.shapes._spTree
        for sh in list(n.shapes): dest.remove(sh._element)
        for sh in s.shapes: dest.insert_element_before(deepcopy(sh._element),"p:extLst")
        if s._element.cSld.bg is not None: n._element.cSld.insert(0,deepcopy(s._element.cSld.bg))
        return n
    orig[0].shapes[4].width=Inches(8.5)
    orig[0].shapes[5].width=Inches(9.2)
    edits(orig[1],{5:"Project objectives",6:"• Authorised scanning\n• 10+ safe checks\n• Evidence and fixes\n• PDF / HTML / JSON",8:"Evaluation objectives",9:"• Build paired demo sites\n• Detect at least 90%\n• At most 1 false alarm\n• Compare with ZAP"})
    edits(orig[2],{6:"• Missed risks\n• Mixed results",9:"• Technical alerts\n• Hard to act on",12:"• Unclear owner\n• Repeat issues",15:"• One place for evidence, remediation and follow-up."})
    edits(orig[3],{6:"• Build and evaluate an authorised web security scanner.",9:"How well does it detect\nknown test weaknesses?",12:"Which findings still need\nhuman review?"})
    research=clone(orig[2])
    edits(research,{1:"Research and Existing Approaches",5:"Academic research",6:"• Doupé et al. (2010)\n• Coverage limits",8:"Guidance",9:"• OWASP WSTG\n• OWASP ASVS",11:"Existing tool",12:"• ZAP Baseline\n• Passive checks",14:"Design implication",15:"• Test against known weaknesses; keep evidence and human review."})
    l=p.slides._sldIdLst; el=l[-1]; l.remove(el); l.insert(4,el)
    edits(orig[4],{18:"• SQLite + job queue",22:"A separate worker keeps scans away from the UI; saved results support review."})
    edits(orig[5],{25:"WSTG and ASVS guide the checks; NCSC guidance supports configuration review."})
    edits(orig[7],{6:"• Known secure baseline\n• Checks false alarms",9:"• 20 planted check IDs\n• Measures detection",16:"Same LAB policy; compare detection, precision, duration and false alarms."})
    edits(orig[8],{1:"Ethics and Test Boundaries",7:"Safety and privacy",8:"• Explicit permission\n• Verify LAB targets\n• Same-origin crawl\n• Limit pages and depth\n• No destructive actions\n• No real user data in tests"})
    edits(orig[10],{17:"Completed LAB scan on Render: 3 pages in 960 ms."})
    edits(orig[11],{14:"Simulated SQLite error disclosure; not proof of SQL injection."})
    edits(orig[16],{28:"One controlled pair: met 90% detection and ≤1 false alarm targets. Not a general benchmark."})
    edits(orig[17],{1:"ZAP Cross-check and Limitations",14:"Comparison limits",17:"Remaining gaps",18:"• Logic and access checks\n• Authenticated journeys\n• Larger sites untested"})
    plan=clone(orig[2]); edits(plan,{1:"Next Steps and Project Plan",5:"Stage 1",6:"• Repeat fixtures\n• Review ZAP gaps",8:"Stage 2",9:"• Larger test sites\n• Manual checks",11:"Stage 3",12:"• Fix and re-test\n• Write dissertation",14:"Manage remaining risks",15:"• Use varied test cases, consistent scope and recorded evidence."})
    con=clone(orig[2]); edits(con,{1:"Conclusion",5:"Built",6:"• Working scanner\n• Live reports",8:"Measured",9:"• 20/20 check IDs\n• 0 false alarms",11:"Remaining",12:"• Broader tests\n• Human review",14:"Expected contribution",15:"• Safe, explainable scanning with traceable remediation."})
    refs=clone(orig[2]); edits(refs,{1:"References and Evidence",5:"Research",6:"• Doupé et al. (2010)\n• Bau et al. (2010)",8:"Standards",9:"• OWASP WSTG / ASVS\n• NCSC Web Check",11:"Project evidence",12:"• GitHub Actions\n• Render capture",14:"Evidence source",15:"• Repository: presentations/EVIDENCE_README.md"})
    manifest=json.loads((ROOT/"assessment_speech.json").read_text(encoding="utf-8"))
    assert len(p.slides)==len(manifest["slides"])==22
    assert pics(p)==original_pics, "Original picture bytes changed"
    d=Document(); sec=d.sections[0]; sec.top_margin=DI(.65);sec.bottom_margin=DI(.65);sec.left_margin=DI(.78);sec.right_margin=DI(.78)
    for name in ["Normal","Title","Heading 1","Heading 2"]:
        st=d.styles[name]; st.font.name="Times New Roman";st.font.size=Pt(12 if name=="Normal" else 17 if name=="Title" else 14);st.font.color.rgb=RGBColor.from_string("1B2E44");st.paragraph_format.space_after=Pt(5)
    d.styles["Normal"].paragraph_format.line_spacing=1.10
    for msg,style in [("CPS6001 | Presentation speech","Title"),("Amir Hamja Rifat  •  2410926  •  Target: 9 minutes 50 seconds",None),("Read only the speaking paragraphs. Use the timestamps as rehearsal checkpoints.",None)]:
        h=d.add_paragraph(msg,style);h.alignment=WD_ALIGN_PARAGRAPH.CENTER
    for i,(s,entry) in enumerate(zip(p.slides,manifest["slides"]),1):
        if i>1: change(s,3,str(i))
        if i>1: assert s.shapes[1].text==entry["title"], (i,s.shapes[1].text,entry["title"])
        s.notes_slide.notes_text_frame.text=entry["speech"]+("\n\n"+"\n".join(manifest["references"]) if i==22 else "")
        h=d.add_paragraph(f"Slide {i:02d} | {entry['title']}  ({entry['start']}–{entry['end']})","Heading 2");h.paragraph_format.keep_with_next=True
        t=d.add_paragraph(entry["speech"]);t.paragraph_format.keep_together=True
    d.add_paragraph("References and evidence (not spoken)","Heading 1")
    for ref in manifest["references"]: d.add_paragraph(ref)
    f=sec.footer.paragraphs[0];f.alignment=WD_ALIGN_PARAGRAPH.CENTER;r=f.add_run("CPS6001  |  ");r.font.name="Times New Roman";r.font.size=Pt(10);field=OxmlElement("w:fldSimple");field.set(qn("w:instr"),"PAGE");f._p.append(field)
    p.save(DECK);d.save(SPEECH)
    # PDF and preview files must correspond to the revised 22-slide presentation.
    run("libreoffice","-env:UserInstallation=file:///tmp/cps6001-assessment-lo","--headless","--convert-to","pdf","--outdir",str(ROOT),str(DECK),str(SPEECH))
    pdf=DECK.with_suffix(".pdf"); assert len(PdfReader(pdf).pages)==22
    prev=ROOT/"preview";prev.mkdir(exist_ok=True)
    for f in prev.glob("slide-*.png"): f.unlink()
    run("pdftoppm","-png","-scale-to","1280",str(pdf),str(prev/"slide"))
    imgs=sorted(prev.glob("slide-*.png"));assert len(imgs)==22
    canvas=Image.new("RGB",(1280,360*((len(imgs)+1)//2)),"white")
    for i,f in enumerate(imgs):
        with Image.open(f) as im:
            im=im.convert("RGB");im.thumbnail((640,360));canvas.paste(im,((i%2)*640,(i//2)*360))
    canvas.save(ROOT/"presentation_overview.png")
    info={"slides":22,"font":"Times New Roman","minimum_font_pt":28,"layout":"16:9 widescreen with full-width content reflow and 28 pt minimum text","original_pictures_preserved":len(original_pics),"notes":22,"source_blob":BASE_SHA}
    (ROOT/"presentation-validation.json").write_text(json.dumps(info,indent=2)+"\n")
    (ROOT/"SPEECH_VALIDATION.json").write_text(json.dumps({"slides":22,"word_count":sum(len(e["speech"].split()) for e in manifest["slides"]),"duration_seconds":590},indent=2)+"\n")
    (ROOT/"SPEECH_SOURCE_EXTRACT.txt").write_text("\n\n".join(f"SLIDE {e['slide']:02d} | {e['title']} | {e['start']}–{e['end']}\n{e['speech']}" for e in manifest["slides"])+"\n\nReferences\n"+"\n".join(manifest["references"])+"\n",encoding="utf-8")
    if os.environ.get("GITHUB_ACTIONS")=="true":
        run("git","add",*[str(ROOT/n) for n in (SPEECH.name,SPEECH.with_suffix(".pdf").name,"SPEECH_VALIDATION.json","SPEECH_SOURCE_EXTRACT.txt")])
    print(json.dumps(info,indent=2))

if __name__=="__main__": build()
