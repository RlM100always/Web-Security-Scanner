from pathlib import Path
from PIL import Image
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR, MSO_AUTO_SIZE
from pptx.dml.color import RGBColor
import json, argparse, shutil, subprocess

W, H = 10.0, 7.5
FONT = 'Times New Roman'
BG = RGBColor(246, 248, 251)
NAVY = RGBColor(22, 43, 68)
BLUE = RGBColor(39, 91, 145)
TEAL = RGBColor(25, 119, 119)
PURPLE = RGBColor(101, 83, 157)
GREEN = RGBColor(54, 126, 91)
AMBER = RGBColor(190, 120, 42)
RED = RGBColor(171, 72, 78)
WHITE = RGBColor(255, 255, 255)
TEXT = RGBColor(27, 46, 68)
MUTED = RGBColor(78, 98, 119)
PALE_BLUE = RGBColor(229, 238, 248)
PALE_GREEN = RGBColor(230, 242, 234)
PALE_PURPLE = RGBColor(238, 234, 248)
PALE_AMBER = RGBColor(249, 240, 223)
PALE_RED = RGBColor(249, 233, 234)

def add_shape(slide, kind, x, y, w, h, fill):
    s = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid(); s.fill.fore_color.rgb = fill
    s.line.fill.background()
    return s

def add_text(slide, x, y, w, h, text, size=24, color=TEXT, bold=False,
             align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP, margin=0.05):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear(); tf.word_wrap = True; tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.vertical_anchor = valign
    tf.margin_left = Inches(margin); tf.margin_right = Inches(margin)
    tf.margin_top = Inches(margin); tf.margin_bottom = Inches(margin)
    for i, line in enumerate(str(text).split('\n')):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align; p.space_after = Pt(5)
        r = p.add_run(); r.text = line
        r.font.name = FONT; r.font.size = Pt(size); r.font.bold = bold; r.font.color.rgb = color
    return box

def add_bullets(slide, x, y, w, h, items, size=24, color=TEXT, gap=7):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame; tf.clear(); tf.word_wrap = True; tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.margin_left = Inches(0.04); tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02); tf.margin_bottom = Inches(0.02)
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.LEFT; p.space_after = Pt(gap)
        r = p.add_run(); r.text = '• ' + item
        r.font.name = FONT; r.font.size = Pt(size); r.font.color.rgb = color
    return box

def add_card(slide, x, y, w, h, title, bullets=None, fill=PALE_BLUE,
             title_size=25, body_size=24, title_color=TEXT, body_color=TEXT,
             center=False):
    add_shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill)
    al = PP_ALIGN.CENTER if center else PP_ALIGN.LEFT
    add_text(slide, x+0.16, y+0.12, w-0.32, 0.48, title, title_size, title_color, True, al)
    if bullets:
        add_bullets(slide, x+0.16, y+0.72, w-0.32, h-0.84, bullets, body_size, body_color, 7)

def add_header(slide, title, number, fill=TEAL):
    add_shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, 0.42, 0.28, 8.35, 0.72, fill)
    add_text(slide, 0.66, 0.35, 7.75, 0.55, title, 28, WHITE, True, valign=MSO_ANCHOR.MIDDLE)
    add_shape(slide, MSO_SHAPE.OVAL, 8.94, 0.30, 0.62, 0.62, NAVY)
    add_text(slide, 8.94, 0.35, 0.62, 0.50, str(number), 24, WHITE, True,
             PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE, 0.0)

def new_slide(prs, title, number, fill=TEAL):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.background.fill.solid(); s.background.fill.fore_color.rgb = BG
    add_header(s, title, number, fill)
    return s

def add_chevrons(slide, labels, x, y, total_w, h, fills=None, size=24):
    fills = fills or [BLUE, TEAL, PURPLE, GREEN, AMBER, RED]
    each = total_w / len(labels)
    for i, label in enumerate(labels):
        add_shape(slide, MSO_SHAPE.CHEVRON, x+i*each, y, each-0.04, h, fills[i % len(fills)])
        add_text(slide, x+i*each+0.06, y+0.08, each-0.16, h-0.14, label, size, WHITE, True,
                 PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE, 0.01)

def add_metric_tile(slide, x, y, w, h, value, label, fill):
    add_shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill)
    add_text(slide, x+0.08, y+0.12, w-0.16, 0.48, value, 28, NAVY, True, PP_ALIGN.CENTER)
    add_text(slide, x+0.08, y+0.62, w-0.16, h-0.68, label, 24, TEXT, True, PP_ALIGN.CENTER)

def add_fullwidth_evidence(prs, title, number, screenshot, crop_box, fill, image_h, note=None, metrics=None):
    s = new_slide(prs, title, number, fill)
    im = Image.open(screenshot).convert('RGB').crop(crop_box)
    target_ratio = 8.9/image_h
    ratio = im.width/im.height
    if ratio > target_ratio:
        nw=int(im.height*target_ratio); left=(im.width-nw)//2; im=im.crop((left,0,left+nw,im.height))
    elif ratio < target_ratio:
        nh=int(im.width/target_ratio); top=(im.height-nh)//2; im=im.crop((0,top,im.width,top+nh))
    cropped=Path(screenshot).parent/(Path(screenshot).stem+'-full.jpg')
    im.save(cropped,quality=96)
    y=1.34
    add_shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.48, y-0.08, 9.04, image_h+0.16, WHITE)
    s.shapes.add_picture(str(cropped), Inches(0.55), Inches(y), width=Inches(8.9), height=Inches(image_h))
    if metrics:
        n=len(metrics); gap=0.18; w=(8.9-(n-1)*gap)/n; card_y=y+image_h+0.28; card_h=1.18
        for i,(value,label,colour) in enumerate(metrics):
            add_metric_tile(s,0.55+i*(w+gap),card_y,w,card_h,value,label,colour)
    if note:
        note_y=6.48 if not metrics else 6.55
        add_text(s,0.60,note_y,8.8,0.38,note,24,MUTED,False,PP_ALIGN.CENTER)
    return s

def convert_logos(evidence_dir, output_dir):
    import cairosvg
    src = Path(evidence_dir) / 'logos'
    out = Path(output_dir) / 'logo_png'
    out.mkdir(parents=True, exist_ok=True)
    colors = {
        'python':'#3776AB', 'flask':'#263238', 'react':'#149ECA',
        'sqlite':'#2675A8', 'render':'#167B63', 'githubactions':'#2088FF', 'owasp':'#E66A24'
    }
    result = {}
    for name, colour in colors.items():
        f = src / f'{name}.svg'
        if not f.exists(): continue
        svg = f.read_text(encoding='utf-8').replace('<svg ', f'<svg fill="{colour}" ', 1)
        png = out / f'{name}.png'
        cairosvg.svg2png(bytestring=svg.encode(), write_to=str(png), output_width=240, output_height=240)
        result[name] = png
    return result

def add_logo_card(slide, x, y, w, h, label, logo, fill):
    add_shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill)
    if logo and Path(logo).exists():
        slide.shapes.add_picture(str(logo), Inches(x+w/2-0.48), Inches(y+0.18),
                                 width=Inches(0.96), height=Inches(0.96))
    add_text(slide, x+0.08, y+1.20, w-0.16, 0.68, label, 24, TEXT, True, PP_ALIGN.CENTER)

def main():
    ap = argparse.ArgumentParser(
        description="Legacy builder for the internal built-in demo-fixture draft only."
    )
    ap.add_argument('--evidence-dir', required=True)
    ap.add_argument('--out-dir', required=True)
    ap.add_argument(
        '--allow-demo-fixture-draft',
        action='store_true',
        help='Explicitly allow a legacy deck built from internal demo fixtures. Never use as real-site evidence.',
    )
    args = ap.parse_args()
    if not args.allow_demo_fixture_draft:
        raise SystemExit(
            "This legacy builder uses built-in demo-fixture screenshots and hard-coded fixture metrics. "
            "It is disabled for final thesis evidence. Use the authorised real-site workflow and a "
            "real-evidence presentation builder instead."
        )
    evdir = Path(args.evidence_dir).resolve()
    outdir = Path(args.out_dir).resolve(); outdir.mkdir(parents=True, exist_ok=True)
    evidence = json.loads((evdir/'live-ui-evidence.json').read_text())
    evaluation = json.loads((evdir/'demo-evaluation.json').read_text())
    zap = json.loads((evdir/'zap-comparison.json').read_text())
    scans = evaluation.get('scans', {})
    secure, insecure = scans.get('secure', {}), scans.get('insecure', {})
    logos = convert_logos(evdir, outdir/'.build_assets')
    shots = evdir

    prs = Presentation()
    prs.slide_width = Inches(W); prs.slide_height = Inches(H)
    blank = prs.slide_layouts[6]

    s = prs.slides.add_slide(blank); s.background.fill.solid(); s.background.fill.fore_color.rgb = BG
    add_shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, 0.45, 0.48, 9.1, 1.05, NAVY)
    add_text(s, 0.78, 0.70, 8.40, 0.55, 'CPS6001  •  THESIS PROGRESS', 24, WHITE, True, PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE)
    add_shape(s, MSO_SHAPE.HEXAGON, 0.78, 2.05, 1.05, 1.10, TEAL)
    add_text(s, 0.88, 2.30, 0.85, 0.55, 'SS', 26, WHITE, True, PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE)
    add_text(s, 2.12, 1.95, 7.2, 0.62, 'SentinelScope', 34, NAVY, True)
    add_text(s, 2.14, 2.56, 7.1, 0.62, 'Web Security Scanner', 30, NAVY, True)
    add_text(s, 2.14, 3.22, 7.1, 0.48, 'CPS6001 Thesis Progress Presentation', 24, MUTED, True)
    add_card(s, 0.62, 4.25, 2.75, 1.55, 'Safe testing', ['Authorised targets'], PALE_GREEN, 25, 24)
    add_card(s, 3.62, 4.25, 2.75, 1.55, 'Real evidence', ['Live Render scan'], PALE_BLUE, 25, 24)
    add_card(s, 6.62, 4.25, 2.75, 1.55, 'Clear reports', ['PDF and JSON'], PALE_PURPLE, 25, 24)
    add_text(s, 0.72, 6.55, 8.7, 0.42, 'Live Render and GitHub Actions evidence • 6 December 2026', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'Project Overview', 2, TEAL)
    add_card(s, 0.62, 1.45, 4.15, 3.65, 'What it does', [
        'Scans approved sites', 'Checks common risks', 'Saves proof', 'Builds reports'
    ], PALE_BLUE)
    add_card(s, 5.20, 1.45, 4.15, 3.65, 'What it records', [
        'Pages and assets', 'Risk level and proof', 'Fix tips', 'Issue history'
    ], PALE_GREEN)
    add_chevrons(s, ['Choose target', 'Run scan', 'Review issues', 'Export report'], 0.62, 5.65, 8.75, 0.88, [BLUE, TEAL, PURPLE, GREEN])

    s = new_slide(prs, 'Problem and Need', 3, BLUE)
    add_card(s, 0.55, 1.65, 2.78, 2.55, 'Many checks', ['Many tools', 'Mixed results'], PALE_RED)
    add_card(s, 3.62, 1.65, 2.78, 2.55, 'Hard to read', ['Raw results', 'Hard to read'], PALE_AMBER)
    add_card(s, 6.69, 1.65, 2.78, 2.55, 'Weak follow-up', ['No clear owner', 'No follow-up'], PALE_PURPLE)
    add_card(s, 1.05, 4.75, 7.90, 1.30, 'Project response', ['One place for scans, proof and issue follow-up.'], PALE_BLUE, 25, 24)

    s = new_slide(prs, 'Aim and Research Questions', 4, PURPLE)
    add_card(s, 0.75, 1.45, 8.55, 1.35, 'Aim', ['Build and test a simple web security scanner.'], PALE_GREEN)
    add_card(s, 0.75, 3.20, 4.05, 2.55, 'Question 1', ['How well does it find', 'known test weaknesses?'], PALE_BLUE)
    add_card(s, 5.15, 3.20, 4.05, 2.55, 'Question 2', ['Which checks can run', 'without human review?'], PALE_PURPLE)

    s = new_slide(prs, 'How the System Works', 5, TEAL)
    add_chevrons(s, ['UI', 'API', 'Scope', 'Crawl', 'Checks', 'Results'], 0.42, 1.65, 9.15, 1.15, [BLUE, TEAL, PURPLE, GREEN, AMBER, RED], 22)
    add_card(s, 0.82, 3.55, 3.75, 1.55, 'Data storage', ['SQLite'], PALE_BLUE, center=True)
    add_card(s, 5.40, 3.55, 3.75, 1.55, 'Report output', ['PDF • HTML • JSON'], PALE_GREEN, center=True)
    add_text(s, 0.82, 5.65, 8.35, 0.60, 'The worker runs the checks and saves the results for later review.', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'Tools Used to Build It', 6, PURPLE)
    tech = [('python','Python',PALE_BLUE),('flask','Flask',PALE_GREEN),('react','React',PALE_PURPLE),
            ('sqlite','SQLite',PALE_AMBER),('render','Render',PALE_GREEN),('githubactions','GitHub\nActions',PALE_BLUE)]
    for i,(key,label,fill) in enumerate(tech):
        x = 0.48 + i*1.52
        add_logo_card(s, x, 2.00, 1.38, 2.05, label, logos.get(key), fill)
    add_logo_card(s, 4.30, 4.45, 1.40, 1.95, 'OWASP refs', logos.get('owasp'), PALE_AMBER)
    add_text(s, 5.95, 4.70, 3.25, 1.35, 'WSTG and ASVS links explain checks. They do not mean certification.', 24, MUTED, False)
    add_text(s, 0.62, 6.65, 8.8, 0.38, 'Technology marks: Simple Icons • CC0 1.0 • trademarks belong to their owners', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'What the Scanner Checks', 7, TEAL)
    items = [('TLS', BLUE), ('Headers', TEAL), ('Cookies', PURPLE), ('Forms', GREEN), ('CORS', AMBER), ('Info leaks', RED)]
    positions = [(1.00,1.60),(4.10,1.60),(7.20,1.60),(1.00,4.00),(4.10,4.00),(7.20,4.00)]
    for (label,fill),(x,y) in zip(items,positions):
        add_shape(s, MSO_SHAPE.OVAL, x, y, 1.72, 1.72, fill)
        add_text(s, x+0.08, y+0.54, 1.56, 0.58, label, 24, WHITE, True, PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE)
    add_text(s, 0.85, 6.25, 8.25, 0.50, 'Each result can show severity, evidence and a suggested fix.', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'Test Design', 8, BLUE)
    add_card(s, 0.62, 1.45, 4.10, 2.60, 'Secure demo site', ['Expected to stay clean', 'Checks false alarms'], PALE_GREEN)
    add_card(s, 5.20, 1.45, 4.10, 2.60, 'Insecure demo site', ['Has 20 planted checks', 'Checks true detection'], PALE_RED)
    add_chevrons(s, ['Same scan', 'Same profile', 'Compare'], 1.05, 4.65, 7.95, 0.92, [BLUE, TEAL, PURPLE])
    add_text(s, 0.85, 6.10, 8.30, 0.55, 'Both are built-in test pages. No real user data or live third-party site is used.', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'Safety and Test Boundaries', 9, GREEN)
    add_shape(s, MSO_SHAPE.HEXAGON, 0.82, 1.78, 2.65, 3.30, PALE_GREEN)
    add_text(s, 1.12, 2.70, 2.05, 1.10, 'SAFE\nSCANS', 30, GREEN, True, PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE)
    add_card(s, 3.90, 1.48, 5.45, 4.85, 'Safety rules', [
        'Permission first', 'Verify the target', 'Same-origin crawl',
        'Limit pages and depth', 'No destructive actions', 'Lab checks on demo sites'
    ], PALE_BLUE)

    s = new_slide(prs, 'Issue Workflow', 10, PURPLE)
    add_chevrons(s, ['Detect', 'Save', 'Assign', 'Fix', 'Re-scan'], 0.52, 2.05, 8.95, 1.05, [BLUE, TEAL, PURPLE, GREEN, AMBER])
    add_card(s, 0.95, 4.10, 8.10, 1.45, 'Why it matters', ['Proof and status stay after the scan ends.'], PALE_BLUE)

    add_fullwidth_evidence(prs, 'Live Render: Completed Scan', 11, shots/'01-live-scan-summary.png',
        (236, 485, 1510, 980), BLUE, 3.20,
        'A real scan was queued, completed and stored in the Render workspace.',
        [('DONE','Status',PALE_GREEN),('LAB','Profile',PALE_BLUE),('3','Pages',PALE_PURPLE),('3','Assets',PALE_AMBER)])

    add_fullwidth_evidence(prs, 'Live Render: Finding Evidence', 12, shots/'02-live-finding-evidence.png',
        (236, 65, 1480, 420), TEAL, 2.65,
        'Standards links: OWASP WSTG-INPV-05 • ASVS V5',
        [('HIGH','Severity',PALE_RED),('SQLite','Evidence',PALE_BLUE),('SQL FIX','Remediation',PALE_GREEN)])

    add_fullwidth_evidence(prs, 'Live Render: Issue Inbox', 13, shots/'03-live-issue-inbox.png',
        (236, 65, 1510, 765), PURPLE, 4.80,
        '44 active issues • severity • status • owner • due date')

    add_fullwidth_evidence(prs, 'Live Render: Asset Inventory', 14, shots/'04-live-asset-inventory.png',
        (236, 65, 1510, 550), GREEN, 3.35,
        '3 HTML assets • HTTP 200 • depth 0–1 • response time recorded',
        [('3','Assets found',PALE_GREEN),('3','HTML pages',PALE_BLUE),('200','HTTP status',PALE_PURPLE)])

    add_fullwidth_evidence(prs, 'Live Render: Exposure Map', 15, shots/'05-live-exposure-map.png',
        (236, 65, 1510, 465), AMBER, 2.80,
        'The view connects the project, target, assets and active issues.',
        [('44','Active issues',PALE_RED),('1','Target',PALE_BLUE),('3','Assets',PALE_GREEN)])

    add_fullwidth_evidence(prs, 'Live Render: Report Centre', 16, shots/'06-live-report-centre.png',
        (236, 65, 1510, 760), TEAL, 4.80,
        '1 completed report • PDF + JSON • PDF 40 KB • SHA-256 recorded')

    s = new_slide(prs, 'Controlled Evaluation Results', 17, BLUE)
    metrics = [
        ('20 / 20','Found',PALE_GREEN),
        (str(evaluation.get('false_negatives',0)),'Missed',PALE_BLUE),
        (str(evaluation.get('false_positives',0)),'False alarms',PALE_RED),
        (f"{evaluation.get('detection_rate_percent',0):.0f}%",'Detection',PALE_PURPLE),
    ]
    for i,(value,label,fill) in enumerate(metrics):
        x=0.48+i*2.30
        add_shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.48, 2.12, 1.52, fill)
        add_text(s, x+0.08, 1.66, 1.96, 0.52, value, 30, NAVY, True, PP_ALIGN.CENTER)
        add_text(s, x+0.08, 2.27, 1.96, 0.52, label, 24, TEXT, True, PP_ALIGN.CENTER)
    extra = [
        ('100%','Precision',PALE_GREEN),
        (f"{insecure.get('duration_ms',0)/1000:.2f}s",'Insecure',PALE_RED),
        (f"{secure.get('duration_ms',0)/1000:.2f}s",'Secure',PALE_BLUE),
        ('3','Pages / site',PALE_AMBER),
    ]
    for i,(value,label,fill) in enumerate(extra):
        x=0.48+i*2.30
        add_shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 3.55, 2.12, 1.52, fill)
        add_text(s, x+0.08, 3.73, 1.96, 0.52, value, 30, NAVY, True, PP_ALIGN.CENTER)
        add_text(s, x+0.08, 4.34, 1.96, 0.52, label, 24, TEXT, True, PP_ALIGN.CENTER)
    add_text(s, 0.65, 5.65, 8.75, 0.92, 'One controlled pair of built-in demos. Results may differ on larger websites.', 24, MUTED, False, PP_ALIGN.CENTER)

    s = new_slide(prs, 'ZAP Cross-check and Next Steps', 18, PURPLE)
    iz = zap.get('insecure',{}).get('summary',{})
    cross = [
        (str(iz.get('matched_alerts',0)),'Mapped overlaps',PALE_GREEN),
        (str(iz.get('scanner_only_checks',0)),'Scanner-only',PALE_BLUE),
        (str(iz.get('zap_only_alerts',0)),'ZAP-only',PALE_AMBER),
    ]
    for i,(value,label,fill) in enumerate(cross):
        x=0.62+i*3.05
        add_shape(s, MSO_SHAPE.ROUNDED_RECTANGLE, x, 1.42, 2.78, 1.38, fill)
        add_text(s, x+0.10, 1.60, 2.58, 0.48, value, 30, NAVY, True, PP_ALIGN.CENTER)
        add_text(s, x+0.10, 2.12, 2.58, 0.48, label, 24, TEXT, True, PP_ALIGN.CENTER)
    add_card(s, 0.62, 3.10, 4.10, 2.45, 'What this means', [
        'Passive only', 'Approximate mapping', 'Different checks'
    ], PALE_PURPLE, 24, 24)
    add_card(s, 5.20, 3.10, 4.10, 2.45, 'Next steps', [
        'Repeat tests', 'Larger sites', 'Manual logic review'
    ], PALE_GREEN, 24, 24)
    add_text(s, 0.72, 6.18, 8.70, 0.48, 'A working prototype is ready. The research evaluation continues.', 24, NAVY, True, PP_ALIGN.CENTER)

    for slide in prs.slides:
        for shape in slide.shapes:
            if getattr(shape, 'has_text_frame', False):
                for p in shape.text_frame.paragraphs:
                    for run in p.runs:
                        run.font.name = FONT
                        if run.font.size is None or run.font.size.pt < 24:
                            run.font.size = Pt(24)
                        if run.font.color.rgb is None:
                            run.font.color.rgb = TEXT

    pptx_path = outdir/'CPS6001_Thesis_Progress_Presentation.pptx'
    prs.save(pptx_path)
    pdf_dir = outdir/'_pdf_tmp'; pdf_dir.mkdir(exist_ok=True)
    subprocess.run(['libreoffice','--headless','--convert-to','pdf','--outdir',str(pdf_dir),str(pptx_path)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    generated_pdf = pdf_dir/(pptx_path.stem+'.pdf')
    pdf_path = outdir/'CPS6001_Thesis_Progress_Presentation.pdf'
    shutil.copy2(generated_pdf,pdf_path)
    shutil.rmtree(pdf_dir, ignore_errors=True)
    shutil.rmtree(outdir/'.build_assets', ignore_errors=True)

    check = Presentation(pptx_path)
    report={'slides':len(check.slides),'width_in':check.slide_width/914400,'height_in':check.slide_height/914400,
            'font':FONT,'minimum_font_pt':24,'text_runs':0,'picture_shapes':0}
    if len(check.slides)!=18: raise RuntimeError(f"Expected 18 slides, got {len(check.slides)}")
    for i,slide in enumerate(check.slides,1):
        for shape in slide.shapes:
            if getattr(shape,'has_text_frame',False):
                for p in shape.text_frame.paragraphs:
                    for run in p.runs:
                        if not run.text.strip(): continue
                        report['text_runs']+=1
                        if run.font.name != FONT: raise RuntimeError(f"Slide {i}: font mismatch {run.font.name}")
                        if run.font.size is None or run.font.size.pt < 24: raise RuntimeError(f"Slide {i}: font below 24 pt")
            if shape.shape_type==13: report['picture_shapes']+=1
    (outdir/'presentation-validation.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2))
    print(pptx_path); print(pdf_path)

if __name__=='__main__':
    main()
