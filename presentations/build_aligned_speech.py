from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import re
import subprocess

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.section import WD_SECTION
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
DOCX = ROOT / "CPS6001_Thesis_Progress_Speech.docx"
PDF = ROOT / "CPS6001_Thesis_Progress_Speech.pdf"

NAVY = RGBColor(25, 49, 77)
TEAL = RGBColor(25, 119, 124)
GREY = RGBColor(93, 108, 124)
FONT = "Times New Roman"

SLIDES = [
    {
        "title": "SentinelScope: Web Security Scanner",
        "time": "0:00–0:35",
        "script": (
            "Good morning. Today I am presenting the progress of my CPS6001 thesis project, "
            "SentinelScope, a web security scanner. This project focuses on three things shown "
            "on this slide: safe testing of authorised targets, evidence from a scan running on "
            "Render, and clear reports in PDF and JSON formats. I will explain the problem the "
            "project addresses, how the system works, what the live application has produced, "
            "and what still needs to be evaluated."
        ),
        "cue": "Introduce the project; do not begin with implementation details yet."
    },
    {
        "title": "Project Overview",
        "time": "0:35–1:10",
        "script": (
            "SentinelScope brings the main steps of a web security check into one workflow. "
            "A user selects an approved website, runs a scan, reviews the issues and exports a "
            "report. During the scan, the system checks for selected common risks and records "
            "the pages and assets it discovers. For each finding, it can retain a risk level, "
            "supporting evidence and a suggested fix. The issue history also helps a user see "
            "what has been found and what still needs attention."
        ),
        "cue": "Follow the four arrows from choosing a target to exporting a report."
    },
    {
        "title": "Problem and Need",
        "time": "1:10–1:45",
        "script": (
            "The problem this project addresses has three parts. First, security checks can be "
            "spread across different tools, and their results may not be consistent. Second, "
            "raw technical output can be difficult to understand and act on. Third, a finding "
            "may not have a clear owner or a follow-up process. SentinelScope responds by "
            "bringing scan results, evidence and issue follow-up into one place. The aim is to "
            "make findings easier to review and track after the scan has finished."
        ),
        "cue": "Move from the three problems to the single project response at the bottom."
    },
    {
        "title": "Aim and Research Questions",
        "time": "1:45–2:20",
        "script": (
            "The aim is to build and test a simple web security scanner. The first research "
            "question asks how well the scanner can identify known weaknesses in a controlled "
            "test environment. The second asks which checks can run automatically without "
            "human review. These questions are related, but they are not the same. Finding a "
            "technical signal is one task; deciding what that signal means in a real application "
            "can require a person. The evaluation therefore needs to measure detection while "
            "also recognising the limits of automation."
        ),
        "cue": "Pause briefly between the two research questions."
    },
    {
        "title": "How the System Works",
        "time": "2:20–3:00",
        "script": (
            "The workflow starts in the user interface. The interface sends a request to the "
            "API, where the target and scan scope are handled. The crawler then visits pages "
            "within the allowed scope, and the scanner runs its selected checks. The results "
            "are saved so they can be reviewed later. SQLite is used for data storage, while "
            "the reporting layer can produce PDF, HTML and JSON output. The worker carries out "
            "the checks and stores the results; this separates the scan process from the user's "
            "browser session."
        ),
        "cue": "Trace the process from UI through Results, then point to storage and report output."
    },
    {
        "title": "Tools Used to Build It",
        "time": "3:00–3:35",
        "script": (
            "The implementation uses Python, Flask, React and SQLite. Python is used for the "
            "scanner logic, Flask provides the application API, React provides the user "
            "interface, and SQLite stores application data. The live application is hosted on "
            "Render, while GitHub Actions supports automated repository workflows. The project "
            "also refers to the OWASP Web Security Testing Guide and Application Security "
            "Verification Standard when describing its checks. These references help explain "
            "the basis of the checks; they do not mean that the scanner or a tested website is "
            "certified by OWASP."
        ),
        "cue": "Name the tools clearly; keep the OWASP certification distinction explicit."
    },
    {
        "title": "What the Scanner Checks",
        "time": "3:35–4:10",
        "script": (
            "The current scanner covers several categories: TLS, security headers, cookies, "
            "forms, cross-origin resource sharing, or CORS, and information leaks. These checks "
            "look for selected configuration and response-level signals. A result is intended "
            "to be more useful than a simple alert: it can include a severity level, the "
            "evidence that triggered the check and a suggested fix. The categories shown here "
            "describe the current scope. They should not be read as a claim that every possible "
            "web vulnerability can be detected."
        ),
        "cue": "Read the six categories across the two rows."
    },
    {
        "title": "Test Design",
        "time": "4:10–4:50",
        "script": (
            "To evaluate the scanner in a repeatable way, I use two built-in demonstration "
            "sites. The secure demo is expected to remain clean, so it helps identify false "
            "alarms. The intentionally insecure demo contains twenty planted checks, so it "
            "allows me to see whether the scanner finds known test weaknesses. Both sites are "
            "tested with the same scan and the same profile before the results are compared. "
            "This is a controlled test using project fixtures. It does not involve real user "
            "data or scanning a live third-party website."
        ),
        "cue": "Emphasise that the two targets are built-in test pages, not public websites."
    },
    {
        "title": "Safety and Test Boundaries",
        "time": "4:50–5:25",
        "script": (
            "Safety is part of the test design. A scan should only begin when permission has "
            "been given and the target has been checked. The crawler stays on the same origin, "
            "and the number of pages and crawl depth are limited. The scanner avoids destructive "
            "actions. More sensitive laboratory checks are restricted to the built-in demo "
            "sites. These boundaries reduce the risk of affecting systems or data outside the "
            "approved test. They also make the evaluation easier to repeat under the same "
            "conditions."
        ),
        "cue": "Keep the focus on permission, scope limits and non-destructive testing."
    },
    {
        "title": "Issue Workflow",
        "time": "5:25–6:00",
        "script": (
            "When the scanner detects a finding, the system can save it as an issue. The issue "
            "can then be assigned, fixed and checked again through a new scan. This matters "
            "because the work does not end when the scan finishes. Evidence and status remain "
            "available for later review, so a user can follow the issue from detection through "
            "to remediation and re-testing. The workflow gives each finding a place in an "
            "ongoing process rather than leaving it as a temporary alert."
        ),
        "cue": "Follow the five stages: Detect, Save, Assign, Fix and Re-scan."
    },
    {
        "title": "Live Render: Completed Scan",
        "time": "6:00–6:35",
        "script": (
            "This slide shows a scan recorded in the deployed Render workspace. The scan list "
            "shows one scan in total, with one completed, none active and none failed. The "
            "captured run used the LAB profile. It covered three pages and recorded three "
            "assets. This is useful implementation evidence: it shows that a scan can be "
            "started in the deployed application, completed and stored for later inspection. "
            "It is evidence of a working workflow, rather than a claim about performance on "
            "all websites."
        ),
        "cue": "Point to the completed status, LAB profile, three pages and three assets."
    },
    {
        "title": "Live Render: Finding Evidence",
        "time": "6:35–7:20",
        "script": (
            "Here the application displays a finding titled Database Error Disclosure, marked "
            "as high severity. The evidence panel records a SQLite database error signature. "
            "The suggested remediation is to use parameterised queries, show generic errors to "
            "users and keep detailed database diagnostics in protected server logs. The finding "
            "also links to OWASP WSTG-INPV-05 and ASVS V5 as reference material. I am presenting "
            "this as a database error disclosure signal with a recommended fix. It is not, by "
            "itself, proof that an attacker successfully exploited SQL injection."
        ),
        "cue": "Point to the finding title, evidence, remediation and standards references."
    },
    {
        "title": "Live Render: Issue Inbox",
        "time": "7:20–7:55",
        "script": (
            "The issue inbox brings the findings together in one list. The captured workspace "
            "shows forty-four active issues. The table displays information such as severity, "
            "the affected target, issue status, owner and due date. Examples visible here "
            "include database error disclosure, environment file exposure, Git metadata "
            "exposure, a CSRF token heuristic and content security policy findings. This view "
            "helps a reviewer prioritise work and see which issues still need attention. The "
            "forty-four figure belongs to this captured demo workspace; it is not a count for "
            "all websites."
        ),
        "cue": "Use two or three visible issue names as examples; do not read the whole table."
    },
    {
        "title": "Live Render: Asset Inventory",
        "time": "7:55–8:30",
        "script": (
            "The asset inventory records what the scan discovered within the target's allowed "
            "scope. In this capture, the system found three assets, all listed as HTML pages. "
            "Each returned HTTP status 200. Their crawl depths range from zero to one, and the "
            "application records response time for each asset. This information gives context "
            "to the findings: a reviewer can see which pages were reached and which parts of "
            "the target were included in the scan. It is a record of discovered in-scope assets, "
            "not a claim of complete site discovery."
        ),
        "cue": "Point to the three asset rows, HTTP status, depth and response-time columns."
    },
    {
        "title": "Live Render: Exposure Map",
        "time": "8:30–9:05",
        "script": (
            "The exposure map brings the project, authorised target, discovered assets and "
            "active issues into one view. The captured workspace shows forty-four active "
            "issues across one governed target and three assets. The view also connects the "
            "issues with prioritisation and ownership information. This helps a reviewer "
            "understand the relationship between a target and the findings associated with it. "
            "The map is based on information stored by this application; it is not an "
            "internet-wide attack-surface map."
        ),
        "cue": "Explain the relationship between project, target, assets and issues."
    },
    {
        "title": "Live Render: Report Centre",
        "time": "9:05–9:45",
        "script": (
            "The report centre shows one completed report for the captured scan. The report "
            "can be exported in PDF and JSON formats, and the export evidence ledger records "
            "the generated files. The PDF shown here is forty kilobytes, and the JSON export "
            "is also listed. The ledger records details such as the target, export time, file "
            "size and SHA-256 digest. The digest helps identify the exact exported file and "
            "supports later integrity checks. This demonstrates that the application can "
            "produce reports and keep a record of those exports."
        ),
        "cue": "Point to the completed report and then the PDF and JSON rows in the ledger."
    },
    {
        "title": "Controlled Evaluation Results",
        "time": "9:45–10:35",
        "script": (
            "This slide presents the result of one controlled pair of built-in demo tests. "
            "The scanner found all twenty planted checks on the intentionally insecure site. "
            "It missed zero, and the secure demo produced zero false alarms. For this pair, "
            "the reported detection rate is one hundred percent and precision is also one "
            "hundred percent. The insecure-site scan took three point three five seconds, "
            "while the secure-site scan took three point three eight seconds. Each site "
            "contained three pages for this test. These figures describe this specific "
            "controlled pair. They do not establish the same performance on larger or more "
            "complex websites, and further repeated testing is still needed."
        ),
        "cue": "Read the detection counts first, then precision and timing; stress that this is one pair."
    },
    {
        "title": "ZAP Cross-check and Next Steps",
        "time": "10:35–11:20",
        "script": (
            "The final comparison is a passive cross-check with OWASP ZAP. The current "
            "mapping shows nine overlapping findings, eleven findings identified only by "
            "SentinelScope and nine identified only by ZAP. These categories should not be "
            "treated as a direct ranking. The tools use different checks, and the mapping is "
            "approximate; this comparison was passive only. The next steps are to repeat the "
            "tests, evaluate larger sites and carry out manual review of application logic. "
            "The working prototype is ready, but the research evaluation is still continuing. "
            "The main point is that the scanner can organise evidence and support review, "
            "while human judgement remains necessary for issues that automated checks cannot "
            "settle. Thank you."
        ),
        "cue": "Close with the distinction between a working prototype and completed research."
    },
]

REMINDERS = [
    "The 20/20 result is from one controlled pair of built-in demo sites. Do not present it as a general detection rate.",
    "The Database Error Disclosure finding is not proof of successful SQL injection.",
    "OWASP WSTG and ASVS are references for the checks, not a certification.",
    "The ZAP comparison is passive and uses approximate mapping across different check sets.",
    "The 44 active issues belong to the captured demo workspace, not to all websites.",
]


def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def add_page_number(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = " PAGE "
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    value = OxmlElement("w:t")
    value.text = "1"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(begin)
    run._r.append(instruction)
    run._r.append(separate)
    run._r.append(value)
    run._r.append(end)


def set_run_font(run, size=12, bold=False, color=None, italic=False):
    run.font.name = FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    if color:
        run.font.color.rgb = color


def build_document():
    doc = Document()
    section = doc.sections[0]
    section.page_width = Inches(8.27)
    section.page_height = Inches(11.69)
    section.top_margin = Inches(.72)
    section.bottom_margin = Inches(.72)
    section.left_margin = Inches(.82)
    section.right_margin = Inches(.82)
    section.header_distance = Inches(.32)
    section.footer_distance = Inches(.35)

    normal = doc.styles["Normal"]
    normal.font.name = FONT
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    normal.font.size = Pt(12)
    normal.font.color.rgb = RGBColor(35, 45, 58)
    normal.paragraph_format.line_spacing = 1.15
    normal.paragraph_format.space_after = Pt(8)

    for style_name, size in [("Heading 1", 15), ("Heading 2", 12)]:
        style = doc.styles[style_name]
        style.font.name = FONT
        style._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = NAVY
        style.paragraph_format.space_before = Pt(13)
        style.paragraph_format.space_after = Pt(4)
        style.paragraph_format.keep_with_next = True

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    set_run_font(header.add_run("CPS6001  |  THESIS PROGRESS"), 9, True, GREY)

    footer = section.footer.paragraphs[0]
    add_page_number(footer)
    for run in footer.runs:
        set_run_font(run, 9, False, GREY)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(2)
    set_run_font(p.add_run("SENTINELSCOPE"), 23, True, NAVY)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(3)
    set_run_font(p.add_run("Web Security Scanner"), 16, True, TEAL)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(8)
    set_run_font(p.add_run("CPS6001 Thesis Progress Presentation"), 13, False, GREY)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(14)
    words = sum(len(re.findall(r"\b[\w'-]+\b", item["script"])) for item in SLIDES)
    minutes = words / 125
    set_run_font(
        p.add_run(f"Speaker script  •  18 slides  •  approximately {minutes:.0f}–{minutes + 1:.0f} minutes"),
        10, False, GREY
    )

    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(13)
    set_run_font(p.add_run(
        "Use the slide headings as navigation cues. The speaking text follows the current "
        "18-slide presentation and keeps implementation evidence separate from evaluation results."
    ), 10, False, GREY, True)

    for index, item in enumerate(SLIDES, 1):
        heading = doc.add_paragraph(style="Heading 1")
        heading.paragraph_format.keep_with_next = True
        set_run_font(heading.add_run(f"Slide {index}  |  {item['title']}"), 15, True, NAVY)

        timing = doc.add_paragraph()
        timing.paragraph_format.space_after = Pt(4)
        timing.paragraph_format.keep_with_next = True
        set_run_font(timing.add_run(item["time"]), 9, True, TEAL)

        body = doc.add_paragraph()
        body.paragraph_format.keep_together = True
        body.paragraph_format.widow_control = True
        set_run_font(body.add_run(item["script"]), 12, False, RGBColor(35, 45, 58))

        cue = doc.add_paragraph()
        cue.paragraph_format.left_indent = Inches(.18)
        cue.paragraph_format.space_after = Pt(6)
        cue.paragraph_format.keep_together = True
        set_run_font(cue.add_run("Presenter cue: " + item["cue"]), 9, False, GREY, True)

    doc.add_page_break()
    heading = doc.add_paragraph(style="Heading 1")
    set_run_font(heading.add_run("Presenter Reminders"), 16, True, NAVY)
    p = doc.add_paragraph()
    set_run_font(p.add_run("These notes are for preparation and are not part of the spoken script."), 10, False, GREY, True)
    for reminder in REMINDERS:
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.left_indent = Inches(.22)
        p.paragraph_format.first_line_indent = Inches(-.14)
        p.paragraph_format.space_after = Pt(7)
        set_run_font(p.add_run(reminder), 11, False, RGBColor(35, 45, 58))

    doc.core_properties.title = "SentinelScope – CPS6001 Thesis Progress Speaker Script"
    doc.core_properties.subject = "Slide-aligned speaker script for the 18-slide thesis progress presentation"
    doc.core_properties.keywords = "CPS6001, SentinelScope, web security scanner, speaker script"
    doc.save(DOCX)
    return words


def export_pdf():
    with TemporaryDirectory(dir=ROOT) as tmp:
        profile = Path(tmp) / "lo-profile"
        subprocess.run(
            ["libreoffice", f"-env:UserInstallation={profile.as_uri()}",
             "--headless", "--convert-to", "pdf", "--outdir", str(ROOT), str(DOCX)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    if not PDF.exists() or PDF.stat().st_size == 0:
        raise RuntimeError("PDF export failed")


def validate(words):
    check = Document(DOCX)
    headings = [p.text for p in check.paragraphs if p.style.name == "Heading 1"]
    slide_headings = [h for h in headings if h.startswith("Slide ")]
    if len(slide_headings) != 18:
        raise RuntimeError(f"Expected 18 slide sections, found {len(slide_headings)}")
    for number in range(1, 19):
        if not any(h.startswith(f"Slide {number}  |") for h in slide_headings):
            raise RuntimeError(f"Missing speech section for slide {number}")
    full_text = "\n".join(p.text for p in check.paragraphs)
    for phrase in ["MFA", "workspace isolation", "mobile navigation dock", "397 and 488 milliseconds"]:
        if phrase.lower() in full_text.lower():
            raise RuntimeError(f"Outdated slide content remains in speech: {phrase}")
    if not PDF.exists() or PDF.stat().st_size == 0:
        raise RuntimeError("Matching PDF is missing")
    return {
        "status": "passed",
        "slide_sections": len(slide_headings),
        "word_count": words,
        "estimated_minutes_at_125_wpm": round(words / 125, 1),
        "docx_bytes": DOCX.stat().st_size,
        "pdf_bytes": PDF.stat().st_size,
        "font": FONT,
        "body_font_pt": 12,
    }


def main():
    words = build_document()
    export_pdf()
    report = validate(words)
    (ROOT / "SPEECH_VALIDATION.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
