# CPS6001 Thesis Progress Presentation

## Main deliverables

- CPS6001_Thesis_Progress_Presentation.pptx — editable 18-slide PowerPoint, fully reflowed to 16:9 widescreen. Content uses the full slide width with no stretching.
- CPS6001_Thesis_Progress_Presentation.pdf — matching 18-page PDF export.
- CPS6001_Thesis_Progress_Speech.docx — speaking script.
- presentation_overview.png — all-slide overview.
- preview/slide-01.png through preview/slide-18.png — individual slide previews.

## Supporting files

- build_live_presentation.py — reproducible live-evidence presentation builder.
- reflow_presentation_16_9.py — arranges all 18 slides for widescreen, fixes arrow labels and exports matching PDF/previews.
- validate_presentation.py — read-only validation for slide count, full-width 16:9 layout, text-box overlaps, Times New Roman, 28 pt minimum text and PDF page count.
- presentation-validation.json — builder validation summary.
- EVIDENCE_README.md — live test run, measurements, screenshots and limitations.
- ASSET_SOURCES.md — technology icon and image sources.
- assets/evidence/ — actual live Render screenshots, scan output, PDF report, evaluation results and ZAP comparison files.
- assets/logos/ — downloaded technology and security-reference SVG icons with licence notes.
- assets/ — additional UI screenshots used in the project presentation.

## Formatting checks

The final deck contains 18 slides in 16:9 widescreen format (13.333 × 7.5 in). Cards, diagrams, screenshots and captions are repositioned across the full slide width. All authored text runs use Times New Roman, with a 28 pt minimum. The validation report records the slide count, page size, font, minimum font size, text runs and picture shapes.

The deck uses short bullet points, simple language, coloured title bands, native PowerPoint shapes and diagrams, and relevant technology/security icons. The workflow checks slide bounds, text-box overlap, font size, slide count, screenshot placement and the matching 16:9 PDF.

## Evidence and limits

The live screenshots and measurements were captured from the deployed Render application using the built-in, intentionally insecure demo target. The target was verified and authorised before the bounded LAB scan. The disposable test account was deleted after capture. No third-party production website was scanned.

The paired secure/insecure fixture evaluation found 20 of 20 planted check IDs, with 0 false negatives and 0 false positives on the secure fixture in that run. This is a controlled fixture result, not a general website accuracy benchmark. The OWASP ZAP Baseline comparison is passive and uses approximate title mapping; it is not an equal-coverage accuracy comparison.

See EVIDENCE_README.md for the exact run, scan score, report hash, metrics and test limitations. See ASSET_SOURCES.md for image/icon licensing and attribution notes.
