# CPS6001 Thesis Progress Presentation

## Files

- `CPS6001_Thesis_Progress_Presentation.pptx` — editable 18-slide deck in 4:3 format.
- `CPS6001_Thesis_Progress_Presentation.pdf` — matching PDF export.
- `presentation_overview.png` — preview of all slides.
- `build_live_presentation.py` — repeatable presentation builder.
- `EVIDENCE_README.md` — exact live run details, measured results and limitations.
- `ASSET_SOURCES.md` — icon and screenshot sources.
- `assets/live-render/` — actual Render screenshots, scan/report JSON and PDF, ZAP comparison files, and downloaded icons.

The deck uses Times New Roman for every authored text run. The smallest authored text is 24 pt. It uses short bullets, simple language, coloured title bands, native shapes and relevant technology/security icons. Screenshots are real captures from the live Render app.

The screenshots come from the built-in, intentionally insecure demo target. The test created a disposable workspace, verified and authorised that target, completed a bounded LAB scan, captured the issue, asset, exposure and report views, and deleted the temporary account. No third-party production website was scanned.

The controlled evaluation found 20 of 20 planted check IDs, with 0 false negatives and 0 false positives on the secure fixture in one paired test. Detection and precision were both 100% for that fixture pair only. The OWASP ZAP comparison is a passive cross-check with approximate title mapping, not an equal-coverage accuracy test. See EVIDENCE_README.md for exact measurements and limits.
