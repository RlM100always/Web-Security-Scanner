# Thesis progress presentation

- `CPS6001_Thesis_Progress_Presentation.pptx` — editable 18-slide deck in 4:3 format.
- `CPS6001_Thesis_Progress_Presentation.pdf` — matching PDF export.
- `build_live_presentation.py` — repeatable deck builder.
- `assets/live-render/` — actual Render screenshots, scan/report JSON and PDF, ZAP comparison files, and downloaded technology icons.

The deck uses Times New Roman for every authored text run. The smallest authored text is 24 pt. It uses short bullets, simple shapes, a colored title band, and relevant technology/security icons. Screenshots are real captures from the live Render app; they are not mockups.

## Live application evidence

The evidence run is [GitHub Actions run 47677058532](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47677058532), captured on 6 December 2026. The test created a disposable workspace, verified and authorised the built-in intentionally insecure demo target, completed a bounded LAB scan, captured the issue, asset, exposure and report views, then deleted the disposable account successfully.

The live scan captured in the UI had status COMPLETED, covered 3 pages, found 3 assets and 80 raw findings, and created 44 persistent issues. The PDF report export returned HTTP 200 and recorded a SHA-256 digest. These are results from the built-in demo target, not a third-party production site.

## Controlled evaluation

The paired built-in fixture evaluation found 20 of 20 planted check IDs, with 0 false negatives and 0 false positives on the secure fixture. Detection and precision were both 100% in this one controlled pair. The secure and insecure fixtures each covered 3 pages; the recorded durations are in `assets/live-render/demo-evaluation.json`. This small fixture result is not a production-site benchmark.

The OWASP ZAP Baseline comparison on the insecure fixture reported 9 mapped overlaps, 11 SentinelScope-only checks and 9 ZAP-only alerts. ZAP Baseline is passive and the title mapping is approximate; these counts do not mean the tools have equal coverage.

Technology marks were downloaded from Simple Icons and are licensed under CC0 1.0. Product names and marks remain the property of their owners. The OWASP icon identifies reference mapping only and does not imply certification or endorsement.
