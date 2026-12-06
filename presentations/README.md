# Thesis progress presentation

- `CPS6001_Thesis_Progress_Presentation.pptx` — editable 18-slide deck in 4:3 format.
- `CPS6001_Thesis_Progress_Presentation.pdf` — matching PDF export.
- `build_live_presentation.py` — repeatable deck builder.
- `assets/live-render/` — actual Render screenshots, scan/report JSON and PDF, ZAP comparison files, and downloaded technology icons.

The deck uses Times New Roman for every authored text run. The smallest authored text is 24 pt. It uses short bullets, simple shapes, a colored title band, and relevant technology/security icons. Screenshots are real captures from the live Render app; they are not mockups.

The evidence workflow uses the built-in secure and intentionally insecure demo routes. It creates a disposable workspace, verifies and authorises the built-in target, completes a bounded LAB scan, captures the real app views, and deletes the disposable account. These are controlled test fixtures, not third-party production websites.

The controlled evaluation records 20 planted check IDs found, 0 false negatives, 0 false positives on the secure fixture, 100% detection and 100% precision in one paired fixture run. The secure and insecure scan durations and page counts are stored in `assets/live-render/demo-evaluation.json`. This small fixture result is not a production-site benchmark.

The OWASP ZAP Baseline comparison on the insecure fixture recorded 9 mapped overlaps, 11 SentinelScope-only checks and 9 ZAP-only alerts. ZAP Baseline is passive and the title mapping is approximate; the counts do not mean the tools have equal coverage.

Technology marks were downloaded from Simple Icons and are licensed under CC0 1.0. Product names and marks remain the property of their owners. The OWASP icon identifies reference mapping only and does not imply certification or endorsement.
