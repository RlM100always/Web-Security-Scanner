# Thesis progress presentation

This folder contains the CPS6001 video-presentation deliverables, built on the supplied assessment template:

- `CPS6001_Thesis_Progress_Presentation.pptx` — editable 18-slide presentation in the template's 4:3 format.
- `CPS6001_Thesis_Progress_Presentation.pdf` — matching 18-page export.
- `CPS6001_Thesis_Progress_Speech.docx` — slide-by-slide English script timed for approximately 12 minutes.
- `assets/` — authentic screenshots from the locally running SentinelScope app, including the issue inbox, completed scan, export ledger and mobile navigation crop.

The deck uses Times New Roman throughout, 32 pt main slide titles, white text on a dark background, and a title panel on every slide. It retains the real application captures, code excerpts and research diagrams from the repository; it uses no generated product artwork or stock screenshots.

The built-in secure and intentionally insecure routes are controlled research fixtures. They supply repeatable expected results for testing; they are not the SentinelScope platform. Normal Quick and Standard profiles accept other explicitly authorised targets, while Lab-only input probes are restricted to the exact built-in fixture paths. The screenshots show the authenticated application populated by local fixture data and are labeled accordingly.

The latest available controlled evaluation artifact is [GitHub Actions run 47517215727](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47517215727), dated 5 December 2026. It records one paired fixture run: 20 true positives from 20 planted check IDs, zero false negatives, zero false positives on the secure fixture, 100% detection and 100% precision. The insecure fixture scan took 2.856 seconds and the secure fixture scan took 3.314 seconds; each scan covered three pages. These values are from one controlled fixture pair, not a production-site benchmark or final thesis finding. The separate 289 ms application screenshot is a different local scan and is not part of that paired measurement.

The evaluation targets remain at least 90% detection, no more than one false positive on the secure fixture, and a maximum of 60 seconds per small demo scan. Repeated evaluation, review of OWASP ZAP evidence, analysis and dissertation writing remain. The proposal left the student's name, registration number and supervisor blank, so slide 1 retains editable placeholders.
