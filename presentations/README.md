# CPS6001 Thesis Progress Presentation

**Status: DRAFT ONLY — not verified with real external-site evidence.**

The current 18-slide PPTX/PDF still contains screenshots and result claims from the application's built-in demo fixture. Do **not** submit this version as evidence from a real external website.

The previous screenshots are authentic Render UI captures, but the target was `/lab-demo/insecure`. The 20/20, 100% detection and 100% precision figures are controlled fixture results only.

See [VERIFICATION_AUDIT.md](VERIFICATION_AUDIT.md) for the exact audit and [EVIDENCE_README.md](EVIDENCE_README.md) for the historical fixture run.

## Existing draft files

- `CPS6001_Thesis_Progress_Presentation.pptx` — editable 18-slide draft.
- `CPS6001_Thesis_Progress_Presentation.pdf` — matching draft PDF.
- `CPS6001_Thesis_Progress_Speech.docx` — speech file; not yet revalidated against real-site evidence.
- `presentation_overview.png` — low-resolution slide overview, not a substitute for checking individual slides.
- `preview/slide-01.png` through `preview/slide-18.png` — draft slide previews.

## Validation tools

- `validate_presentation.py` — checks slide count, 4:3 layout, Times New Roman, minimum font size and PDF page count.
- `build_live_presentation.py` — legacy demo-fixture builder; disabled by default and requires `--allow-demo-fixture-draft`. Do not use it for final evidence.
- `presentation-validation.json` — structural validation metadata only.
- `assets/logos/` — technology/security icons and licence notes.

## Real-site evidence workflow

The manual workflow `.github/workflows/authorized-real-site-evidence.yml` accepts an HTTPS target URL, requires the user to confirm ownership or written permission, rejects built-in demo paths, and runs a bounded Standard-profile assessment. Because this repository is public, it also requires explicit approval to publish the target and evidence as workflow artifacts.

The capture uses a 1920 × 1200 CSS viewport at DPR 2 (3840 × 2400 image output). It does not use the built-in secure/insecure fixtures.

A final presentation must be rebuilt after a successful authorised real-site run. The existing draft is not promoted to final by structural validation alone.


## UI and capture corrections in review

A pending branch adds explicit grid/flex layouts for the Scans table, finding risk-context labels and Exposure Map, and a manual real-site workflow. The workflow rejects built-in demo paths, uses the Standard profile with a 10-page limit and 500 ms request delay, and captures at 3840 × 2400 pixels (DPR 2).

The workflow is manual. It requires explicit confirmation of target ownership or written permission, plus approval to publish the target and evidence because this repository is public.
