# Historical internal fixture evidence — not real-site thesis evidence

**Status: NOT VALID as proof of real external-site testing.**

This file documents a previous controlled run so that its origin is not misrepresented.

- GitHub Actions capture run: [47679397109](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47679397109)
- Captured at (UTC): 2026-12-06T17:31:09.213Z
- Target: `https://sentinelscope-web-security-scanner.onrender.com/lab-demo/insecure`
- Target type: the application's built-in intentionally insecure fixture
- Profile: `lab`
- Status: COMPLETED
- Pages: 3
- Duration: 960 ms
- Score: 0/100
- Scan findings: 80
- Active issue records: 44
- Discovered assets: 3
- PDF export: HTTP 200, 40,919 bytes
- PDF SHA-256: `a5215b16b025fce0405e568acdd294d49f6c043a5f2a56bffe1b91f9a4596a76`
- Temporary test-account cleanup: HTTP 200

## Controlled fixture evaluation

Workflow [47679873896](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47679873896) evaluated the built-in secure and insecure fixtures:

- 20 planted check IDs; 20 detected; 0 false negatives.
- 0 false positives on the secure fixture.
- Fixture detection rate 100%; fixture precision 100%.
- Secure fixture: 3 pages, 3,375 ms, score 100/100.
- Insecure fixture: 3 pages, 3,352 ms, score 0/100.

These figures apply only to those controlled fixtures and the evaluation's check-ID counting method. They are not accuracy or performance claims for real websites.

## ZAP Baseline fixture comparison

- Insecure fixture: 18 path-filtered alerts, 9 approximate mapped overlaps, 9 ZAP-only alerts and 11 SentinelScope-only check IDs.
- Secure fixture: 4 ZAP-only alerts, no mapped overlap.
- ZAP Baseline is passive. The mapping is approximate and coverage differs between tools.

## Screenshot provenance

The previous six application screenshots are genuine Render UI captures from the same disposable workspace and fixture scan. They are not external target evidence. They were captured at 1600 × 1050 CSS pixels, DPR 1, and several slide crops enlarged them, which caused the text to look soft.

Do not use these screenshots or the fixture metrics as real-site results in the final presentation.
