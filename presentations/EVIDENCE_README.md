# Live Render Evidence

- GitHub Actions capture run: #47678310237 — https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47678310237
- Captured at (UTC): 2026-12-06T17:20:39.880Z
- Target: https://sentinelscope-web-security-scanner.onrender.com/lab-demo/insecure
- Target authorised: True | verified: True
- Live scan: COMPLETED | profile: lab | pages: 3 | duration: 969 ms
- Scan score: 0/100 | assets: 3 | stored findings: 80 | active issues: 44
- PDF export: HTTP 200 | 40920 bytes | SHA-256: 1740ce5831140d6b6c4022f9b36314b4ffd49de49d37da43d4e675bb809d0531
- Temporary test-account cleanup: HTTP 200

## Controlled secure/insecure fixture evaluation

- Planted check IDs: 20
- True positives: 20 | false negatives: 0 | false positives: 0
- Detection rate: 100.0% | precision: 100.0%
- Secure fixture: 3 pages | 2807 ms | score 100/100
- Insecure fixture: 3 pages | 3461 ms | score 0/100

## OWASP ZAP Baseline cross-check

- Insecure fixture: 18 path-filtered alerts | 9 mapped overlaps | 9 ZAP-only alerts | 11 SentinelScope-only checks
- Secure fixture: 4 path-filtered alerts | 4 ZAP-only alerts
- ZAP is passive; title mapping is approximate and differences need manual review.

## Screenshot evidence

- 01-live-scan-summary.png — completed scan list and run status
- 02-live-finding-evidence.png — finding evidence, remediation and workflow
- 03-live-issue-inbox.png — issue rows, severity, state and owner fields
- 04-live-asset-inventory.png — discovered HTML assets, status and crawl data
- 05-live-exposure-map.png — target, asset and issue relationships
- 06-live-report-centre.png — report history and export ledger
- 09-live-pdf-report.png — first page of the generated PDF report

## Limits

- This was one controlled pair of built-in demo fixtures, not a general website benchmark.
- The test did not scan a third-party website.
- The SQL-related check detects error disclosure; it does not exploit SQL injection.
- The CSRF check is a form-field heuristic; it does not prove server-side token validation.
- ZAP and SentinelScope use different checks, so their counts are not a direct accuracy comparison.
