# Presentation and evidence verification audit

**Audit status:** the existing presentation is not ready to submit as real-world evidence.

**Repository commit reviewed:** `3e1fbf539b25e5c2b4689363c45be42af8a79965`  
**Render deployment reviewed:** `dep-dcapqlc9v7es7383l1dg` (live)  
**Review date:** 2026-12-07

## 1. What the previous evidence actually tested

The successful capture workflow [47679397109](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47679397109) used:

- Target: `https://sentinelscope-web-security-scanner.onrender.com/lab-demo/insecure`
- Profile: `lab`
- Pages scanned: 3
- Duration: 960 ms
- Scan score: 0/100
- Findings stored by the scan: 80
- Active issue records: 44
- Assets discovered: 3
- PDF export: HTTP 200, 40,919 bytes
- SHA-256: `a5215b16b025fce0405e568acdd294d49f6c043a5f2a56bffe1b91f9a4596a76`
- Disposable account cleanup: HTTP 200

This was a successful run of the live application against its own built-in intentionally insecure fixture. It was **not** a scan of an external production website. The screenshots are genuine captures of the deployed UI, but the target data shown in them is fixture data. They must not be presented as real-world target results.

## 2. Controlled fixture evaluation — keep out of real-site claims

The separate controlled evaluation workflow [47679873896](https://github.com/RlM100always/Web-Security-Scanner/actions/runs/47679873896) reported:

- 20 planted fixture check IDs
- 20 true positives
- 0 false negatives
- 0 false positives on the secure fixture
- 100% fixture detection rate
- 100% fixture precision
- Secure fixture: 3 pages, 3,375 ms, score 100/100
- Insecure fixture: 3 pages, 3,352 ms, score 0/100

These are controlled fixture measurements only. The evaluation code counts distinct check IDs, not independently verified real-world vulnerability instances. It does not establish accuracy on arbitrary sites, authenticated journeys, or larger applications.

The ZAP Baseline comparison used the same two fixture paths. The insecure fixture had 18 path-filtered ZAP alerts, 9 approximate mapped overlaps, 9 ZAP-only alerts and 11 SentinelScope-only check IDs. The secure fixture had 4 ZAP-only alerts and no mapped overlap. The mapping is heuristic and the tools do not have equal coverage. This is not a real-site accuracy comparison.

## 3. Automated application and repository tests

The following GitHub Actions runs completed successfully on commit `3e1fbf5`:

| Check | Verified result | What it proves |
|---|---:|---|
| Backend tests, run 47680235616 | 93 passed | The current backend test suite passed |
| Browser E2E, run 47680235616 | 53 passed, 3 skipped | The current automated browser tests passed, with three skips |
| Frontend production build, run 47680235616 | Passed | The frontend compiled for production |
| Container smoke test, run 47680235616 | Passed | The built container answered its health endpoint in CI |
| CodeQL, run 47680235683 | Passed | Static analysis completed without a workflow failure |
| Presentation validation, run 47680235687 | Passed | 18 slides, 4:3 page size, Times New Roman and 24 pt minimum checks passed |

These tests validate code/build behavior and presentation structure. They do not prove real external-site detection accuracy.

## 4. Problems found in the screenshots and UI

The previous screenshots were captured at 1600 × 1050 CSS pixels with device scale factor 1, then cropped and enlarged to fit the slides. The resulting slide images are soft and some text is too small to read at presentation size.

The source captures also expose actual UI layout defects:

1. The Scans table had no grid layout rules in the active stylesheet; its headings and row cells ran together.
2. The finding workflow's risk-context labels had no flex layout and appeared concatenated.
3. The Exposure Map's five lanes and relationship cells had incomplete layout rules; labels, values and risk figures ran together.
4. The relationship inventory labels and values needed explicit spacing.

The proposed stylesheet fix adds grid/flex rules for these components. The replacement capture uses a 1920 × 1200 viewport at DPR 2, producing 3840 × 2400 screenshots. It captures only a user-authorised external target with the Standard profile. Built-in `/lab-demo` paths are rejected.

## 5. Render deployment and data persistence

The Render service is live on commit `3e1fbf5`, but its actual service configuration reports the **Free** plan. The app stores SQLite at `/data/scanner.sqlite3`, and no persistent disk is attached in the service configuration.

Render documents that Free web services have an ephemeral filesystem and lose local files on redeploy, restart or spin-down. Therefore SQLite data and scan history on this service cannot be treated as durable evidence storage. A persistent datastore is required before claiming durable history.

There is also a configuration mismatch: `render.yaml` declares `healthCheckPath: /health`, while the live Render service configuration returned an empty health-check path. The blueprint and deployed service settings need to be reconciled.

## 6. Required before the final presentation can be verified

- An exact HTTPS URL for a website the user owns or has written permission to assess.
- Explicit permission to run a bounded, non-destructive Standard scan.
- Approval to publish the target and its evidence in this public GitHub repository. The new workflow requires both approvals.
- A successful real-target scan, PDF export, report hash and high-resolution screenshots.
- A revised deck built from that real-target evidence, with all fixture-derived performance and accuracy claims removed.
- A final PDF/PPTX visual review at presentation size.

The original proposal file was not available in the files inspected for this audit. This audit therefore verifies repository artifacts and test logs, not every requirement in the original proposal.
