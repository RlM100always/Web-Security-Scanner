# Proposal-to-implementation traceability

This document maps the proposal's technical objectives to the repository. It distinguishes implemented code from evaluation results that still need to be measured.

| Proposal objective | Implementation evidence | Status |
|---|---|---|
| Define a web-security test catalogue using OWASP WSTG, OWASP ASVS and NCSC guidance | `docs/SCANNER_CHECKS.md`; check IDs and standards references in `backend/app/scanner/checks.py` | Implemented |
| Design the scanner architecture and report structure | Flask API, scanner engine, safe HTTP client, worker, SQLite repository, React interface and report exporters | Implemented in the existing application |
| Implement at least ten non-destructive security checks | Transport/TLS, HTTP redirect, HSTS, security headers, cookies, CORS, forms, developer comments, verbose errors, banner disclosure and other existing checks | Implemented; the controlled demo ground truth contains 20 check IDs |
| Provide a frontend for target entry, scan progress and findings | React workspace, project/target management, scan progress, findings, remediation and PDF/HTML/JSON report exports | Implemented in the existing application |
| Provide secure and intentionally insecure demonstration sites | `/lab-demo/secure` and `/lab-demo/insecure`; see `docs/DEMO_SITES.md` | Implemented |
| Evaluate detection, false positives and performance; compare with OWASP ZAP Baseline | `tools/evaluate_demo.py`, `tools/run_zap_baseline.sh`, `tools/compare_zap.py` and the Controlled Demo Evaluation workflow | Automated procedure implemented; measured results must come from the workflow artifact |
| Prepare the final dissertation | Requires the measured results, analysis, discussion and academic writing | Separate academic deliverable; not a runtime feature |

## Ethical and operational boundaries

- A user must explicitly confirm authorisation when adding a target.
- Target validation is performed before requests and again for every redirect hop.
- The scanner applies bounded crawling, request timeouts and scan policies.
- The reflected-input, single-quote error and dotfile probes run only for the exact built-in demo targets when the Lab profile is selected.
- The reflected marker is a non-executable custom HTML element returned as `text/plain`; other search input is HTML-encoded.
- The SQL check sends one single-quote value to a demo endpoint that returns a fixed simulated error; it does not execute SQL, extract data or modify records.
- Dotfile checks use HEAD and record response metadata only. They never read or retain file bodies.
- The intentionally insecure fixture contains no real user data, credentials or database.

## Interpretation and limitations

- A CSRF token-like field is a heuristic. Its presence does not prove correct token generation, binding or server-side validation.
- Reflected marker detection does not execute JavaScript and is not proof of exploitable XSS.
- SQL error disclosure is not proof of SQL injection.
- Automated checks do not reliably assess business logic, source-code-only issues, complex authorisation rules or authenticated multi-step journeys.
- NCSC Web Check categories inform transport, HTTPS, headers, cookies, CORS and security.txt coverage. NCSC guidance is supporting context, not a formal compliance certification.
- The 60-second target is measured on small demonstration fixtures; it is not a performance guarantee for larger sites.

## Supporting NCSC references

- [NCSC Web Check](https://www.ncsc.gov.uk/sites/default/files/pdfs/publication/web-check.pdf)
- [NCSC Vulnerability scanning tools and services](https://www.ncsc.gov.uk/guidance/vulnerability-scanning-tools-and-services)
- [NCSC Building and operating a secure online service](https://www.ncsc.gov.uk/guidance/building-operating-secure-online-service)
