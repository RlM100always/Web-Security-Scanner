# Scanner Check Catalogue

SentinelScope intentionally prioritizes repeatable, explainable and non-destructive observations. Each result stores evidence, confidence, affected URL, remediation and standards references where appropriate. Standards mapping does **not** imply complete OWASP, ASVS, WSTG or regulatory compliance.

## Transport and TLS

- HTTPS usage
- HTTP to HTTPS upgrade behavior
- certificate and hostname validated TLS handshake
- negotiated TLS protocol version
- negotiated cipher evidence
- certificate expiry / near-expiry warning
- HSTS presence
- HSTS max-age quality

## Browser and response security

- Content-Security-Policy presence
- CSP directive quality, including risky unsafe-eval / unsafe-inline / wildcard signals
- frame embedding protection
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy
- Cross-Origin-Resource-Policy
- mixed-content subresources
- external-script Subresource Integrity heuristic
- sensitive page Cache-Control heuristic

## Cookies and forms

- Secure cookie attribute
- HttpOnly cookie attribute
- SameSite cookie attribute
- insecure HTTP form actions
- password forms using GET
- password autocomplete semantics
- POST-form anti-CSRF token heuristic
- sensitive-looking data submitted by GET
- cross-origin sensitive-form action heuristic

## CORS and HTTP configuration

- coarse Access-Control-Allow-Origin / credential review
- benign synthetic Origin reflection behavior
- OPTIONS-advertised HTTP methods
- unexpected TRACE / CONNECT advertisement warning

## Information disclosure and governance

- Server / X-Powered-By technology banner exposure
- rendered developer TODO / FIXME marker heuristic
- standardized /.well-known/security.txt availability and Contact metadata
- security.txt Expires metadata evidence

## Asset discovery evidence

For every discovered in-scope asset SentinelScope can persist:

- canonical URL
- discovery source
- crawl depth
- HTTP status
- content type
- page title
- response size
- response timing
- redirect chain
- response truncation signal
- selected server/cache metadata

Successive completed scans produce asset baseline analysis for added, removed and materially changed assets.

## Scanner safety boundary

The scanner does not implement destructive exploitation, credential stuffing, brute force, credential theft, persistence, destructive data modification, data extraction or denial-of-service testing. Same-origin crawling, target validation, redirect re-validation, response-size limits, request timeouts, crawl/page caps and request pacing remain part of the scanner boundary.

The Lab profile requires verified target ownership, but verification does not remove the non-destructive safety model.


## Controlled active input checks

The Lab profile adds two bounded probes only when the target is one of the exact built-in demo URLs served by the current deployment:

- Reflected input handling: sends a unique, non-executable HTML marker to the demo search route and checks whether it is returned raw or HTML-encoded.
- Database error disclosure: sends one single-quote value to the demo product route and checks for common database error signatures. The demo fixture returns a fixed simulated error; it does not execute SQL.

These checks are not run against arbitrary verified websites. Built-in demo targets are recognized by exact deployment origin and exact path. The API still requires the user to confirm that the target is authorized, and the Lab profile remains restricted to verified targets. The secure fixture should pass both probes; the intentionally insecure fixture should fail both.


## Information disclosure checks added for the controlled Lab targets

- Verbose error signatures: passively reviews returned page content and the bounded demo SQL-error response for common database/runtime diagnostics. Evidence records the signature category, not the raw stack trace.
- Environment file exposure: issues a HEAD request to the built-in demo `/.env` path and records only status and response metadata.
- Git metadata exposure: issues a HEAD request to the built-in demo `/.git/HEAD` path and records only status and response metadata.

The two dotfile probes are hard-limited to the exact built-in demo paths and the Lab profile. They use HEAD and never read or retain the file body. NCSC secure-configuration advice is treated as supporting guidance alongside WSTG and ASVS references; the scanner does not claim NCSC or OWASP compliance.


## NCSC guidance used as supporting context

The scanner's transport, HTTP-to-HTTPS, security-header, cookie, CORS and security.txt checks are consistent with categories described by the NCSC Web Check guidance. The broader scope and safe-use boundaries are informed by NCSC guidance on vulnerability scanning and securing online services:

- NCSC, [Web Check](https://www.ncsc.gov.uk/sites/default/files/pdfs/publication/web-check.pdf)
- NCSC, [Vulnerability scanning tools and services](https://www.ncsc.gov.uk/guidance/vulnerability-scanning-tools-and-services)
- NCSC, [Building and operating a secure online service](https://www.ncsc.gov.uk/guidance/building-operating-secure-online-service)

These are supporting references. SentinelScope does not claim formal NCSC certification or control-by-control compliance.
