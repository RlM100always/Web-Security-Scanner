# Demonstration Sites

SentinelScope includes two isolated demonstration targets on every deployment:

- Secure: /lab-demo/secure
- Intentionally insecure: /lab-demo/insecure

They are designed for repeatable, authorised evaluation of the scanner. They contain no real accounts, database or user data.

## Secure fixture

The secure route returns a restrictive Content-Security-Policy, frame protection, MIME-sniffing protection, Referrer-Policy, Permissions-Policy, COOP and CORP headers. On HTTPS it also returns HSTS. Its demo cookie uses Secure, HttpOnly and SameSite. POST forms contain a token-like field, password inputs have explicit autocomplete semantics, search output is HTML-encoded, and product errors are generic.

## Intentionally insecure fixture

The insecure route omits browser security headers and cookie flags, includes an X-Powered-By version banner, omits token-like fields from POST forms, and returns one dedicated non-executable custom-element marker without encoding in a `text/plain` response. The marker is not parsed as HTML. Other submitted search text is HTML-encoded so this public demonstration does not accept executable script payloads. Its product route returns a fixed simulated SQLite error for a single quote. No SQL statement is executed and no data is read or changed.

The insecure fixture also returns two harmless placeholder responses to HEAD requests for `/.env` and `/.git/HEAD`. They contain no real credentials or repository information. The secure fixture returns 404 for both paths.

## Scan rules

The application auto-verifies only the exact built-in demo paths on its own configured PUBLIC_APP_URL. Users must still confirm authorization when adding a target. The Lab profile is required for the reflected-input, database-error and HEAD-only dotfile probes. Those active probes are never sent to arbitrary verified targets. Verbose-error detection also reviews response content without storing raw stack traces.

The insecure route is intentionally missing response security headers. Nginx therefore proxies the demo path separately and does not add its normal global security headers to that route. The route is isolated, read-only apart from harmless demo form responses, and stores no submitted data.

For expected findings, evaluation metrics and ZAP comparison, see EVALUATION.md.
