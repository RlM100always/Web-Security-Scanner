# Evaluation Procedure

This procedure evaluates the bundled secure and intentionally insecure demonstration sites in a controlled environment. Do not use the Lab profile for third-party targets. The two active input probes are hard-limited in code to the built-in demonstration paths.

## 1. Run the demonstration

The deployed application exposes:

- Secure fixture: /lab-demo/secure
- Intentionally insecure fixture: /lab-demo/insecure

Open both URLs on the same deployment. The secure fixture uses HTTPS response controls, protected cookie attributes, a CSRF-token field, encoded reflected output and generic product errors. The insecure fixture deliberately omits those controls, reflects a harmless HTML marker, and returns a fixed simulated SQLite error when given a single quote. It does not execute SQL or store submitted data.

## 2. Run both assessments

1. Sign in and create a project for the evaluation.
2. Add each exact demo URL as a target.
3. Confirm the authorization checkbox. The application marks only these two exact built-in demo paths as verified because they are served by this deployment.
4. Select the Lab profile and run a scan for each target.
5. Save the PDF or HTML report for each completed scan.

The Lab profile is required for the two active input checks. Quick and Standard profiles remain non-intrusive.

## 3. Expected observations

| Test area | Secure fixture | Insecure fixture |
|---|---|---|
| HTTPS, TLS certificate and protocol | Pass on the HTTPS deployment | Pass on the HTTPS deployment |
| HSTS and browser security headers | Present and appropriately configured | Missing or weak |
| Cookie attributes | Secure, HttpOnly and SameSite present | Attributes absent |
| POST form CSRF heuristic | Token-like field present | Token-like field absent |
| Password autocomplete | Explicit current-password value | Missing |
| Technology banner | No detailed version banner | X-Powered-By version banner |
| Reflected input probe | Output HTML-encoded | Harmless marker returned raw |
| SQL error probe | Generic product error | Fixed simulated database error |

The CSRF result is a source-inspection heuristic: a token-like form field does not prove that the server validates it. Likewise, the SQL check detects error disclosure; it does not prove or exploit SQL injection.

## 4. Calculate the metrics

Use the intentionally insecure fixture's planted checks as the positive set. Record:

- True positives (TP): planted checks reported as FAIL or WARNING.
- False negatives (FN): planted checks not detected.
- False positives (FP): FAIL or WARNING findings on the secure fixture that are not expected weaknesses.
- Detection rate: TP / (TP + FN) × 100.
- Precision: TP / (TP + FP) × 100.

The proposal's target is at least 90% detection on the insecure fixture and no more than one false positive on the secure fixture. Do not report those targets as achieved until the evaluation has been run and the generated evidence has been reviewed.

Run the repeatable scanner evaluation from the repository root with the deployment URL configured:

    PYTHONPATH=backend PUBLIC_APP_URL=https://sentinelscope-web-security-scanner.onrender.com python tools/evaluate_demo.py

The script records scan duration, page coverage, expected checks, detections, false positives, false negatives and calculated rates in JSON. It exits non-zero if the detection or false-positive targets are missed.

## 5. Compare with OWASP ZAP Baseline

The ZAP baseline scan is a separate passive comparison. It does not replace the scanner's planted-vulnerability ground truth and differences between tools must be reviewed rather than treated as proof that one tool is correct.

With Docker installed, run:

    bash tools/run_zap_baseline.sh https://sentinelscope-web-security-scanner.onrender.com/lab-demo/insecure zap-baseline.json

Import the resulting JSON into the matching completed SentinelScope scan using the ZAP import action in the scan detail view. Review the overlap, unique findings, confidence and evidence. Repeat for the secure fixture if required by the assessment.

## 6. Limitations to disclose

- Automated checks cannot reliably assess business-logic flaws, authorization decisions requiring user context, or source-code-only weaknesses.
- The CSRF check only detects token-like fields; it cannot prove server-side validation.
- The reflected-input check uses one harmless HTML marker and does not execute JavaScript.
- The SQL check detects common database error strings after a single-quote probe; it does not attempt data extraction, query manipulation or exploitation.
- Authenticated crawling and complex multi-step user journeys are outside this prototype's reliable coverage.
- Detection results depend on page coverage, target responses, network conditions and the selected scan policy.
