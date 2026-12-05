import html
import os
import sys
import tempfile
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.config import Config
from app.scanner.checks import run_lab_input_checks, run_lab_disclosure_checks
from app.security.targets import is_builtin_demo_target


class DemoTestConfig(Config):
    CORS_ORIGINS = "https://scanner.example"
    PUBLIC_APP_URL = "https://scanner.example"
    SCANNER_ALLOW_PRIVATE = False
    SESSION_COOKIE_SECURE = False
    TRUST_PROXY_HEADERS = False


def build_app(path):
    DemoTestConfig.DATABASE_PATH = path
    DemoTestConfig.BACKUP_DIR = os.path.join(os.path.dirname(path), "backups")
    app = create_app(DemoTestConfig)
    app.testing = True
    return app


def test_secure_and_insecure_demo_routes_are_distinct():
    with tempfile.TemporaryDirectory() as directory:
        client = build_app(os.path.join(directory, "demo.sqlite3")).test_client()

        secure = client.get("/lab-demo/secure", base_url="https://scanner.example")
        assert secure.status_code == 200
        assert "Content-Security-Policy" in secure.headers
        assert secure.headers.get("X-Content-Type-Options") == "nosniff"
        assert secure.headers.get("X-Frame-Options") == "DENY"
        assert secure.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
        assert secure.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
        assert "max-age=31536000" in secure.headers.get("Strict-Transport-Security", "")
        secure_cookie = secure.headers.get("Set-Cookie", "").lower()
        assert "; secure" in secure_cookie and "; httponly" in secure_cookie and "; samesite=lax" in secure_cookie

        insecure = client.get("/lab-demo/insecure", base_url="https://scanner.example")
        assert insecure.status_code == 200
        assert "Content-Security-Policy" not in insecure.headers
        assert "X-Frame-Options" not in insecure.headers
        assert "X-Content-Type-Options" not in insecure.headers
        assert "X-Powered-By" in insecure.headers
        insecure_cookie = insecure.headers.get("Set-Cookie", "").lower()
        assert "; secure" not in insecure_cookie and "; httponly" not in insecure_cookie and "; samesite" not in insecure_cookie

        rejected = client.post("/lab-demo/secure", data={}, base_url="https://scanner.example")
        accepted = client.post("/lab-demo/secure", data={"csrf_token": "demo-static-token"},
                               base_url="https://scanner.example")
        insecure_submit = client.post("/lab-demo/insecure", data={}, base_url="https://scanner.example")
        assert rejected.status_code == 403
        assert accepted.status_code == 200
        assert insecure_submit.status_code == 200
        assert "No data is stored" in accepted.get_data(as_text=True)


def test_demo_input_behaviour_is_planted_only_in_insecure_site():
    with tempfile.TemporaryDirectory() as directory:
        client = build_app(os.path.join(directory, "demo.sqlite3")).test_client()
        marker = "<sscope-probe-test>"

        secure_reflection = client.get("/lab-demo/secure/search", query_string={"q": marker})
        insecure_reflection = client.get("/lab-demo/insecure/search", query_string={"q": marker})
        assert marker not in secure_reflection.get_data(as_text=True)
        assert html.escape(marker, quote=True) in secure_reflection.get_data(as_text=True)
        assert marker in insecure_reflection.get_data(as_text=True)
        assert insecure_reflection.mimetype == "application/json"

        secure_sql = client.get("/lab-demo/secure/product", query_string={"id": "'"})
        insecure_sql = client.get("/lab-demo/insecure/product", query_string={"id": "'"})
        assert "SQLite error" not in secure_sql.get_data(as_text=True)
        assert "SQLite error" in insecure_sql.get_data(as_text=True)

        script_input = "<script>alert(1)</script>"
        unsafe_reflection = client.get("/lab-demo/insecure/search", query_string={"q": script_input})
        assert script_input not in unsafe_reflection.get_data(as_text=True)
        assert html.escape(script_input, quote=True) in unsafe_reflection.get_data(as_text=True)

        assert client.head("/lab-demo/insecure/.env").status_code == 200
        assert client.head("/lab-demo/insecure/.git/HEAD").status_code == 200
        assert client.head("/lab-demo/secure/.env").status_code == 404
        assert client.head("/lab-demo/secure/.git/HEAD").status_code == 404


def test_builtin_demo_target_requires_exact_deployment_origin_and_path():
    base = "https://scanner.example"
    assert is_builtin_demo_target("https://scanner.example/lab-demo/secure", base)
    assert is_builtin_demo_target("https://scanner.example/lab-demo/insecure/", base)
    assert not is_builtin_demo_target("https://other.example/lab-demo/insecure", base)
    assert not is_builtin_demo_target("https://scanner.example/lab-demo/insecure/extra", base)
    assert not is_builtin_demo_target("https://scanner.example/lab-demo/insecure?x=1", base)
    assert not is_builtin_demo_target("https://scanner.example/lab-demo/insecure", None)


def test_lab_active_probes_detect_only_the_two_expected_signals():
    class Response:
        def __init__(self, text, content_type="text/html"):
            self.text = text
            self.headers = {"Content-Type": content_type}

    class FakeClient:
        def __init__(self, vulnerable):
            self.vulnerable = vulnerable

        def get(self, url):
            parsed = urlsplit(url)
            if parsed.path.endswith("/search"):
                query = parse_qs(parsed.query).get("q", [""])[0]
                return Response(
                    query if self.vulnerable else html.escape(query, quote=True),
                    "application/json" if self.vulnerable else "text/html",
                )
            if parsed.path.endswith("/product"):
                return Response("SQLite error: near quote syntax error" if self.vulnerable else "Product not found.")
            raise AssertionError("Unexpected lab probe URL: " + url)

    insecure = run_lab_input_checks("https://scanner.example/lab-demo/insecure", FakeClient(True))
    secure = run_lab_input_checks("https://scanner.example/lab-demo/secure", FakeClient(False))
    assert {item.check_id: item.status for item in insecure} == {
        "input.reflected": "WARNING",
        "input.sql_error": "FAIL",
        "disclosure.verbose_errors": "WARNING",
    }
    assert {item.check_id: item.status for item in secure} == {
        "input.reflected": "PASS",
        "input.sql_error": "PASS",
    }


def test_lab_disclosure_checks_use_head_and_detect_only_the_planted_files():
    class Response:
        def __init__(self, status_code):
            self.status_code = status_code
            self.headers = {"Content-Type": "text/plain", "Content-Length": "32"}

    class FakeClient:
        def __init__(self, exposed):
            self.exposed = exposed
            self.methods = []

        def head(self, url):
            self.methods.append(("HEAD", url))
            return Response(200 if self.exposed else 404)

    insecure_client = FakeClient(True)
    secure_client = FakeClient(False)
    insecure = run_lab_disclosure_checks("https://scanner.example/lab-demo/insecure", insecure_client)
    secure = run_lab_disclosure_checks("https://scanner.example/lab-demo/secure", secure_client)
    assert [x.status for x in insecure] == ["FAIL", "FAIL"]
    assert [x.status for x in secure] == ["PASS", "PASS"]
    assert len(insecure_client.methods) == 2
    assert all(method == "HEAD" for method, _ in insecure_client.methods)
    assert all(x.metadata["body_read"] is False for x in insecure)


def test_cookie_attributes_are_parsed_without_matching_cookie_value_text():
    from types import SimpleNamespace
    from app.scanner.checks import run_page_checks

    insecure_response = SimpleNamespace(
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": "demo_session=insecure-demo; Path=/",
        },
        text="<html><body>Demo</body></html>",
    )
    insecure_findings = run_page_checks("https://scanner.example/lab-demo/insecure", insecure_response)
    insecure_cookie = next(item for item in insecure_findings if item.check_id == "cookie.secure")
    assert insecure_cookie.status == "FAIL"

    secure_response = SimpleNamespace(
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": "demo_session=secure-demo; Path=/; Secure; HttpOnly; SameSite=Lax",
        },
        text="<html><body>Demo</body></html>",
    )
    secure_findings = run_page_checks("https://scanner.example/lab-demo/secure", secure_response)
    secure_cookie = next(item for item in secure_findings if item.check_id == "cookie.secure")
    assert secure_cookie.status == "PASS"


def test_verbose_error_signature_is_reported_without_copying_trace_contents():
    from types import SimpleNamespace
    from app.scanner.checks import run_page_checks

    response = SimpleNamespace(
        headers={"Content-Type": "text/html; charset=utf-8"},
        text="<html><body><pre>SQLite error: near quote syntax error</pre></body></html>",
    )
    findings = run_page_checks("https://scanner.example/lab-demo/insecure/product", response)
    verbose = next(x for x in findings if x.check_id == "disclosure.verbose_errors")
    assert verbose.status == "WARNING"
    assert "near quote syntax error" not in verbose.evidence
    assert "verbose error signature" in verbose.evidence


def test_builtin_demo_target_is_auto_verified_but_other_targets_are_not(monkeypatch):
    import app.api as api_module

    monkeypatch.setattr(api_module, "validate_target", lambda value, allow_private: value)
    with tempfile.TemporaryDirectory() as directory:
        client = build_app(os.path.join(directory, "targets.sqlite3")).test_client()
        signup = client.post("/api/v1/auth/signup", json={
            "name": "Demo Owner",
            "email": "demo-owner@example.com",
            "password": "demo-owner-password-123",
            "organization_name": "Demo Workspace",
        })
        assert signup.status_code == 201
        csrf = signup.get_json()["csrf_token"]
        project = client.post("/api/v1/projects", json={"name": "Demo Targets"},
                              headers={"X-CSRF-Token": csrf})
        assert project.status_code == 201
        project_id = project.get_json()["id"]

        built_in = client.post("/api/v1/targets", json={
            "project_id": project_id,
            "url": "https://scanner.example/lab-demo/insecure",
            "authorized": True,
        }, headers={"X-CSRF-Token": csrf})
        assert built_in.status_code == 201
        assert built_in.get_json()["verified"] is True

        ordinary = client.post("/api/v1/targets", json={
            "project_id": project_id,
            "url": "https://scanner.example/other",
            "authorized": True,
        }, headers={"X-CSRF-Token": csrf})
        assert ordinary.status_code == 201
        assert ordinary.get_json()["verified"] is False



def test_engine_runs_active_probes_only_for_lab_profile_and_builtin_target(monkeypatch):
    from app.scanner import engine

    class DummyClient:
        def close(self):
            pass

    calls = []
    disclosure_calls = []
    monkeypatch.setattr(engine, "validate_target", lambda value, allow_private: value)
    monkeypatch.setattr(engine, "SafeHttpClient", lambda allow_private=False: DummyClient())
    monkeypatch.setattr(engine, "run_transport_checks", lambda *args: [])
    monkeypatch.setattr(engine, "run_origin_checks", lambda *args: [])
    monkeypatch.setattr(engine, "crawl", lambda *args: ([], [], {}))
    monkeypatch.setattr(engine, "run_lab_input_checks", lambda url, client: calls.append(url) or [])
    monkeypatch.setattr(engine, "run_lab_disclosure_checks", lambda url, client: disclosure_calls.append(url) or [])

    base = "https://scanner.example"
    engine.run_scan(base + "/lab-demo/insecure", profile="standard", lab_demo_base_url=base)
    assert calls == []
    assert disclosure_calls == []

    engine.run_scan(base + "/lab-demo/insecure", profile="lab", lab_demo_base_url=base)
    assert calls == [base + "/lab-demo/insecure"]
    assert disclosure_calls == [base + "/lab-demo/insecure"]

    engine.run_scan("https://other.example/lab-demo/insecure", profile="lab", lab_demo_base_url=base)
    assert calls == [base + "/lab-demo/insecure"]
    assert disclosure_calls == [base + "/lab-demo/insecure"]
