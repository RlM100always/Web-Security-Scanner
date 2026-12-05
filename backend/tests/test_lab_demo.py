import html
import os
import sys
import tempfile
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.config import Config
from app.scanner.checks import run_lab_input_checks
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

        secure_sql = client.get("/lab-demo/secure/product", query_string={"id": "'"})
        insecure_sql = client.get("/lab-demo/insecure/product", query_string={"id": "'"})
        assert "SQLite error" not in secure_sql.get_data(as_text=True)
        assert "SQLite error" in insecure_sql.get_data(as_text=True)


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
        def __init__(self, text):
            self.text = text

    class FakeClient:
        def __init__(self, vulnerable):
            self.vulnerable = vulnerable

        def get(self, url):
            parsed = urlsplit(url)
            if parsed.path.endswith("/search"):
                query = parse_qs(parsed.query).get("q", [""])[0]
                return Response(query if self.vulnerable else html.escape(query, quote=True))
            if parsed.path.endswith("/product"):
                return Response("SQLite error: near quote syntax error" if self.vulnerable else "Product not found.")
            raise AssertionError("Unexpected lab probe URL: " + url)

    insecure = run_lab_input_checks("https://scanner.example/lab-demo/insecure", FakeClient(True))
    secure = run_lab_input_checks("https://scanner.example/lab-demo/secure", FakeClient(False))
    assert {item.check_id: item.status for item in insecure} == {
        "input.reflected": "FAIL",
        "input.sql_error": "FAIL",
    }
    assert {item.check_id: item.status for item in secure} == {
        "input.reflected": "PASS",
        "input.sql_error": "PASS",
    }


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
    monkeypatch.setattr(engine, "validate_target", lambda value, allow_private: value)
    monkeypatch.setattr(engine, "SafeHttpClient", lambda allow_private=False: DummyClient())
    monkeypatch.setattr(engine, "run_transport_checks", lambda *args: [])
    monkeypatch.setattr(engine, "run_origin_checks", lambda *args: [])
    monkeypatch.setattr(engine, "crawl", lambda *args: ([], [], {}))
    monkeypatch.setattr(engine, "run_lab_input_checks", lambda url, client: calls.append(url) or [])

    base = "https://scanner.example"
    engine.run_scan(base + "/lab-demo/insecure", profile="standard", lab_demo_base_url=base)
    assert calls == []

    engine.run_scan(base + "/lab-demo/insecure", profile="lab", lab_demo_base_url=base)
    assert calls == [base + "/lab-demo/insecure"]

    engine.run_scan("https://other.example/lab-demo/insecure", profile="lab", lab_demo_base_url=base)
    assert calls == [base + "/lab-demo/insecure"]
