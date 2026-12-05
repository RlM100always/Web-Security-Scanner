from html import escape
import re
from flask import Blueprint, abort, jsonify, make_response, request


def create_demo_blueprint():
    bp = Blueprint("lab_demo", __name__)

    def response_for(mode, content):
        # Use fixed route labels and hrefs rather than interpolating the route parameter.
        if mode == "secure":
            site_label = "Secure"
            home_href = "/lab-demo/secure"
            search_href = "/lab-demo/secure/search?q=example"
            product_href = "/lab-demo/secure/product?id=1"
        else:
            site_label = "Intentionally Insecure"
            home_href = "/lab-demo/insecure"
            search_href = "/lab-demo/insecure/search?q=example"
            product_href = "/lab-demo/insecure/product?id=1"
        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{site_label} Demo Site</title>
</head>
<body>
  <main>
    <h1>{site_label} demonstration site</h1>
    <p>This is an isolated educational fixture. Do not enter real credentials or personal data.</p>
    {content}
    <nav>
      <a href="{home_href}">Home</a>
      <a href="{search_href}">Search example</a>
      <a href="{product_href}">Product example</a>
    </nav>
  </main>
</body>
</html>"""
        response = make_response(page, 200)
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        response.headers["Cache-Control"] = "no-store"
        if mode == "secure":
            response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
            if request.is_secure:
                response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            response.set_cookie("demo_session", "secure-demo", secure=True, httponly=True, samesite="Lax")
        else:
            response.headers["X-Powered-By"] = "PHP/7.4 (intentionally vulnerable demo)"
            response.set_cookie("demo_session", "insecure-demo")
        return response

    @bp.route("/lab-demo/<mode>", methods=["GET", "POST"])
    def demo_home(mode):
        if mode not in {"secure", "insecure"}:
            abort(404)
        if request.method == "POST":
            if mode == "secure" and request.form.get("csrf_token") != "demo-static-token":
                return response_for(mode, "<p>Request rejected: CSRF token missing.</p>"), 403
            return response_for(mode, "<p>Demo form received. No data is stored.</p>")
        secure = mode == "secure"
        csrf_field = '<input type="hidden" name="csrf_token" value="demo-static-token">' if secure else ""
        autocomplete = ' autocomplete="current-password"' if secure else ""
        comment_form = f"""<form method="post">
  {csrf_field}
  <label>Comment <input name="comment"></label>
  <button type="submit">Submit comment</button>
</form>"""
        login_form = f"""<form method="post">
  {csrf_field}
  <label>Password <input type="password" name="password"{autocomplete}></label>
  <button type="submit">Submit demo login</button>
</form>"""
        comment = "" if secure else "<!-- TODO remove demo comment -->"
        return response_for(mode, comment + comment_form + login_form)

    @bp.route("/lab-demo/<mode>/.env", methods=["HEAD"])
    def demo_env_file(mode):
        if mode not in {"secure", "insecure"}:
            abort(404)
        if mode == "secure":
            abort(404)
        response = make_response("APP_ENV=demo\\nAPI_KEY=NOT_A_REAL_SECRET\\n", 200)
        response.headers["Content-Type"] = "text/plain; charset=utf-8"
        response.headers["Cache-Control"] = "no-store"
        return response

    @bp.route("/lab-demo/<mode>/.git/HEAD", methods=["HEAD"])
    def demo_git_head(mode):
        if mode not in {"secure", "insecure"}:
            abort(404)
        if mode == "secure":
            abort(404)
        response = make_response("ref: refs/heads/demo\\n", 200)
        response.headers["Content-Type"] = "text/plain; charset=utf-8"
        response.headers["Cache-Control"] = "no-store"
        return response

    @bp.get("/lab-demo/<mode>/<action>")
    def demo_action(mode, action):
        if mode not in {"secure", "insecure"}:
            abort(404)
        if action == "search":
            query = request.args.get("q", "")[:200]
            harmless_marker = bool(re.fullmatch(r"<sscope-probe-[A-Za-z0-9-]+>", query))
            if mode == "insecure" and harmless_marker:
                # Reflect only the harmless marker as JSON string data, never as HTML.
                response = jsonify({"search_term": query})
                response.headers["Cache-Control"] = "no-store"
                response.headers["X-Powered-By"] = "PHP/7.4 (intentionally vulnerable demo)"
                return response
            rendered = escape(query, quote=True)
            return response_for(mode, f"<h2>Search results</h2><p>Search term: {rendered}</p>")
        if action == "product":
            product_id = request.args.get("id", "")[:100]
            if mode == "insecure" and "'" in product_id:
                # A fixed simulated message: no SQL query is executed and no data is accessed.
                content = "<h2>Database error</h2><pre>SQLite error: near &quot;'&quot;: syntax error</pre>"
            else:
                content = "<h2>Product lookup</h2><p>Product not found.</p>"
            return response_for(mode, content)
        abort(404)

    return bp
