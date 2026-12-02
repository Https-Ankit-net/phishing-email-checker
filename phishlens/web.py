"""The local web page: upload an .eml file or paste the raw source, see the verdict.

Security of the page itself:
  * CSRF token in the session, checked with hmac.compare_digest on every POST (400 if wrong)
  * uploads capped at 1 MB (413), only .eml / .txt names, text content only
  * nothing is written to disk: uploads are kept in memory and dropped after the answer
  * the email is untrusted: Jinja escapes everything, and its HTML is never rendered
  * CSP default-src 'self', X-Frame-Options DENY, nosniff, Referrer-Policy same-origin
"""
import hmac
import io
import os
import secrets
from pathlib import Path

from flask import Flask, Request, abort, render_template, request, session

from .parse import parse
from .score import analyse

MAX_BYTES = 1024 * 1024
ALLOWED = (".eml", ".txt")


class InMemoryRequest(Request):
    """Werkzeug normally spills big uploads into a temporary file on disk.
    Keep every upload in memory instead (it's at most 1 MB anyway)."""
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return io.BytesIO()


def load_env(path):
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


def create_app(config=None):
    load_env(Path(__file__).resolve().parent.parent / ".env")
    app = Flask(__name__)
    app.request_class = InMemoryRequest
    app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY"), MAX_CONTENT_LENGTH=MAX_BYTES,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1")
    app.config.update(config or {})
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY missing: run scripts/setup.sh")

    @app.before_request
    def csrf():
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not sent or not hmac.compare_digest(sent, session["csrf_token"]):
                abort(400)

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"  # results may hold private mail: don't cache
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", csrf_token=session["csrf_token"])

    @app.post("/check")
    def check():
        upload = request.files.get("file")
        if upload and upload.filename:
            if not upload.filename.lower().endswith(ALLOWED):
                return render_template("index.html", csrf_token=session["csrf_token"],
                                       error="Only .eml or .txt files, please."), 400
            raw, name = upload.read(), upload.filename
        else:
            raw, name = request.form.get("source", "").encode("utf-8"), "pasted email"
        if not raw.strip():
            return render_template("index.html", csrf_token=session["csrf_token"],
                                   error="Choose an .eml file or paste the email source."), 400
        if b"\x00" in raw[:4096]:
            return render_template("index.html", csrf_token=session["csrf_token"],
                                   error="That doesn't look like a text email."), 400
        email = parse(raw)
        score, verdict, findings = analyse(email)
        return render_template("result.html", name=name, email=email, score=score, verdict=verdict,
                               findings=findings, width=score // 5 * 5, csrf_token=session["csrf_token"])

    @app.errorhandler(400)
    @app.errorhandler(413)
    def too_bad(err):
        msg = "The file is larger than 1 MB." if err.code == 413 else "The form expired. Reload the page and try again."
        return render_template("index.html", csrf_token=session.get("csrf_token", ""), error=msg), err.code

    return app
