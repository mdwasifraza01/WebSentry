"""Intentionally vulnerable LOCAL Flask lab application for WebSentry validation.

Runs strictly on 127.0.0.1:5000 with synthetic dummy data only.
Do NOT deploy this application publicly.
"""

from __future__ import annotations

from flask import Flask, jsonify, make_response, redirect, request

app = Flask(__name__)


@app.route("/")
def index():
    q = request.args.get("q")
    next_url = request.args.get("next")

    # Intentional open redirect vulnerability for Module 4 testing
    if next_url:
        return redirect(next_url, code=302)

    # Intentional unescaped reflection for Module 4 indicator testing (synthetic lab only)
    body = f"<html><body><h1>WebSentry Local Lab</h1>"
    if q:
        body += f'<div class="search" data-query="{q}">Search term: {q}</div>'
    body += "<p>Use this localhost app to validate WebSentry findings and fixes.</p></body></html>"

    resp = make_response(body, 200)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    # Intentional insecure cookie (missing HttpOnly, Secure, SameSite) for Module 2 testing
    resp.set_cookie("session_id", "SYNTHETIC_LAB_SESSION_TOKEN", httponly=False, secure=False)
    # Deliberately omits CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
    return resp


@app.route("/.env")
def fake_env():
    # Synthetic placeholder only — never contains real secrets
    return "APP_ENV=lab_demo\nDUMMY_PLACEHOLDER=not_a_real_secret\n", 200, {"Content-Type": "text/plain"}


@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /backup\n", 200, {"Content-Type": "text/plain"}


@app.route("/swagger.json")
def swagger():
    return jsonify({"openapi": "3.0.0", "info": {"title": "Lab API", "version": "1.0.0"}, "paths": {}})


@app.route("/api/users", methods=["GET", "OPTIONS"])
def api_users():
    origin = request.headers.get("Origin", "")
    # Synthetic mock record demonstrating overly broad CORS & unauthenticated PII/token field names
    resp = jsonify([{"id": 1, "username": "alice_demo", "email": "alice@example.invalid", "api_key": "FAKE_DEMO_KEY"}])
    if origin:
        # Intentionally mirrors untrusted origin with credentials for Module 5 testing
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Allow"] = "GET, POST, PUT, DELETE, OPTIONS"
    return resp


@app.route("/api/health", methods=["GET"])
def api_health():
    resp = jsonify({"status": "ok"})
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
