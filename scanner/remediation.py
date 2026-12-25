"""Centralized remediation snippets (Nginx, Flask, Cookies, CORS, Encoding, Auth)."""

from typing import Dict


HEADER_REMEDIATIONS: Dict[str, Dict[str, str]] = {
    "Content-Security-Policy": {
        "summary": "Define a strict Content-Security-Policy restricting script, style, object, and frame sources.",
        "nginx": (
            "add_header Content-Security-Policy "
            "\"default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'\" always;"
        ),
        "flask": (
            "@app.after_request\n"
            "def set_security_headers(response):\n"
            "    response.headers['Content-Security-Policy'] = (\n"
            "        \"default-src 'self'; script-src 'self'; object-src 'none'; \"\n"
            "        \"frame-ancestors 'none'; base-uri 'self'\"\n"
            "    )\n"
            "    return response"
        ),
    },
    "Strict-Transport-Security": {
        "summary": "Enforce HTTPS using HSTS with a minimum 1-year max-age once TLS is verified on all subdomains.",
        "nginx": (
            "add_header Strict-Transport-Security "
            "\"max-age=31536000; includeSubDomains\" always;"
        ),
        "flask": (
            "@app.after_request\n"
            "def set_hsts(response):\n"
            "    if request.is_secure:\n"
            "        response.headers['Strict-Transport-Security'] = (\n"
            "            'max-age=31536000; includeSubDomains'\n"
            "        )\n"
            "    return response"
        ),
    },
    "X-Frame-Options": {
        "summary": "Prevent clickjacking by denying framing (or pair with CSP frame-ancestors 'none').",
        "nginx": "add_header X-Frame-Options \"DENY\" always;",
        "flask": "response.headers['X-Frame-Options'] = 'DENY'",
    },
    "X-Content-Type-Options": {
        "summary": "Disable MIME-type sniffing so browsers strictly honor the declared Content-Type.",
        "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
        "flask": "response.headers['X-Content-Type-Options'] = 'nosniff'",
    },
    "Referrer-Policy": {
        "summary": "Restrict referrer leakage across origins while preserving same-origin telemetry.",
        "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        "flask": "response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'",
    },
    "Permissions-Policy": {
        "summary": "Explicitly disable sensitive browser features the application does not require.",
        "nginx": "add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;",
        "flask": "response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'",
    },
}

COOKIE_REMEDIATION: Dict[str, str] = {
    "flask": (
        "app.config.update(\n"
        "    SESSION_COOKIE_SECURE=True,\n"
        "    SESSION_COOKIE_HTTPONLY=True,\n"
        "    SESSION_COOKIE_SAMESITE='Lax',  # Use 'Strict' for high-sensitivity flows\n"
        ")\n\n"
        "# For custom cookies:\n"
        "response.set_cookie(\n"
        "    'session_id', token, secure=True, httponly=True, samesite='Lax'\n"
        ")"
    ),
    "nginx": "proxy_cookie_flags ~ secure httponly samesite=lax;",
}

SENSITIVE_PATH_REMEDIATION: Dict[str, str] = {
    "nginx": (
        "# Block access to hidden dotfiles (.env, .git) and backup directories\n"
        "location ~ /\\. {\n"
        "    deny all;\n"
        "    return 404;\n"
        "}\n"
        "location ~* ^/(backup|backups|dump|\\.env) {\n"
        "    deny all;\n"
        "    return 404;\n"
        "}"
    ),
    "architecture": (
        "Store secrets in a secret manager (e.g., Vault, AWS Secrets Manager) or environment "
        "variables outside the web root. Gate OpenAPI/Swagger docs behind authentication in production."
    ),
}

XSS_REMEDIATION: Dict[str, str] = {
    "flask_jinja": (
        "# Always rely on Jinja2 auto-escaping; avoid |safe or Markup() on untrusted input\n"
        "from markupsafe import escape\n\n"
        "@app.route('/search')\n"
        "def search():\n"
        "    query = request.args.get('q', '')\n"
        "    return render_template('search.html', query=query)  # {{ query }} is auto-escaped\n"
        "    # If constructing text manually: f'<p>Results for {escape(query)}</p>'"
    ),
    "defense_in_depth": (
        "Combine context-aware output encoding (HTML, attribute, JS, URL contexts) with "
        "input validation (allowlists) and a strict Content-Security-Policy."
    ),
}

OPEN_REDIRECT_REMEDIATION: Dict[str, str] = {
    "flask": (
        "from urllib.parse import urlparse\n\n"
        "ALLOWED_PATHS = {'/dashboard', '/account', '/home'}\n\n"
        "def is_safe_local_redirect(target: str) -> bool:\n"
        "    parsed = urlparse(target)\n"
        "    return (not parsed.scheme and not parsed.netloc and target.startswith('/')\n"
        "            and not target.startswith('//') and target in ALLOWED_PATHS)\n\n"
        "next_url = request.args.get('next', '/dashboard')\n"
        "return redirect(next_url if is_safe_local_redirect(next_url) else '/dashboard')"
    ),
}

CORS_REMEDIATION: Dict[str, str] = {
    "flask_cors": (
        "from flask_cors import CORS\n\n"
        "# Restrict origins strictly to trusted domains; never pair '*' with credentials\n"
        "CORS(\n"
        "    app,\n"
        "    resources={r'/api/*': {'origins': ['https://app.example.com']}},\n"
        "    supports_credentials=True,\n"
        "    methods=['GET', 'POST', 'PUT', 'DELETE'],\n"
        ")"
    ),
    "nginx": (
        "set $cors_origin \"\";\n"
        "if ($http_origin ~* \"^https://app\\.example\\.com$\") {\n"
        "    set $cors_origin $http_origin;\n"
        "}\n"
        "add_header Access-Control-Allow-Origin $cors_origin always;\n"
        "add_header Vary \"Origin\" always;"
    ),
}

API_AUTH_REMEDIATION: Dict[str, str] = {
    "flask": (
        "from functools import wraps\n"
        "from flask import abort, g\n\n"
        "def require_auth(fn):\n"
        "    @wraps(fn)\n"
        "    def wrapper(*args, **kwargs):\n"
        "        if not getattr(g, 'authenticated_user', None):\n"
        "            abort(401, description='Authentication required')\n"
        "        return fn(*args, **kwargs)\n"
        "    return wrapper\n\n"
        "@app.route('/api/users')\n"
        "@require_auth\n"
        "def list_users():\n"
        "    # Enforce role-based authorization & return minimal DTO fields (no secrets/PII)\n"
        "    ..."
    ),
}
