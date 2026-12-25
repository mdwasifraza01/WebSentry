# WebSentry — Automated Web & API Vulnerability Scanner

WebSentry is a modular, safe-by-default Python security assessment tool designed to identify common HTTP, cookie, sensitive path exposure, reflected input, open redirect, and REST API/CORS misconfigurations across **authorized lab environments**.

![WebSentry Dashboard](docs/dashboard.png)

> **Ethical Use Only:** Scan only `localhost` / lab targets (e.g., the included local Flask test app, OWASP Juice Shop, or DVWA) or systems for which you have explicit written permission. WebSentry enforces safe mode by default, rate limiting, timeouts, same-origin redirect blocking, and an explicit authorization confirmation gate.

## Architecture

```mermaid
flowchart LR
    CLI["CLI (main.py)"] --> Engine["scanner_engine.py"]
    Engine --> Client["SafeHTTPClient (http_client.py)"]
    Client --> H["headers.py"]
    Client --> C["cookies.py"]
    Client --> S["sensitive_paths.py"]
    Client --> X["xss_redirect.py"]
    Client --> A["api_security.py"]
    H & C & S & X & A --> M["Finding Model + Remediation Engine"]
    M --> R["report_generator.py"]
    R --> T["Rich Terminal Table"]
    R --> Out["JSON / CSV Reports"]
    Out --> D["Local Flask Dashboard (127.0.0.1:8080)"]
```

## Detection Modules

| Module | Checks | OWASP Top 10 (2021) | Safety Controls |
|---|---|---|---|
| `headers.py` | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | A05 (Direct) | Passive header inspection |
| `cookies.py` | `HttpOnly`, `Secure`, `SameSite` flags | A07 (Related) | Redacts cookie values in evidence |
| `sensitive_paths.py` | `/.env`, `/.git/config`, `/robots.txt`, `/backup`, `/swagger.json`, `/openapi.json` | A01 / A05 | Header-only checks + randomized soft-404 baseline |
| `xss_redirect.py` | Reflected input markers & open redirect `Location` headers | A03 (Direct) / A01 (Related) | Harmless alphanumeric probes & RFC 2606 `.invalid` marker only |
| `api_security.py` | CORS ACAO/ACAC, `OPTIONS` methods, unauthenticated sensitive JSON key names | A01 / A05 | Never records values, never bypasses auth |

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

### 1. Run against the bundled local Flask test app
In terminal 1:
```bash
python3 test_app/app.py
```

In terminal 2:
```bash
python3 main.py http://127.0.0.1:5000
```

Flags:
- `--timeout 8.0` — per-request timeout in seconds
- `--delay 0.25` — minimum delay between requests
- `--output-dir reports/output` — export directory for JSON/CSV
- `--insecure` — disable TLS cert checks only for self-signed local lab certificates
- `--confirm-authorized` — bypass interactive prompt in automated local CI tests

### 2. Launch the local-only dashboard
```bash
python3 dashboard/app.py
```
Open `http://127.0.0.1:8080` in your browser. The dashboard binds strictly to loopback (`127.0.0.1`) and operates as a read-only viewer for JSON reports.

### 3. Validate against OWASP Juice Shop or DVWA
```bash
# Example local Docker lab (OWASP Juice Shop)
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python3 main.py http://127.0.0.1:3000
```
- **What to expect:** Missing CSP/HSTS/Permissions-Policy (headers module), wildcard CORS or API schema exposure (`/api`, `/swagger.json`), and potential open-redirect or reflected parameters depending on the endpoint.
- **Manual verification:** Confirm headers with `curl -I http://127.0.0.1:3000`, inspect `Set-Cookie` in browser DevTools → Network, and check `OPTIONS` responses with `curl -i -X OPTIONS <url>`.
- **False positives:** SPA catch-all routes return HTTP `200 text/html` for unknown paths; WebSentry filters these using a randomized baseline probe and marks HTML responses for dotfiles as `Inconclusive`.
- **Retesting fixes:** Apply the provided Nginx/Flask snippets, restart the service, and re-run WebSentry to confirm findings clear.

### 4. Run Tests
```bash
pytest -v
# or without pytest:
python3 -m unittest discover -s tests -v
```

## Limitations & Future Improvements
- Does not execute JavaScript, so DOM-based XSS and single-page client-side redirects are out of scope.
- Authenticated scanning (synthetic test accounts/JWTs) and OAuth/OIDC checks are planned future modules.
- Does not perform fuzzing, brute-forcing, or destructive exploitation by design.
