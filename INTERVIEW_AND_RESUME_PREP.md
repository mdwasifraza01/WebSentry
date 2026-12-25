# WebSentry — Resume & PayPal AppSec Interview Prep

## 1. Three Strong Resume Bullet Points
- **Engineered WebSentry**, a modular Python web and REST API security scanner (`httpx`, `BeautifulSoup`, `Flask`, `Rich`, `Pytest`) implementing 5 OWASP Top 10 (2021)-mapped modules across HTTP security headers, cookie flags, sensitive path exposure, safe reflection/open-redirect indicators, and CORS/API posture.
- **Built defense-in-depth safety controls and false-positive reduction**, including a randomized soft-404 baseline diffing engine, header-only sensitive file probing, secret-value redaction in evidence logs, same-origin redirect blocking, rate limiting, and explicit authorization gates.
- **Delivered actionable triage and remediation workflows** with severity rationales, JSON/CSV report exports, automated unit tests, and a loopback-bound dark-theme Flask dashboard featuring copy-pasteable Nginx, Flask, Cookie, and CORS fixes.

## 2. 60-Second Project Explanation
> "I built **WebSentry**, a modular Python web and REST API security assessment tool designed around how real AppSec teams triage misconfigurations—not just throwing payloads at a URL. It runs five non-destructive modules covering HTTP security headers, cookie attributes, sensitive path exposure, reflected input and open redirect indicators, and REST API/CORS posture.
>
> What makes it production-minded is the engineering behind it: all modules share a safe rate-limited `httpx` client that blocks external redirects and enforces timeouts; sensitive-path checks use header-only streaming and a randomized soft-404 baseline to avoid SPA false positives; and cookie/JSON analyzers redact secret values so reports never leak sensitive data. Every finding maps to OWASP Top 10 (2021) with a severity rationale and exact Nginx/Flask remediation snippets, exported to JSON, CSV, and a local-only Flask dashboard."

## 3. Ten Technical Interview Questions & Answers
1. **Why distinguish `Direct` vs. `Related` OWASP Top 10 mappings?**
   Direct mappings describe the vulnerability class itself (e.g., missing CSP → A05 Security Misconfiguration), whereas related mappings indicate defense-in-depth controls tied to a broader risk (e.g., missing `HttpOnly` cookie flag increases A07/A03 session risk without being an authentication bypass by itself).
2. **How do you reduce false positives on `/.env` or `/.git/config` checks?**
   Send a randomized non-existent path first to capture the server's soft-404/SPA catch-all status, `Content-Type`, and `Content-Length`. Any path returning identical baseline characteristics is suppressed; dotfile paths returning `text/html` are downgraded to `Inconclusive`.
3. **Why is `Access-Control-Allow-Origin: *` alone not always High severity?**
   Without `Access-Control-Allow-Credentials: true`, browsers block credentialed cross-origin reads, so wildcard ACAO is fine for truly public read-only data (like `/api/health`). Risk jumps to High when arbitrary origins are echoed *with* credentials.
4. **Why test `Vary: Origin` when reflecting CORS origins?**
   Without `Vary: Origin`, shared CDNs or caching proxies can cache the CORS response for one origin and serve it to another, causing unpredictable cross-origin access or broken apps.
5. **What is the difference between `HttpOnly`, `Secure`, and `SameSite`?**
   `HttpOnly` blocks JS access (`document.cookie`), limiting XSS session theft. `Secure` restricts cookies to HTTPS, preventing plaintext interception. `SameSite` (`Lax`/`Strict`) prevents cookies from being attached on cross-site requests, mitigating CSRF.
6. **Why avoid executing JavaScript payloads in an automated scanner?**
   Automated destructive or active JS payloads risk unintended state changes, broken UX, or policy violations. Harmless alphanumeric markers plus encoding probes detect unsafe reflection safely, then hand off for controlled manual verification.
7. **How does `X-Frame-Options` relate to CSP `frame-ancestors`?**
   `frame-ancestors 'none'` supersedes `X-Frame-Options: DENY` in modern browsers and supports multiple origins; WebSentry avoids flagging missing `X-Frame-Options` when `frame-ancestors` is already configured.
8. **Why bind the Flask dashboard strictly to `127.0.0.1` and exclude a remote scan endpoint?**
   Exposing an unrestricted scanner turns your tool into an SSRF/abuse proxy against third-party hosts. Keeping the viewer local and read-only prevents misuse and eliminates traversal risks by matching exact basenames.
9. **How do you validate open redirects safely without hitting attacker domains?**
   Supply a non-routable RFC 2606 `.invalid` test URL (`https://example.invalid/...`) with `follow_redirects=False` and inspect the HTTP `Location` response header for the echoed hostname.
10. **Why redact cookie values and JSON field values in scan reports?**
    Scan reports are often shared in tickets or CI artifacts. Storing raw tokens turns the vulnerability report itself into a secret-leak vector.

## 4. Five Scenario-Based AppSec Questions
1. **A payment API team pushes back on fixing `Access-Control-Allow-Origin` reflection because their API uses cookies.** → Explain that reflecting arbitrary `Origin` with `ACAC: true` lets any malicious page a logged-in user visits initiate authenticated reads of sensitive API data. Propose an exact origin allowlist + `Vary: Origin` + CSRF protection check.
2. **A single-page React app returns `200 OK` for `/.env`. How do you confirm whether it's real?** → Compare status/length/MIME against a random nonexistent route; check `Content-Type` (`text/html` usually means `index.html` fallback), and manually inspect the first bytes only in an authorized environment without saving secrets.
3. **Engineering asks why missing `Permissions-Policy` is Informational while missing `HttpOnly` on `session_id` is Medium.** → Risk = likelihood × impact. Missing `HttpOnly` materially elevates session hijacking blast radius whenever an XSS occurs; missing `Permissions-Policy` is hardening with low standalone exploitability.
4. **How would you integrate WebSentry into CI/CD safely?** → Run against ephemeral staging/review environments with `--confirm-authorized`, fail builds only on *Confirmed* High/Critical findings, store JSON artifacts with retention policies, and suppress noisy Informational rules via baseline config.
5. **An endpoint returns `302 Location: https://evil.com` only when `next=` uses a double-slash `//evil.com`. How do you catch and fix it?** → Parse the URL server-side, reject any non-empty `scheme` or `netloc`, reject leading `//`, and ideally match `next` against a strict allowlist of relative application paths.

## 5. How WebSentry Maps to PayPal Application & API Security
PayPal operates high-trust financial web apps and massive REST API ecosystems where:
- **Session & cookie integrity** (`HttpOnly`, `Secure`, `SameSite`) protects customer accounts from hijacking and CSRF.
- **Strict CORS policies** prevent malicious third-party sites from issuing credentialed cross-origin reads against payment/account APIs.
- **Open redirect prevention** is critical to stop phishing abuse on trusted PayPal login/OAuth callback URLs.
- **Secret hygiene & dotfile protection** prevents credential or API-key exposure across microservices.
- **Risk-calibrated triage & exact remediation** mirrors how AppSec engineers partner with developers to ship fast, verified fixes instead of dumping raw scanner noise.
