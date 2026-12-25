"""Local-only Flask dashboard for viewing WebSentry JSON scan reports.

Bound strictly to 127.0.0.1 to prevent public exposure. Read-only viewer:
does not expose an unrestricted remote scanning endpoint.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, render_template, request

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports" / "output"

app = Flask(__name__)


def _list_reports() -> List[Path]:
    if not REPORTS_DIR.exists():
        return []
    return sorted(REPORTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def _load_report(filename: str | None) -> tuple[Dict[str, Any] | None, str | None]:
    reports = _list_reports()
    if not reports:
        return None, None

    target_path = reports[0]
    if filename:
        # Prevent path traversal by matching exact basename against known report files
        for candidate in reports:
            if candidate.name == filename:
                target_path = candidate
                break

    with target_path.open("r", encoding="utf-8") as fh:
        return json.load(fh), target_path.name


@app.after_request
def add_dashboard_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/")
def index():
    reports = [p.name for p in _list_reports()]
    selected = request.args.get("report")
    report_data, active_name = _load_report(selected)
    return render_template(
        "index.html",
        reports=reports,
        active_report=active_name,
        data=report_data,
    )


if __name__ == "__main__":
    # Explicitly bound to loopback only
    app.run(host="127.0.0.1", port=8080, debug=False)
