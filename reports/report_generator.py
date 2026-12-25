"""Report generation engine for terminal tables, JSON, and CSV exports."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from scanner.models import ScanResult

SEVERITY_COLORS = {
    "Critical": "bold red",
    "High": "red",
    "Medium": "yellow",
    "Low": "cyan",
    "Informational": "dim white",
}


def render_terminal_report(result: ScanResult, console: Console | None = None) -> None:
    """Display a clean Rich summary table and severity distribution in the terminal."""
    out = console or Console()

    counts = result.severity_counts()
    summary_text = (
        f"[bold]Target:[/bold] {result.target_url}\n"
        f"[bold]Safe Mode:[/bold] {result.safe_mode}  |  "
        f"[bold]Requests Sent:[/bold] {result.requests_sent}  |  "
        f"[bold]Total Findings:[/bold] {len(result.findings)}\n"
        f"[bold red]Critical:[/bold red] {counts['Critical']}  "
        f"[red]High:[/red] {counts['High']}  "
        f"[yellow]Medium:[/yellow] {counts['Medium']}  "
        f"[cyan]Low:[/cyan] {counts['Low']}  "
        f"[dim]Info:[/dim] {counts['Informational']}"
    )
    out.print(Panel(summary_text, title="WebSentry Scan Summary", border_style="bright_blue"))

    if result.errors:
        for err in result.errors:
            out.print(f"[bold red]Error:[/bold red] {err}")

    if not result.findings:
        out.print("[green]No security findings detected under current safe checks.[/green]")
        return

    table = Table(title="Vulnerability Findings", show_lines=True, header_style="bold cyan")
    table.add_column("Vulnerability", style="white", overflow="fold")
    table.add_column("OWASP Mapping", style="magenta", overflow="fold")
    table.add_column("Severity", justify="center")
    table.add_column("Status", style="green", overflow="fold")

    for finding in result.findings:
        sev_style = SEVERITY_COLORS.get(finding.severity, "white")
        owasp_label = f"{finding.owasp_category.split(' ')[0]} ({finding.owasp_mapping_type})"
        table.add_row(
            finding.vulnerability,
            owasp_label,
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.status,
        )

    out.print(table)


def export_json(result: ScanResult, output_path: Path) -> Path:
    """Export full structured scan results to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        json.dump(result.to_dict(), fh, indent=2)
    return output_path


def export_csv(result: ScanResult, output_path: Path) -> Path:
    """Export flattened findings table to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "vulnerability",
        "affected_url",
        "module",
        "owasp_category",
        "owasp_mapping_type",
        "severity",
        "severity_rationale",
        "status",
        "evidence",
        "technical_explanation",
        "business_impact",
        "remediation",
        "references",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for finding in result.findings:
            writer.writerow(finding.to_flat_dict())
    return output_path


def export_reports(result: ScanResult, output_dir: Path, prefix: str = "websentry") -> Tuple[Path, Path]:
    """Export both JSON and CSV reports with a UTC timestamp."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = export_json(result, output_dir / f"{prefix}_{stamp}.json")
    csv_path = export_csv(result, output_dir / f"{prefix}_{stamp}.csv")
    return json_path, csv_path
