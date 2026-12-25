"""WebSentry CLI entry point."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from rich.console import Console

from config.settings import DEFAULT_RATE_LIMIT_DELAY, DEFAULT_TIMEOUT_SECONDS, ScanConfig
from reports.report_generator import export_reports, render_terminal_report
from scanner.scanner_engine import is_local_target, run_scan, validate_target_url


def configure_logging(log_dir: Path) -> Path:
    """Configure structured file logging for scan audit trails."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "websentry.log"
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        handlers=[logging.FileHandler(log_file, encoding="utf-8")],
    )
    return log_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websentry",
        description=(
            "WebSentry — Safe, authorized web application & REST API security scanner. "
            "Use ONLY on localhost or environments with explicit written authorization."
        ),
    )
    parser.add_argument("target", help="Authorized target URL (e.g., http://127.0.0.1:5000)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_RATE_LIMIT_DELAY,
        help=f"Delay between requests in seconds (default: {DEFAULT_RATE_LIMIT_DELAY})",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports/output"),
        help="Directory for JSON and CSV reports (default: reports/output)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (use only for local self-signed lab certs)",
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Explicitly confirm you own or have written authorization to scan the target",
    )
    return parser


def confirm_authorization(target_url: str, preconfirmed: bool, console: Console) -> bool:
    """Require explicit user confirmation before scanning any target."""
    if preconfirmed:
        return True
    locality = "local lab target" if is_local_target(target_url) else "NON-LOCAL target"
    console.print(
        f"[bold yellow]Authorization Check:[/bold yellow] Target [bold]{target_url}[/bold] "
        f"detected as [bold]{locality}[/bold]."
    )
    try:
        answer = input(
            "Do you confirm you own or have explicit permission to assess this target? (yes/no): "
        ).strip().lower()
    except EOFError:
        return False
    return answer in {"yes", "y"}


def main(argv: list[str] | None = None) -> int:
    console = Console()
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        target_url = validate_target_url(args.target)
    except ValueError as exc:
        console.print(f"[bold red]Invalid URL:[/bold red] {exc}")
        return 2

    if not confirm_authorization(target_url, args.confirm_authorized, console):
        console.print("[red]Scan aborted: explicit authorization not confirmed.[/red]")
        return 1

    log_file = configure_logging(Path("logs"))
    config = ScanConfig(
        target_url=target_url,
        safe_mode=True,
        timeout=max(1.0, args.timeout),
        rate_limit_delay=max(0.05, args.delay),
        authorized=True,
        verify_tls=not args.insecure,
    )

    console.print(f"[bold cyan]Starting WebSentry safe scan against {target_url}[/bold cyan]")
    result = run_scan(config, progress_callback=lambda msg: console.print(f"  • {msg}"))

    render_terminal_report(result, console=console)
    json_path, csv_path = export_reports(result, args.output_dir)

    console.print(f"\n[bold green]Reports exported:[/bold green]")
    console.print(f"  • JSON: {json_path}")
    console.print(f"  • CSV:  {csv_path}")
    console.print(f"  • Log:  {log_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
