"""SAST LLM Agent — CLI Entry Point."""

import logging
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from src.agent.scanner import SASTScanner
from src.reporters.sarif import SarifReporter

# Disable legacy windows rendering to prevent UnicodeEncodeError on CP1251 terminals
console = Console(legacy_windows=False)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)


@click.command()
@click.option(
    "--api",
    default=None,
    help="LM Studio / llama.cpp API endpoint. If not provided, uses LLM_API_URL or OPENAI_BASE_URL.",
)
@click.option(
    "--src",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    required=True,
    help="Source directory to scan.",
)
@click.option(
    "--out",
    type=click.Path(dir_okay=False),
    default="./reports/sarif-report.json",
    help="Output path for SARIF report.",
)
@click.option(
    "--confidence",
    type=click.FloatRange(0.0, 1.0),
    default=0.7,
    help="Minimum confidence threshold (default: 0.7).",
)
@click.option(
    "--concurrency",
    type=click.IntRange(1, 32),
    default=6,
    help="Max parallel LLM requests.",
)
def main(api: str, src: str, out: str, confidence: float, concurrency: int):
    """Run SAST analysis on a source directory using local LLM."""
    console.print(f"[bold cyan]SAST LLM Agent[/bold cyan] - scanning [green]{src}[/green]")

    # Initialize scanner
    scanner = SASTScanner(
        api_url=api,
        confidence_threshold=confidence,
        concurrency=concurrency,
    )

    # Run scan
    vulnerabilities = scanner.scan_directory(Path(src))

    if not vulnerabilities:
        console.print("[green][OK] No high-confidence vulnerabilities found.[/green]")
    else:
        # Display summary table
        table = Table(title="Vulnerability Summary")
        table.add_column("CWE", style="cyan")
        table.add_column("OWASP", style="magenta")
        table.add_column("Severity", justify="center", style="bold red")
        table.add_column("Lines", justify="center")
        table.add_column("Confidence", justify="right")

        for v in sorted(vulnerabilities, key=lambda x: x.confidence, reverse=True):
            table.add_row(
                v.cwe_id,
                v.owasp_category.replace("_", " "),
                v.severity,
                f"{v.line_start}-{v.line_end}",
                f"{v.confidence:.2f}",
            )

        console.print(table)

    # Generate SARIF report
    reporter = SarifReporter(Path(out))
    reporter.generate(vulnerabilities)
    console.print(f"[bold green]Report saved -> {out}[/bold green]")


if __name__ == "__main__":
    main()