"""Output formatting and reporting."""

import json
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

import aiohttp
from rich.console import Console
from rich.table import Table

from depconf.core.registry import PackageInfo


@dataclass
class Finding:
    """A dependency confusion finding."""
    name: str
    status: str  # "not_found", "low_downloads", "suspicious"
    sources: list[str]
    confidence: float
    downloads: Optional[int] = None
    details: Optional[dict] = None


# Threshold for "low downloads" - packages below this are suspicious
LOW_DOWNLOAD_THRESHOLD = 100


def classify_finding(info: PackageInfo, source: str) -> Optional[Finding]:
    """Classify a registry check result into a finding (or None if not interesting)."""
    if not info.exists:
        return Finding(
            name=info.name,
            status="not_found",
            sources=[source],
            confidence=1.0,
        )

    if info.downloads is not None and info.downloads < LOW_DOWNLOAD_THRESHOLD:
        return Finding(
            name=info.name,
            status="low_downloads",
            sources=[source],
            confidence=0.7,
            downloads=info.downloads,
        )

    # Package exists and has healthy downloads - not a finding
    return None


def format_console_table(findings: list[Finding]) -> Table:
    """Create a Rich table for console output."""
    table = Table(title="Dependency Confusion Findings")

    table.add_column("Package", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold")
    table.add_column("Confidence", justify="right")
    table.add_column("Source", style="dim")

    for finding in findings:
        status_style = "red" if finding.status == "not_found" else "yellow"
        status_text = finding.status.upper().replace("_", " ")

        if finding.status == "low_downloads" and finding.downloads is not None:
            status_text = f"LOW DL ({finding.downloads}/wk)"

        table.add_row(
            finding.name,
            f"[{status_style}]{status_text}[/{status_style}]",
            f"{finding.confidence:.0%}",
            finding.sources[0] if finding.sources else "-",
        )

    return table


def print_findings(findings: list[Finding], console: Optional[Console] = None) -> None:
    """Print findings to console."""
    if console is None:
        console = Console()

    if not findings:
        console.print("[green]No dependency confusion vulnerabilities found.[/green]")
        return

    table = format_console_table(findings)
    console.print(table)

    not_found = sum(1 for f in findings if f.status == "not_found")
    low_dl = sum(1 for f in findings if f.status == "low_downloads")

    console.print()
    console.print(f"[bold]Summary:[/bold] {not_found} unregistered, {low_dl} low downloads")


def export_json(
    findings: list[Finding],
    output_path: Path,
    target: str,
) -> None:
    """Export findings to JSON file."""
    data = {
        "scan_time": datetime.now().isoformat(),
        "target": target,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }

    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)


async def send_discord_notification(
    webhook_url: str,
    findings: list[Finding],
    target: str,
) -> bool:
    """Send findings to Discord webhook."""
    if not findings:
        return True

    not_found = [f for f in findings if f.status == "not_found"]

    embed = {
        "title": "Dependency Confusion Findings",
        "color": 0xFF0000 if not_found else 0xFFFF00,
        "fields": [
            {"name": "Target", "value": target, "inline": True},
            {"name": "Total Findings", "value": str(len(findings)), "inline": True},
            {"name": "Unregistered", "value": str(len(not_found)), "inline": True},
        ],
        "timestamp": datetime.now().isoformat(),
    }

    if not_found:
        pkg_list = "\n".join(f"- `{f.name}`" for f in not_found[:10])
        if len(not_found) > 10:
            pkg_list += f"\n... and {len(not_found) - 10} more"
        embed["fields"].append({
            "name": "Unregistered Packages",
            "value": pkg_list,
            "inline": False,
        })

    payload = {"embeds": [embed]}

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(webhook_url, json=payload) as response:
                return response.status == 204
    except Exception:
        return False
