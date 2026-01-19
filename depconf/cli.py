"""CLI entry point for depconf."""

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from depconf import __version__

app = typer.Typer(
    name="depconf",
    help="Dependency confusion reconnaissance tool for security research",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)
console = Console()


def _run_async(coro):
    """Run an async coroutine."""
    return asyncio.get_event_loop().run_until_complete(coro)


async def _process_packages(
    packages,
    target: str,
    output: Optional[Path],
    notify_discord: Optional[str],
    concurrency: int,
    cache_path: Optional[Path],
):
    """Common processing: filter, check registry, report."""
    from depconf.utils.filters import should_skip_package
    from depconf.core.registry import NpmRegistry
    from depconf.core.reporter import classify_finding, print_findings, export_json, send_discord_notification, Finding
    from depconf.utils.cache import PackageCache

    # Filter out known packages
    candidates = [p for p in packages if not should_skip_package(p.name)]

    if not candidates:
        console.print("[yellow]No candidate packages found after filtering.[/yellow]")
        return

    console.print(f"[cyan]Found {len(candidates)} candidate packages to check...[/cyan]")

    # Set up cache
    cache = None
    if cache_path:
        cache = PackageCache(cache_path)

    # Check registry
    findings = []
    async with NpmRegistry(concurrency=concurrency) as registry:
        for pkg in candidates:
            # Check cache first
            if cache:
                cached = cache.get(pkg.name)
                if cached:
                    if not cached["exists"]:
                        findings.append(Finding(
                            name=pkg.name,
                            status="not_found",
                            sources=[pkg.source],
                            confidence=pkg.confidence,
                        ))
                    continue

            info = await registry.check_package(pkg.name)

            # Update cache
            if cache:
                cache.set(pkg.name, info.exists, info.downloads)

            finding = classify_finding(info, pkg.source)
            if finding:
                findings.append(finding)

    # Report
    print_findings(findings, console)

    if output:
        export_json(findings, output, target)
        console.print(f"[green]Results saved to {output}[/green]")

    if notify_discord and findings:
        success = await send_discord_notification(notify_discord, findings, target)
        if success:
            console.print("[green]Discord notification sent.[/green]")
        else:
            console.print("[red]Failed to send Discord notification.[/red]")


@app.callback()
def callback():
    """Dependency confusion reconnaissance tool for security research."""
    pass


@app.command()
def version():
    """Show version."""
    typer.echo(f"depconf {__version__}")


@app.command()
def scan(
    domain: Optional[str] = typer.Option(None, "--domain", "-d", help="Domain to scan"),
    domains_file: Optional[Path] = typer.Option(None, "--domains-file", "-f", help="File with domains (one per line)"),
    timeout: int = typer.Option(30000, "--timeout", "-t", help="Page load timeout in ms"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output JSON file"),
    notify_discord: Optional[str] = typer.Option(None, "--notify-discord", help="Discord webhook URL"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Concurrent registry checks"),
    cache_path: Optional[Path] = typer.Option(
        Path.home() / ".depconf" / "cache.db",
        "--cache-path",
        help="Cache database path"
    ),
):
    """Scan domain(s) for dependency confusion vulnerabilities."""
    from depconf.sources.domain import scan_domain, scan_domains

    if not domain and not domains_file:
        console.print("[red]Error: Provide --domain or --domains-file[/red]")
        raise typer.Exit(1)

    async def run():
        if domain:
            console.print(f"[cyan]Scanning {domain}...[/cyan]")
            packages = await scan_domain(domain, timeout=timeout)
            await _process_packages(packages, domain, output, notify_discord, concurrency, cache_path)
        else:
            domains = [line.strip() for line in domains_file.read_text().splitlines() if line.strip()]
            console.print(f"[cyan]Scanning {len(domains)} domains...[/cyan]")
            results = await scan_domains(domains, timeout=timeout)

            all_packages = []
            for url, packages in results.items():
                all_packages.extend(packages)

            await _process_packages(all_packages, str(domains_file), output, notify_discord, concurrency, cache_path)

    _run_async(run())


@app.command()
def analyze(
    file: Optional[Path] = typer.Option(None, "--file", "-f", help="JS file to analyze"),
    dir: Optional[Path] = typer.Option(None, "--dir", "-d", help="Directory to analyze"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output JSON file"),
    notify_discord: Optional[str] = typer.Option(None, "--notify-discord", help="Discord webhook URL"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Concurrent registry checks"),
    cache_path: Optional[Path] = typer.Option(
        Path.home() / ".depconf" / "cache.db",
        "--cache-path",
        help="Cache database path"
    ),
):
    """Analyze local JS file(s) for dependency confusion vulnerabilities."""
    from depconf.sources.local import analyze_file, analyze_directory

    if not file and not dir:
        console.print("[red]Error: Provide --file or --dir[/red]")
        raise typer.Exit(1)

    if file:
        console.print(f"[cyan]Analyzing {file}...[/cyan]")
        packages = analyze_file(file)
        target = str(file)
    else:
        console.print(f"[cyan]Analyzing directory {dir}...[/cyan]")
        packages = analyze_directory(dir)
        target = str(dir)

    _run_async(_process_packages(packages, target, output, notify_discord, concurrency, cache_path))


@app.command()
def har(
    file: Path = typer.Option(..., "--file", "-f", help="HAR file to parse"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output JSON file"),
    notify_discord: Optional[str] = typer.Option(None, "--notify-discord", help="Discord webhook URL"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Concurrent registry checks"),
    cache_path: Optional[Path] = typer.Option(
        Path.home() / ".depconf" / "cache.db",
        "--cache-path",
        help="Cache database path"
    ),
):
    """Parse HAR file for dependency confusion vulnerabilities."""
    from depconf.sources.har import parse_har_file

    console.print(f"[cyan]Parsing {file}...[/cyan]")
    packages = parse_har_file(file)

    _run_async(_process_packages(packages, str(file), output, notify_discord, concurrency, cache_path))


@app.command()
def github(
    org: str = typer.Option(..., "--org", "-o", help="GitHub organization to scan"),
    token: Optional[str] = typer.Option(None, "--token", "-t", envvar="GITHUB_TOKEN", help="GitHub token"),
    output: Optional[Path] = typer.Option(None, "--output", help="Output JSON file"),
    notify_discord: Optional[str] = typer.Option(None, "--notify-discord", help="Discord webhook URL"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Concurrent registry checks"),
    cache_path: Optional[Path] = typer.Option(
        Path.home() / ".depconf" / "cache.db",
        "--cache-path",
        help="Cache database path"
    ),
):
    """Scan GitHub organization for dependency confusion vulnerabilities."""
    from depconf.sources.github import scan_github_org

    if not token:
        console.print("[red]Error: GitHub token required. Set GITHUB_TOKEN or use --token[/red]")
        raise typer.Exit(1)

    async def run():
        console.print(f"[cyan]Scanning GitHub org: {org}...[/cyan]")
        packages = await scan_github_org(org, token, concurrency=concurrency)
        await _process_packages(packages, f"github:{org}", output, notify_discord, concurrency, cache_path)

    _run_async(run())


if __name__ == "__main__":
    app()
