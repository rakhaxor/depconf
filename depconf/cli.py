"""CLI entry point for depconf."""

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Optional

import typer
import yaml
from rich.console import Console

from depconf import __version__

HELP_TEXT = """Dependency confusion reconnaissance tool for security research.

Scans for npm packages referenced in code but not registered on npmjs.com.
These could be vulnerable to dependency confusion attacks.

Quick Start:

  depconf install-tools          # Install subfinder & httpx (requires Go)
  depconf recon -d example.com   # Full recon on a domain

Examples:

  Scan a website for packages in bundled JS:
    depconf scan --domain example.com

  Scan multiple domains from a file:
    depconf scan --domains-file targets.txt

  Full recon (subdomains + alive check + scan):
    depconf recon --domain example.com
    depconf recon --domain example.com --max-subs 100

  Analyze local JavaScript files:
    depconf analyze --file bundle.js
    depconf analyze --dir ./dist

  Parse a HAR file (from browser devtools):
    depconf har --file recording.har

  Scan a GitHub organization:
    depconf github --org acme-corp

  Save results to JSON:
    depconf scan --domain example.com --output results.json
"""

app = typer.Typer(
    name="depconf",
    help=HELP_TEXT,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)
console = Console()


def _get_github_token() -> Optional[str]:
    """Try to get GitHub token from various sources."""
    # Try gh auth token command (newer gh versions)
    try:
        result = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (subprocess.SubprocessError, FileNotFoundError):
        pass

    # Try gh CLI config file
    gh_config = Path.home() / ".config" / "gh" / "hosts.yml"
    if gh_config.exists():
        try:
            data = yaml.safe_load(gh_config.read_text())
            if data and "github.com" in data:
                token = data["github.com"].get("oauth_token")
                if token:
                    return token.strip()
        except Exception:
            pass

    return None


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


@app.command(name="install-tools")
def install_tools():
    """Install required external tools (subfinder, httpx).

    Methods (in order of preference):
    1. Go install (requires Go 1.21+)
    2. Download pre-built binaries
    3. Manual instructions
    """
    import platform
    import urllib.request
    import zipfile
    import tarfile
    import io

    # Detect system
    system = platform.system().lower()
    machine = platform.machine().lower()

    # Map architecture names
    arch_map = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    arch = arch_map.get(machine, machine)

    console.print(f"[cyan]System: {system}/{arch}[/cyan]")

    # Check Go version
    go_version = None
    try:
        result = subprocess.run(["go", "version"], capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            # Parse version like "go version go1.18.1 linux/amd64"
            parts = result.stdout.split()
            if len(parts) >= 3:
                ver = parts[2].replace("go", "")
                go_version = tuple(int(x) for x in ver.split(".")[:2])
                console.print(f"[cyan]Go version: {ver}[/cyan]")
    except Exception:
        pass

    use_go = go_version and go_version >= (1, 21)

    if use_go:
        console.print("[green]Using Go install method[/green]")
        _install_via_go()
    else:
        if go_version:
            console.print(f"[yellow]Go {go_version[0]}.{go_version[1]} is too old (need 1.21+)[/yellow]")
        console.print("[cyan]Downloading pre-built binaries...[/cyan]")
        _install_via_binary(system, arch)


def _install_via_go():
    """Install tools using go install."""
    import shutil

    tools = [
        ("subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
        ("httpx", "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ]

    for name, package in tools:
        # Check if already installed
        if shutil.which(name):
            console.print(f"[green]✓ {name} already installed[/green]")
            continue

        console.print(f"[cyan]Installing {name}...[/cyan]")
        try:
            result = subprocess.run(
                ["go", "install", "-v", package],
                capture_output=True,
                text=True,
                timeout=300,
            )
            if result.returncode == 0:
                console.print(f"[green]✓ {name} installed[/green]")
            else:
                console.print(f"[red]✗ Failed to install {name}[/red]")
                console.print(result.stderr)
        except subprocess.TimeoutExpired:
            console.print(f"[red]✗ Timeout installing {name}[/red]")

    console.print()
    console.print("[green]Make sure ~/go/bin is in your PATH:[/green]")
    console.print("  export PATH=$PATH:~/go/bin")


def _install_via_binary(system: str, arch: str):
    """Install tools by downloading pre-built binaries."""
    import urllib.request
    import zipfile
    import json
    import io
    import shutil

    bin_dir = Path.home() / ".local" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    tools = ["subfinder", "httpx"]

    for name in tools:
        # Check if already installed
        if shutil.which(name):
            console.print(f"[green]✓ {name} already installed[/green]")
            continue
        console.print(f"[cyan]Downloading {name}...[/cyan]")

        try:
            # Get latest release info from GitHub API
            api_url = f"https://api.github.com/repos/projectdiscovery/{name}/releases/latest"
            with urllib.request.urlopen(api_url, timeout=30) as response:
                release_info = json.loads(response.read())

            # Find the right asset for this platform
            target_pattern = f"{system}_{arch}.zip"
            download_url = None

            for asset in release_info.get("assets", []):
                asset_name = asset.get("name", "").lower()
                if target_pattern in asset_name:
                    download_url = asset.get("browser_download_url")
                    break

            if not download_url:
                console.print(f"[red]✗ No binary found for {system}/{arch}[/red]")
                console.print(f"[yellow]Manual install: https://github.com/projectdiscovery/{name}/releases[/yellow]")
                continue

            # Download the binary
            console.print(f"[dim]Downloading from {download_url}[/dim]")
            with urllib.request.urlopen(download_url, timeout=120) as response:
                data = response.read()

            # Extract
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                extracted = False
                for member in zf.namelist():
                    # Look for the binary (no extension on Linux)
                    if member == name or member.endswith(f"/{name}"):
                        binary_data = zf.read(member)
                        binary_path = bin_dir / name
                        binary_path.write_bytes(binary_data)
                        binary_path.chmod(0o755)
                        console.print(f"[green]✓ {name} installed to {binary_path}[/green]")
                        extracted = True
                        break

                if not extracted:
                    console.print(f"[red]✗ Could not find {name} binary in archive[/red]")

        except urllib.error.HTTPError as e:
            console.print(f"[red]✗ Failed to download {name}: {e}[/red]")
            console.print(f"[yellow]Manual install: https://github.com/projectdiscovery/{name}/releases[/yellow]")
        except Exception as e:
            console.print(f"[red]✗ Failed to install {name}: {e}[/red]")
            console.print(f"[yellow]Manual install: https://github.com/projectdiscovery/{name}/releases[/yellow]")

    console.print()
    console.print(f"[green]Tools installed to: {bin_dir}[/green]")
    console.print()
    if str(bin_dir) not in os.environ.get("PATH", ""):
        console.print("[yellow]Add to PATH:[/yellow]")
        console.print(f"  export PATH=$PATH:{bin_dir}")
        console.print()
    console.print("Verify with:")
    console.print("  subfinder -version")
    console.print("  httpx -version")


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
    token: Optional[str] = typer.Option(None, "--token", "-t", envvar="GITHUB_TOKEN", help="GitHub token (auto-detected from gh CLI if not provided)"),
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

    # Try to get token from various sources
    if not token:
        token = _get_github_token()
        if token:
            console.print("[dim]Using GitHub token from gh CLI[/dim]")

    # If still no token, prompt the user
    if not token:
        console.print("[yellow]No GitHub token found. You can:[/yellow]")
        console.print("  1. Install gh CLI and run: gh auth login")
        console.print("  2. Set GITHUB_TOKEN environment variable")
        console.print("  3. Use --token flag")
        console.print()
        token = typer.prompt("Enter GitHub token (or press Ctrl+C to cancel)", hide_input=True)
        if not token:
            raise typer.Exit(1)

    async def run():
        console.print(f"[cyan]Scanning GitHub org: {org}...[/cyan]")
        packages = await scan_github_org(org, token, concurrency=concurrency)
        await _process_packages(packages, f"github:{org}", output, notify_discord, concurrency, cache_path)

    _run_async(run())


def _check_tool(name: str) -> bool:
    """Check if a tool is available in PATH."""
    try:
        if name == "httpx":
            # ProjectDiscovery httpx uses -version, not --version
            result = subprocess.run(
                ["httpx", "-version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            # Check it's the ProjectDiscovery version (contains "projectdiscovery")
            return "projectdiscovery" in result.stdout.lower() or "projectdiscovery" in result.stderr.lower()
        else:
            subprocess.run([name, "--version"], capture_output=True, timeout=5)
            return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


@app.command()
def recon(
    domain: str = typer.Option(..., "--domain", "-d", help="Target domain for full recon"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output JSON file"),
    notify_discord: Optional[str] = typer.Option(None, "--notify-discord", help="Discord webhook URL"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Concurrent registry checks"),
    timeout: int = typer.Option(30000, "--timeout", "-t", help="Page load timeout in ms"),
    max_subs: int = typer.Option(50, "--max-subs", "-m", help="Max subdomains to scan (0 for all)"),
    cache_path: Optional[Path] = typer.Option(
        Path.home() / ".depconf" / "cache.db",
        "--cache-path",
        help="Cache database path"
    ),
):
    """Full recon: enumerate subdomains, check alive, scan for dependency confusion.

    Requires: subfinder (go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)
    Optional: httpx for alive check (go install github.com/projectdiscovery/httpx/cmd/httpx@latest)

    Example:
      depconf recon --domain example.com
      depconf recon --domain example.com --max-subs 100
    """
    from depconf.sources.domain import scan_domains

    # Check for required tools
    has_subfinder = _check_tool("subfinder")
    has_httpx = _check_tool("httpx")

    if not has_subfinder:
        console.print("[red]Error: subfinder not found.[/red]")
        console.print("Run: depconf install-tools")
        console.print("Or manually: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
        raise typer.Exit(1)

    # Step 1: Enumerate subdomains
    console.print(f"[cyan]Enumerating subdomains for {domain}...[/cyan]")
    try:
        subfinder_result = subprocess.run(
            ["subfinder", "-d", domain, "-silent"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        subdomains = [s.strip() for s in subfinder_result.stdout.strip().split("\n") if s.strip()]
    except subprocess.TimeoutExpired:
        console.print("[red]Subfinder timed out[/red]")
        raise typer.Exit(1)

    if not subdomains:
        console.print("[yellow]No subdomains found[/yellow]")
        raise typer.Exit(0)

    console.print(f"[green]Found {len(subdomains)} subdomains[/green]")

    # Step 2: Check which are alive (if httpx available)
    if has_httpx:
        console.print("[cyan]Checking alive hosts with httpx...[/cyan]")
        try:
            httpx_result = subprocess.run(
                ["httpx", "-silent", "-nc"],
                input="\n".join(subdomains),
                capture_output=True,
                text=True,
                timeout=300,
            )
            alive = [s.strip() for s in httpx_result.stdout.strip().split("\n") if s.strip()]
        except subprocess.TimeoutExpired:
            console.print("[yellow]httpx timed out, using all subdomains[/yellow]")
            alive = [f"https://{s}" for s in subdomains]

        if not alive:
            console.print("[yellow]No alive hosts found, using all subdomains[/yellow]")
            alive = [f"https://{s}" for s in subdomains]
        else:
            console.print(f"[green]Found {len(alive)} alive hosts[/green]")
    else:
        console.print("[yellow]httpx not found, skipping alive check[/yellow]")
        console.print("For faster scans, run: depconf install-tools")
        alive = [f"https://{s}" for s in subdomains]

    # Limit subdomains if specified
    if max_subs > 0 and len(alive) > max_subs:
        console.print(f"[yellow]Limiting to {max_subs} subdomains (use --max-subs 0 for all)[/yellow]")
        alive = alive[:max_subs]

    # Step 3: Scan all hosts
    console.print(f"[cyan]Scanning {len(alive)} hosts for dependency confusion...[/cyan]")

    async def run():
        results = await scan_domains(alive, timeout=timeout)
        all_packages = []
        for url, packages in results.items():
            all_packages.extend(packages)
        await _process_packages(all_packages, domain, output, notify_discord, concurrency, cache_path)

    _run_async(run())


if __name__ == "__main__":
    app()
