"""Domain scanning using Playwright for HAR capture."""

import asyncio
from pathlib import Path
from typing import Optional

from depconf.core.extractor import PackageCandidate, extract_packages


JS_MIME_TYPES = {
    "application/javascript",
    "application/x-javascript",
    "text/javascript",
    "application/ecmascript",
    "text/ecmascript",
}


def normalize_url(url: str) -> str:
    """Ensure URL has a scheme."""
    if not url.startswith(("http://", "https://")):
        return f"https://{url}"
    return url


def _extract_js_from_har_entries(entries: list[dict]) -> list[str]:
    """Extract JS URLs from HAR entries."""
    js_urls = []

    for entry in entries:
        request = entry.get("request", {})
        response = entry.get("response", {})

        url = request.get("url", "")
        status = response.get("status", 0)
        content = response.get("content", {})

        if status != 200:
            continue

        mime_type = content.get("mimeType", "").split(";")[0].strip()
        is_js_mime = mime_type in JS_MIME_TYPES
        is_js_url = url.endswith(".js") or ".js?" in url

        if is_js_mime or is_js_url:
            js_urls.append(url)

    return js_urls


async def scan_domain(
    url: str,
    timeout: int = 30000,
    wait_until: str = "networkidle",
) -> list[PackageCandidate]:
    """Scan a domain using Playwright to capture JS files.

    Args:
        url: The URL to scan
        timeout: Page load timeout in milliseconds
        wait_until: When to consider navigation complete

    Returns:
        List of extracted package candidates
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        raise ImportError("Playwright not installed. Run: pip install playwright && playwright install chromium")

    url = normalize_url(url)
    all_packages: dict[str, PackageCandidate] = {}
    js_contents: dict[str, str] = {}

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        # Intercept JS responses
        async def handle_response(response):
            try:
                resp_url = response.url
                content_type = response.headers.get("content-type", "")

                is_js = (
                    "javascript" in content_type or
                    resp_url.endswith(".js") or
                    ".js?" in resp_url
                )

                if is_js and response.status == 200:
                    try:
                        text = await response.text()
                        js_contents[resp_url] = text
                    except Exception:
                        pass
            except Exception:
                pass

        page.on("response", handle_response)

        try:
            await page.goto(url, timeout=timeout, wait_until=wait_until)
            # Give extra time for dynamic content
            await asyncio.sleep(2)
        except Exception:
            pass

        await browser.close()

    # Extract packages from all captured JS
    for js_url, content in js_contents.items():
        packages = extract_packages(content, source_url=js_url)
        for pkg in packages:
            if pkg.name not in all_packages or pkg.confidence > all_packages[pkg.name].confidence:
                all_packages[pkg.name] = pkg

    return list(all_packages.values())


async def scan_domains(
    urls: list[str],
    concurrency: int = 3,
    timeout: int = 30000,
) -> dict[str, list[PackageCandidate]]:
    """Scan multiple domains concurrently."""
    semaphore = asyncio.Semaphore(concurrency)

    async def scan_with_semaphore(url: str) -> tuple[str, list[PackageCandidate]]:
        async with semaphore:
            packages = await scan_domain(url, timeout=timeout)
            return (url, packages)

    tasks = [scan_with_semaphore(url) for url in urls]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    output = {}
    for result in results:
        if isinstance(result, tuple):
            url, packages = result
            output[url] = packages
        # Skip exceptions

    return output
