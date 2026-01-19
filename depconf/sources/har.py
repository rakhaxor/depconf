"""HAR file parsing for JS extraction."""

import json
from pathlib import Path

from depconf.core.extractor import PackageCandidate, extract_packages


JS_MIME_TYPES = {
    "application/javascript",
    "application/x-javascript",
    "text/javascript",
    "application/ecmascript",
    "text/ecmascript",
}


def parse_har_file(har_path: Path) -> list[PackageCandidate]:
    """Parse a HAR file and extract packages from JS responses."""
    har_path = Path(har_path)

    if not har_path.exists():
        return []

    try:
        with open(har_path, "r", encoding="utf-8") as f:
            har_data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []

    all_packages: dict[str, PackageCandidate] = {}

    entries = har_data.get("log", {}).get("entries", [])

    for entry in entries:
        request = entry.get("request", {})
        response = entry.get("response", {})

        url = request.get("url", "")
        status = response.get("status", 0)
        content = response.get("content", {})

        # Skip non-200 responses
        if status != 200:
            continue

        # Check if it's a JS response
        mime_type = content.get("mimeType", "").split(";")[0].strip()
        is_js_mime = mime_type in JS_MIME_TYPES
        is_js_url = url.endswith(".js") or ".js?" in url

        if not (is_js_mime or is_js_url):
            continue

        # Get the content text
        text = content.get("text", "")
        if not text:
            continue

        # Extract packages
        packages = extract_packages(text, source_url=url)

        for pkg in packages:
            if pkg.name not in all_packages or pkg.confidence > all_packages[pkg.name].confidence:
                all_packages[pkg.name] = pkg

    return list(all_packages.values())
