"""Local file and directory analysis."""

import gzip
from pathlib import Path

from depconf.core.extractor import PackageCandidate, extract_packages


def analyze_file(file_path: Path) -> list[PackageCandidate]:
    """Analyze a single JavaScript file for package imports."""
    file_path = Path(file_path)

    if not file_path.exists():
        return []

    # Handle gzipped files
    if file_path.suffix == ".gz" or file_path.name.endswith(".js.gz"):
        try:
            with gzip.open(file_path, "rt", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            return []
    else:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

    return extract_packages(content, source_url=str(file_path))


def analyze_directory(
    dir_path: Path,
    extensions: tuple[str, ...] = (".js", ".mjs", ".cjs", ".js.gz"),
) -> list[PackageCandidate]:
    """Recursively analyze all JavaScript files in a directory."""
    dir_path = Path(dir_path)

    if not dir_path.is_dir():
        return []

    all_packages: dict[str, PackageCandidate] = {}

    for file_path in dir_path.rglob("*"):
        if not file_path.is_file():
            continue

        # Check extension
        if not any(file_path.name.endswith(ext) for ext in extensions):
            continue

        # Skip node_modules and common non-source directories
        parts = file_path.parts
        if "node_modules" in parts or ".git" in parts:
            continue

        packages = analyze_file(file_path)

        for pkg in packages:
            if pkg.name not in all_packages or pkg.confidence > all_packages[pkg.name].confidence:
                all_packages[pkg.name] = pkg

    return list(all_packages.values())
