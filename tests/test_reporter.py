"""Tests for reporter module."""

import pytest
import json
import tempfile
from pathlib import Path


def test_finding_classification():
    from depconf.core.reporter import Finding, classify_finding
    from depconf.core.registry import PackageInfo

    # Not found on npm
    info = PackageInfo(name="internal-pkg", exists=False)
    finding = classify_finding(info, source="test.js")
    assert finding.status == "not_found"

    # Low downloads
    info = PackageInfo(name="obscure-pkg", exists=True, downloads=50)
    finding = classify_finding(info, source="test.js")
    assert finding.status == "low_downloads"

    # Public package (should return None)
    info = PackageInfo(name="lodash", exists=True, downloads=10000000)
    finding = classify_finding(info, source="test.js")
    assert finding is None


def test_json_export():
    from depconf.core.reporter import Finding, export_json

    findings = [
        Finding(name="pkg-a", status="not_found", sources=["a.js"], confidence=0.95),
        Finding(name="pkg-b", status="low_downloads", sources=["b.js"], confidence=0.8, downloads=50),
    ]

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        output_path = Path(f.name)

    try:
        export_json(findings, output_path, target="example.com")

        with open(output_path) as f:
            data = json.load(f)

        assert data["target"] == "example.com"
        assert len(data["findings"]) == 2
        assert data["findings"][0]["name"] == "pkg-a"
        assert data["findings"][0]["status"] == "not_found"
    finally:
        output_path.unlink()


def test_console_output_format():
    from depconf.core.reporter import Finding, format_console_table

    findings = [
        Finding(name="internal-utils", status="not_found", sources=["main.js"], confidence=0.95),
    ]

    # Should return a Rich table (just verify it doesn't crash)
    table = format_console_table(findings)
    assert table is not None
