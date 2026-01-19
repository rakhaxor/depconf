"""Tests for domain scanner."""

import pytest


def test_extract_js_urls_from_har():
    from depconf.sources.domain import _extract_js_from_har_entries

    entries = [
        {
            "request": {"url": "https://example.com/main.js"},
            "response": {
                "status": 200,
                "content": {"mimeType": "application/javascript"}
            }
        },
        {
            "request": {"url": "https://example.com/vendor.abc123.js"},
            "response": {
                "status": 200,
                "content": {"mimeType": "text/javascript"}
            }
        },
        {
            "request": {"url": "https://example.com/style.css"},
            "response": {
                "status": 200,
                "content": {"mimeType": "text/css"}
            }
        },
    ]

    js_urls = _extract_js_from_har_entries(entries)

    assert "https://example.com/main.js" in js_urls
    assert "https://example.com/vendor.abc123.js" in js_urls
    assert "https://example.com/style.css" not in js_urls


def test_normalize_url():
    from depconf.sources.domain import normalize_url

    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("http://example.com") == "http://example.com"
    assert normalize_url("https://example.com") == "https://example.com"
    assert normalize_url("example.com/path") == "https://example.com/path"
