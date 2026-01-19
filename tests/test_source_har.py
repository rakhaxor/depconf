"""Tests for HAR file source."""

import pytest
import json
import tempfile
from pathlib import Path


def test_parse_har_file():
    from depconf.sources.har import parse_har_file

    har_data = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://example.com/bundle.js"},
                    "response": {
                        "status": 200,
                        "content": {
                            "text": "import lodash from 'lodash'; import internal from 'acme-internal';",
                            "mimeType": "application/javascript"
                        }
                    }
                },
                {
                    "request": {"url": "https://example.com/image.png"},
                    "response": {
                        "status": 200,
                        "content": {
                            "text": "",
                            "mimeType": "image/png"
                        }
                    }
                }
            ]
        }
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".har", delete=False) as f:
        json.dump(har_data, f)
        har_path = Path(f.name)

    try:
        packages = parse_har_file(har_path)
        names = [p.name for p in packages]

        assert "lodash" in names
        assert "acme-internal" in names
    finally:
        har_path.unlink()


def test_filters_non_js_responses():
    from depconf.sources.har import parse_har_file

    har_data = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://example.com/data.json"},
                    "response": {
                        "status": 200,
                        "content": {
                            "text": '{"key": "value"}',
                            "mimeType": "application/json"
                        }
                    }
                }
            ]
        }
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".har", delete=False) as f:
        json.dump(har_data, f)
        har_path = Path(f.name)

    try:
        packages = parse_har_file(har_path)
        assert packages == []
    finally:
        har_path.unlink()
