"""Integration tests for the full pipeline."""

import pytest
import tempfile
import json
from pathlib import Path


def test_full_pipeline_local_file():
    """Test the complete pipeline with a local JS file."""
    from depconf.sources.local import analyze_file
    from depconf.utils.filters import should_skip_package

    js_content = """
    import React from 'react';
    import lodash from 'lodash';
    import internalUtils from 'acme-internal-utils';
    import authSdk from '@acme/auth-sdk';
    const helper = require('./helper');
    """

    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
        f.write(js_content)
        f.flush()
        file_path = Path(f.name)

    try:
        # Extract
        packages = analyze_file(file_path)

        # Filter
        candidates = [p for p in packages if not should_skip_package(p.name)]
        names = [p.name for p in candidates]

        # Known public packages should be filtered
        assert "react" not in names
        assert "lodash" not in names

        # Internal packages should remain
        assert "acme-internal-utils" in names
        assert "@acme/auth-sdk" in names

        # Relative imports should be filtered
        assert "./helper" not in names
    finally:
        file_path.unlink()


@pytest.mark.asyncio
async def test_registry_integration():
    """Test registry checking with real packages."""
    from depconf.core.registry import NpmRegistry
    from depconf.core.reporter import classify_finding

    async with NpmRegistry() as registry:
        # Check a known package
        info = await registry.check_package("lodash")
        finding = classify_finding(info, "test")
        assert finding is None  # Should not be flagged

        # Check a non-existent package
        info = await registry.check_package("this-definitely-does-not-exist-xyz123abc")
        finding = classify_finding(info, "test")
        assert finding is not None
        assert finding.status == "not_found"
