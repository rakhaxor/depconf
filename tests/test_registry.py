"""Tests for npm registry client."""

import pytest
import asyncio


@pytest.mark.asyncio
async def test_check_package_exists():
    from depconf.core.registry import NpmRegistry

    async with NpmRegistry() as registry:
        result = await registry.check_package("lodash")

        assert result.exists is True
        assert result.downloads is not None
        assert result.downloads > 1000  # lodash is very popular


@pytest.mark.asyncio
async def test_check_package_not_found():
    from depconf.core.registry import NpmRegistry

    async with NpmRegistry() as registry:
        # Use a name that's extremely unlikely to exist
        result = await registry.check_package("this-package-definitely-does-not-exist-12345xyz")

        assert result.exists is False
        assert result.downloads is None


@pytest.mark.asyncio
async def test_check_scoped_package():
    from depconf.core.registry import NpmRegistry

    async with NpmRegistry() as registry:
        result = await registry.check_package("@types/node")

        assert result.exists is True


@pytest.mark.asyncio
async def test_batch_check():
    from depconf.core.registry import NpmRegistry

    async with NpmRegistry(concurrency=2) as registry:
        packages = ["lodash", "react", "this-does-not-exist-xyz123"]
        results = await registry.check_packages(packages)

        assert len(results) == 3
        assert results["lodash"].exists is True
        assert results["react"].exists is True
        assert results["this-does-not-exist-xyz123"].exists is False
