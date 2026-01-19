"""Tests for cache module."""

import pytest
import tempfile
import os
from pathlib import Path


def test_cache_set_and_get():
    from depconf.utils.cache import PackageCache

    with tempfile.TemporaryDirectory() as tmpdir:
        cache = PackageCache(Path(tmpdir) / "cache.db")
        cache.set("lodash", exists=True, downloads=1000000)

        result = cache.get("lodash")
        assert result is not None
        assert result["exists"] is True
        assert result["downloads"] == 1000000


def test_cache_miss_returns_none():
    from depconf.utils.cache import PackageCache

    with tempfile.TemporaryDirectory() as tmpdir:
        cache = PackageCache(Path(tmpdir) / "cache.db")
        result = cache.get("nonexistent-package")
        assert result is None


def test_cache_expiry():
    from depconf.utils.cache import PackageCache
    import time

    with tempfile.TemporaryDirectory() as tmpdir:
        cache = PackageCache(Path(tmpdir) / "cache.db", ttl_hours=0)  # Immediate expiry
        cache.set("test-pkg", exists=True, downloads=100)
        time.sleep(0.1)

        result = cache.get("test-pkg")
        assert result is None  # Should be expired


def test_cache_creates_parent_dirs():
    from depconf.utils.cache import PackageCache

    with tempfile.TemporaryDirectory() as tmpdir:
        deep_path = Path(tmpdir) / "a" / "b" / "c" / "cache.db"
        cache = PackageCache(deep_path)
        cache.set("test", exists=True, downloads=0)

        assert deep_path.exists()
