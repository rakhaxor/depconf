# Depconf Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a dependency confusion reconnaissance tool that discovers npm packages used internally by companies but not registered on the public npm registry.

**Architecture:** Pipeline architecture (Source → Extract → Filter → Report) with four input sources (domain scanning, local files, GitHub, HAR), hybrid JS extraction (AST + webpack patterns), smart filtering with registry verification, and SQLite caching.

**Tech Stack:** Python 3.10+, Typer (CLI), Playwright (browser), esprima (AST), aiohttp (async HTTP), Rich (console), SQLite (cache)

---

## Task 1: Project Scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `depconf/__init__.py`
- Create: `depconf/cli.py`
- Create: `.env.example`

**Step 1: Create pyproject.toml**

```toml
[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"

[project]
name = "depconf"
version = "0.1.0"
description = "Dependency confusion reconnaissance tool for security research"
readme = "README.md"
requires-python = ">=3.10"
dependencies = [
    "typer[all]>=0.9.0",
    "playwright>=1.40.0",
    "esprima>=4.0.1",
    "aiohttp>=3.9.0",
    "rich>=13.0.0",
    "pyyaml>=6.0.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=7.0.0",
    "pytest-asyncio>=0.21.0",
]

[project.scripts]
depconf = "depconf.cli:app"

[tool.setuptools.packages.find]
where = ["."]
```

**Step 2: Create package init**

Create `depconf/__init__.py`:

```python
"""Dependency confusion reconnaissance tool."""

__version__ = "0.1.0"
```

**Step 3: Create minimal CLI**

Create `depconf/cli.py`:

```python
"""CLI entry point for depconf."""

import typer

app = typer.Typer(
    name="depconf",
    help="Dependency confusion reconnaissance tool for security research",
    no_args_is_help=True,
)


@app.command()
def version():
    """Show version."""
    from depconf import __version__
    typer.echo(f"depconf {__version__}")


if __name__ == "__main__":
    app()
```

**Step 4: Create .env.example**

```
GITHUB_TOKEN=
DISCORD_WEBHOOK_URL=
DEPCONF_CACHE_PATH=~/.depconf/cache.db
DEPCONF_CONCURRENCY=5
```

**Step 5: Create directory structure**

```bash
mkdir -p depconf/core depconf/sources depconf/utils tests
touch depconf/core/__init__.py depconf/sources/__init__.py depconf/utils/__init__.py
```

**Step 6: Install and verify**

```bash
pip install -e ".[dev]"
depconf version
```

Expected: `depconf 0.1.0`

**Step 7: Commit**

```bash
git init
git add pyproject.toml depconf/ .env.example tests/
git commit -m "feat: initial project scaffolding with CLI"
```

---

## Task 2: SQLite Cache Module

**Files:**
- Create: `depconf/utils/cache.py`
- Create: `tests/test_cache.py`

**Step 1: Write failing tests**

Create `tests/test_cache.py`:

```python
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
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_cache.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement cache module**

Create `depconf/utils/cache.py`:

```python
"""SQLite-based cache for npm registry lookups."""

import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional


class PackageCache:
    """Cache for npm package registry check results."""

    def __init__(self, db_path: Path, ttl_hours: int = 24):
        self.db_path = db_path
        self.ttl_hours = ttl_hours
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS package_cache (
                    name TEXT PRIMARY KEY,
                    exists_on_npm INTEGER NOT NULL,
                    downloads INTEGER,
                    checked_at TEXT NOT NULL
                )
            """)
            conn.commit()

    def get(self, package_name: str) -> Optional[dict]:
        """Get cached result for package. Returns None if not found or expired."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM package_cache WHERE name = ?",
                (package_name,)
            )
            row = cursor.fetchone()

            if row is None:
                return None

            checked_at = datetime.fromisoformat(row["checked_at"])
            if datetime.now() - checked_at > timedelta(hours=self.ttl_hours):
                return None  # Expired

            return {
                "exists": bool(row["exists_on_npm"]),
                "downloads": row["downloads"],
                "checked_at": checked_at,
            }

    def set(self, package_name: str, exists: bool, downloads: Optional[int] = None) -> None:
        """Cache a registry check result."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO package_cache (name, exists_on_npm, downloads, checked_at)
                VALUES (?, ?, ?, ?)
                """,
                (package_name, int(exists), downloads, datetime.now().isoformat())
            )
            conn.commit()
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_cache.py -v
```

Expected: All 4 tests PASS

**Step 5: Commit**

```bash
git add depconf/utils/cache.py tests/test_cache.py
git commit -m "feat: add SQLite cache for registry lookups"
```

---

## Task 3: Package Name Filters

**Files:**
- Create: `depconf/utils/filters.py`
- Create: `tests/test_filters.py`

**Step 1: Write failing tests**

Create `tests/test_filters.py`:

```python
"""Tests for package filtering logic."""

import pytest


def test_is_node_builtin():
    from depconf.utils.filters import is_node_builtin

    assert is_node_builtin("fs") is True
    assert is_node_builtin("path") is True
    assert is_node_builtin("http") is True
    assert is_node_builtin("lodash") is False
    assert is_node_builtin("my-package") is False


def test_is_known_public_scope():
    from depconf.utils.filters import is_known_public_scope

    assert is_known_public_scope("@babel/core") is True
    assert is_known_public_scope("@types/node") is True
    assert is_known_public_scope("@angular/core") is True
    assert is_known_public_scope("@acme/internal") is False
    assert is_known_public_scope("lodash") is False  # Not scoped


def test_is_relative_import():
    from depconf.utils.filters import is_relative_import

    assert is_relative_import("./utils") is True
    assert is_relative_import("../lib/helper") is True
    assert is_relative_import("lodash") is False
    assert is_relative_import("@scope/pkg") is False


def test_looks_internal():
    from depconf.utils.filters import looks_internal

    assert looks_internal("acme-internal-utils", "acme.com") is True
    assert looks_internal("acme-auth", "acme.com") is True
    assert looks_internal("internal-tools", None) is True
    assert looks_internal("lodash", "acme.com") is False
    assert looks_internal("react", None) is False


def test_should_skip_package():
    from depconf.utils.filters import should_skip_package

    # Should skip
    assert should_skip_package("fs") is True  # Node builtin
    assert should_skip_package("@babel/core") is True  # Known public scope
    assert should_skip_package("./utils") is True  # Relative import
    assert should_skip_package("react") is True  # Top package
    assert should_skip_package("lodash") is True  # Top package

    # Should NOT skip
    assert should_skip_package("acme-utils") is False
    assert should_skip_package("@acme/core") is False
    assert should_skip_package("random-internal-pkg") is False
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_filters.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement filters module**

Create `depconf/utils/filters.py`:

```python
"""Package name filtering and heuristics."""

from typing import Optional

# Node.js built-in modules
NODE_BUILTINS = frozenset([
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console",
    "constants", "crypto", "dgram", "diagnostics_channel", "dns", "domain",
    "events", "fs", "http", "http2", "https", "inspector", "module", "net",
    "os", "path", "perf_hooks", "process", "punycode", "querystring", "readline",
    "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events",
    "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib",
    # Node prefixed versions
    "node:fs", "node:path", "node:http", "node:https", "node:url", "node:util",
    "node:stream", "node:crypto", "node:buffer", "node:events", "node:os",
    "node:child_process", "node:worker_threads", "node:net", "node:tls",
])

# Known public scopes - definitely not internal
KNOWN_PUBLIC_SCOPES = frozenset([
    "@babel", "@types", "@angular", "@vue", "@react", "@emotion", "@mui",
    "@testing-library", "@storybook", "@typescript-eslint", "@eslint",
    "@rollup", "@vitejs", "@svelte", "@nestjs", "@prisma", "@trpc",
    "@tanstack", "@reduxjs", "@apollo", "@graphql", "@aws-sdk", "@azure",
    "@google-cloud", "@firebase", "@supabase", "@vercel", "@next",
    "@remix-run", "@astro", "@nuxt", "@chakra-ui", "@radix-ui", "@headlessui",
])

# Top npm packages - very likely public
TOP_PACKAGES = frozenset([
    "react", "react-dom", "lodash", "axios", "express", "moment", "chalk",
    "commander", "debug", "uuid", "async", "request", "bluebird", "underscore",
    "prop-types", "classnames", "webpack", "babel-core", "typescript", "jquery",
    "vue", "angular", "rxjs", "redux", "mobx", "styled-components", "emotion",
    "tailwindcss", "postcss", "sass", "less", "dayjs", "date-fns", "luxon",
    "yup", "zod", "joi", "ajv", "ramda", "immutable", "immer", "zustand",
    "jotai", "recoil", "valtio", "next", "nuxt", "gatsby", "vite", "esbuild",
    "rollup", "parcel", "turbo", "nx", "lerna", "pnpm", "yarn", "npm",
    "eslint", "prettier", "jest", "mocha", "chai", "vitest", "cypress",
    "playwright", "puppeteer", "selenium", "supertest", "nock", "msw",
    "dotenv", "cross-env", "concurrently", "nodemon", "ts-node", "tsx",
    "fs-extra", "glob", "minimatch", "chokidar", "rimraf", "mkdirp",
    "yargs", "inquirer", "ora", "listr", "execa", "shelljs", "zx",
    "socket.io", "ws", "graphql", "apollo-server", "prisma", "sequelize",
    "mongoose", "typeorm", "knex", "pg", "mysql", "redis", "ioredis",
    "aws-sdk", "firebase", "stripe", "twilio", "sendgrid", "nodemailer",
    "passport", "jsonwebtoken", "bcrypt", "argon2", "helmet", "cors",
    "body-parser", "cookie-parser", "multer", "formidable", "sharp",
    "jimp", "canvas", "pdf-lib", "pdfkit", "xlsx", "csv-parser", "papaparse",
    "marked", "markdown-it", "highlight.js", "prismjs", "codemirror",
    "monaco-editor", "quill", "draft-js", "slate", "tiptap", "lexical",
])


def is_node_builtin(package_name: str) -> bool:
    """Check if package is a Node.js built-in module."""
    return package_name in NODE_BUILTINS


def is_known_public_scope(package_name: str) -> bool:
    """Check if package belongs to a known public scope."""
    if not package_name.startswith("@"):
        return False

    scope = package_name.split("/")[0]
    return scope in KNOWN_PUBLIC_SCOPES


def is_relative_import(package_name: str) -> bool:
    """Check if import is a relative path."""
    return package_name.startswith("./") or package_name.startswith("../")


def looks_internal(package_name: str, target_domain: Optional[str] = None) -> bool:
    """Check if package name looks like an internal package."""
    name_lower = package_name.lower()

    # Common internal naming patterns
    internal_patterns = ["internal", "private", "-core", "-common", "-shared", "-utils"]
    if any(pattern in name_lower for pattern in internal_patterns):
        return True

    # If we know the target domain, check for company prefix
    if target_domain:
        # Extract company name from domain (acme.com -> acme)
        company = target_domain.split(".")[0].lower()
        if name_lower.startswith(company) or name_lower.startswith(f"@{company}"):
            return True

    return False


def should_skip_package(package_name: str) -> bool:
    """Determine if a package should be skipped from analysis."""
    if not package_name or not isinstance(package_name, str):
        return True

    if is_relative_import(package_name):
        return True

    if is_node_builtin(package_name):
        return True

    if is_known_public_scope(package_name):
        return True

    # Check top packages (case-insensitive)
    if package_name.lower() in TOP_PACKAGES:
        return True

    return False
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_filters.py -v
```

Expected: All 6 tests PASS

**Step 5: Commit**

```bash
git add depconf/utils/filters.py tests/test_filters.py
git commit -m "feat: add package filtering heuristics"
```

---

## Task 4: JS AST Extractor

**Files:**
- Create: `depconf/core/extractor.py`
- Create: `tests/test_extractor.py`

**Step 1: Write failing tests**

Create `tests/test_extractor.py`:

```python
"""Tests for package name extraction."""

import pytest


def test_extract_require_calls():
    from depconf.core.extractor import extract_packages

    js_code = """
    const lodash = require('lodash');
    const utils = require('./utils');
    const internal = require('acme-internal');
    """

    packages = extract_packages(js_code)
    names = [p.name for p in packages]

    assert "lodash" in names
    assert "acme-internal" in names
    assert "./utils" not in names  # Relative imports filtered


def test_extract_import_statements():
    from depconf.core.extractor import extract_packages

    js_code = """
    import React from 'react';
    import { useState } from 'react';
    import axios from 'axios';
    import { helper } from './helper';
    import InternalLib from '@acme/internal-lib';
    """

    packages = extract_packages(js_code)
    names = [p.name for p in packages]

    assert "react" in names
    assert "axios" in names
    assert "@acme/internal-lib" in names
    assert "./helper" not in names


def test_extract_dynamic_imports():
    from depconf.core.extractor import extract_packages

    js_code = """
    const module = await import('dynamic-pkg');
    import('another-dynamic').then(m => m.default);
    """

    packages = extract_packages(js_code)
    names = [p.name for p in packages]

    assert "dynamic-pkg" in names
    assert "another-dynamic" in names


def test_extract_webpack_chunks():
    from depconf.core.extractor import extract_packages

    js_code = """
    (self.webpackChunk = self.webpackChunk || []).push([
        [123],
        {
            "./node_modules/lodash/lodash.js": function(e, t, n) {},
            "./node_modules/@company/internal-sdk/index.js": function(e, t, n) {},
        }
    ]);
    """

    packages = extract_packages(js_code)
    names = [p.name for p in packages]

    assert "lodash" in names
    assert "@company/internal-sdk" in names


def test_confidence_scores():
    from depconf.core.extractor import extract_packages

    js_code = """
    import direct from 'direct-import';
    const req = require('require-call');
    """

    packages = extract_packages(js_code)
    pkg_map = {p.name: p for p in packages}

    # Direct imports should have high confidence
    assert pkg_map["direct-import"].confidence >= 0.9
    assert pkg_map["require-call"].confidence >= 0.9


def test_handles_parse_errors_gracefully():
    from depconf.core.extractor import extract_packages

    # Invalid JS that will fail AST parsing
    js_code = "this is not valid javascript {{{{{"

    # Should not raise, just return empty or partial results
    packages = extract_packages(js_code)
    assert isinstance(packages, list)


def test_deduplicates_packages():
    from depconf.core.extractor import extract_packages

    js_code = """
    import lodash from 'lodash';
    const _ = require('lodash');
    import { map } from 'lodash';
    """

    packages = extract_packages(js_code)
    names = [p.name for p in packages]

    # Should only appear once
    assert names.count("lodash") == 1
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_extractor.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement extractor module**

Create `depconf/core/extractor.py`:

```python
"""AST-based package name extraction from JavaScript."""

import re
from dataclasses import dataclass
from typing import Optional

import esprima


@dataclass
class PackageCandidate:
    """A potential package name extracted from JS."""
    name: str
    source: str  # Where it was found
    confidence: float  # 0.0 - 1.0
    extraction_method: str  # "ast", "webpack", "sourcemap"


def extract_packages(
    js_content: str,
    source_url: str = "<unknown>",
) -> list[PackageCandidate]:
    """Extract package names from JavaScript content.

    Uses multiple strategies:
    1. AST parsing for import/require statements
    2. Webpack chunk pattern matching
    3. Source map path analysis (if available)
    """
    candidates: dict[str, PackageCandidate] = {}

    # Strategy 1: AST parsing
    ast_packages = _extract_via_ast(js_content, source_url)
    for pkg in ast_packages:
        if pkg.name not in candidates or pkg.confidence > candidates[pkg.name].confidence:
            candidates[pkg.name] = pkg

    # Strategy 2: Webpack patterns
    webpack_packages = _extract_webpack_patterns(js_content, source_url)
    for pkg in webpack_packages:
        if pkg.name not in candidates or pkg.confidence > candidates[pkg.name].confidence:
            candidates[pkg.name] = pkg

    # Filter out relative imports and invalid names
    result = []
    for pkg in candidates.values():
        if _is_valid_package_name(pkg.name):
            result.append(pkg)

    return result


def _extract_via_ast(js_content: str, source_url: str) -> list[PackageCandidate]:
    """Extract packages using esprima AST parsing."""
    packages = []

    try:
        # Try parsing as module first, fall back to script
        try:
            ast = esprima.parseModule(js_content, tolerant=True)
        except:
            ast = esprima.parseScript(js_content, tolerant=True)
    except Exception:
        # If parsing completely fails, return empty
        return packages

    def visit(node):
        if node is None:
            return

        if isinstance(node, dict):
            node_type = node.get("type")

            # import ... from 'package'
            if node_type == "ImportDeclaration":
                source = node.get("source", {})
                if source and source.get("type") == "Literal":
                    value = source.get("value")
                    if isinstance(value, str):
                        packages.append(PackageCandidate(
                            name=_normalize_package_name(value),
                            source=source_url,
                            confidence=0.95,
                            extraction_method="ast",
                        ))

            # require('package')
            elif node_type == "CallExpression":
                callee = node.get("callee", {})
                args = node.get("arguments", [])

                # Direct require call
                if callee.get("type") == "Identifier" and callee.get("name") == "require":
                    if args and args[0].get("type") == "Literal":
                        value = args[0].get("value")
                        if isinstance(value, str):
                            packages.append(PackageCandidate(
                                name=_normalize_package_name(value),
                                source=source_url,
                                confidence=0.95,
                                extraction_method="ast",
                            ))

                # Dynamic import: import('package')
                elif callee.get("type") == "Import":
                    if args and args[0].get("type") == "Literal":
                        value = args[0].get("value")
                        if isinstance(value, str):
                            packages.append(PackageCandidate(
                                name=_normalize_package_name(value),
                                source=source_url,
                                confidence=0.90,
                                extraction_method="ast",
                            ))

            # Recurse into all values
            for value in node.values():
                visit(value)

        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(ast.toDict() if hasattr(ast, 'toDict') else ast)
    return packages


def _extract_webpack_patterns(js_content: str, source_url: str) -> list[PackageCandidate]:
    """Extract package names from webpack bundle patterns."""
    packages = []

    # Pattern: "./node_modules/package-name/..." or "./node_modules/@scope/package/..."
    node_modules_pattern = r'["\']\.?/?node_modules/(@[\w-]+/[\w.-]+|[\w.-]+)'

    for match in re.finditer(node_modules_pattern, js_content):
        pkg_name = match.group(1)
        packages.append(PackageCandidate(
            name=pkg_name,
            source=source_url,
            confidence=0.70,
            extraction_method="webpack",
        ))

    # Pattern: webpackChunk arrays often have chunk names like "vendors-node_modules_lodash"
    chunk_name_pattern = r'node_modules[_/](@[\w-]+[_/][\w.-]+|[\w.-]+)'

    for match in re.finditer(chunk_name_pattern, js_content):
        raw_name = match.group(1)
        # Convert underscores back to slashes for scoped packages
        pkg_name = raw_name.replace("_", "/", 1) if raw_name.startswith("@") else raw_name.split("_")[0]
        packages.append(PackageCandidate(
            name=pkg_name,
            source=source_url,
            confidence=0.65,
            extraction_method="webpack",
        ))

    return packages


def _normalize_package_name(name: str) -> str:
    """Normalize a package name."""
    # Handle scoped packages: @scope/package/subpath -> @scope/package
    if name.startswith("@"):
        parts = name.split("/")
        if len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
        return name

    # Handle regular packages: package/subpath -> package
    return name.split("/")[0]


def _is_valid_package_name(name: str) -> bool:
    """Check if a string is a valid npm package name."""
    if not name:
        return False

    # Skip relative imports
    if name.startswith("./") or name.startswith("../"):
        return False

    # Skip absolute paths
    if name.startswith("/"):
        return False

    # Skip URLs
    if name.startswith("http://") or name.startswith("https://"):
        return False

    # Basic npm naming rules
    if name.startswith("@"):
        # Scoped package: @scope/name
        parts = name.split("/")
        if len(parts) != 2:
            return False
        scope, pkg = parts
        if not scope or not pkg:
            return False
        return True

    # Regular package name
    return bool(re.match(r'^[\w.-]+$', name))
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_extractor.py -v
```

Expected: All 7 tests PASS

**Step 5: Commit**

```bash
git add depconf/core/extractor.py tests/test_extractor.py
git commit -m "feat: add AST-based JS package extraction"
```

---

## Task 5: npm Registry Client

**Files:**
- Create: `depconf/core/registry.py`
- Create: `tests/test_registry.py`

**Step 1: Write failing tests**

Create `tests/test_registry.py`:

```python
"""Tests for npm registry client."""

import pytest
import asyncio


@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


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
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_registry.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement registry module**

Create `depconf/core/registry.py`:

```python
"""npm registry client for checking package existence."""

import asyncio
from dataclasses import dataclass
from typing import Optional
from urllib.parse import quote

import aiohttp


@dataclass
class PackageInfo:
    """Result of checking a package on npm registry."""
    name: str
    exists: bool
    downloads: Optional[int] = None
    latest_version: Optional[str] = None
    publish_date: Optional[str] = None


class NpmRegistry:
    """Async client for npm registry lookups."""

    REGISTRY_URL = "https://registry.npmjs.org"
    DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week"

    def __init__(self, concurrency: int = 5, timeout: int = 30):
        self.concurrency = concurrency
        self.timeout = timeout
        self._session: Optional[aiohttp.ClientSession] = None
        self._semaphore: Optional[asyncio.Semaphore] = None

    async def __aenter__(self):
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout)
        )
        self._semaphore = asyncio.Semaphore(self.concurrency)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._session:
            await self._session.close()

    async def check_package(self, package_name: str) -> PackageInfo:
        """Check if a package exists on npm and get its info."""
        async with self._semaphore:
            return await self._check_package_impl(package_name)

    async def _check_package_impl(self, package_name: str) -> PackageInfo:
        """Internal implementation with retry logic."""
        encoded_name = quote(package_name, safe="@")
        url = f"{self.REGISTRY_URL}/{encoded_name}"

        max_retries = 3
        base_delay = 1.0

        for attempt in range(max_retries):
            try:
                async with self._session.get(url) as response:
                    if response.status == 404:
                        return PackageInfo(name=package_name, exists=False)

                    if response.status == 429:
                        # Rate limited, backoff
                        delay = base_delay * (2 ** attempt)
                        await asyncio.sleep(delay)
                        continue

                    if response.status == 200:
                        data = await response.json()

                        # Get download count
                        downloads = await self._get_downloads(package_name)

                        # Extract latest version info
                        dist_tags = data.get("dist-tags", {})
                        latest = dist_tags.get("latest")

                        time_info = data.get("time", {})
                        publish_date = time_info.get(latest) if latest else None

                        return PackageInfo(
                            name=package_name,
                            exists=True,
                            downloads=downloads,
                            latest_version=latest,
                            publish_date=publish_date,
                        )

                    # Other error, treat as unknown
                    return PackageInfo(name=package_name, exists=False)

            except asyncio.TimeoutError:
                if attempt < max_retries - 1:
                    await asyncio.sleep(base_delay * (2 ** attempt))
                    continue
                return PackageInfo(name=package_name, exists=False)

            except Exception:
                return PackageInfo(name=package_name, exists=False)

        return PackageInfo(name=package_name, exists=False)

    async def _get_downloads(self, package_name: str) -> Optional[int]:
        """Get weekly download count for a package."""
        try:
            encoded_name = quote(package_name, safe="@")
            url = f"{self.DOWNLOADS_URL}/{encoded_name}"

            async with self._session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    return data.get("downloads")
        except Exception:
            pass
        return None

    async def check_packages(self, package_names: list[str]) -> dict[str, PackageInfo]:
        """Check multiple packages concurrently."""
        tasks = [self.check_package(name) for name in package_names]
        results = await asyncio.gather(*tasks)
        return {info.name: info for info in results}
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_registry.py -v
```

Expected: All 4 tests PASS (requires internet)

**Step 5: Commit**

```bash
git add depconf/core/registry.py tests/test_registry.py
git commit -m "feat: add async npm registry client"
```

---

## Task 6: Reporter Module

**Files:**
- Create: `depconf/core/reporter.py`
- Create: `tests/test_reporter.py`

**Step 1: Write failing tests**

Create `tests/test_reporter.py`:

```python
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
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_reporter.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement reporter module**

Create `depconf/core/reporter.py`:

```python
"""Output formatting and reporting."""

import json
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

import aiohttp
from rich.console import Console
from rich.table import Table

from depconf.core.registry import PackageInfo


@dataclass
class Finding:
    """A dependency confusion finding."""
    name: str
    status: str  # "not_found", "low_downloads", "suspicious"
    sources: list[str]
    confidence: float
    downloads: Optional[int] = None
    details: Optional[dict] = None


# Threshold for "low downloads" - packages below this are suspicious
LOW_DOWNLOAD_THRESHOLD = 100


def classify_finding(info: PackageInfo, source: str) -> Optional[Finding]:
    """Classify a registry check result into a finding (or None if not interesting)."""
    if not info.exists:
        return Finding(
            name=info.name,
            status="not_found",
            sources=[source],
            confidence=1.0,
        )

    if info.downloads is not None and info.downloads < LOW_DOWNLOAD_THRESHOLD:
        return Finding(
            name=info.name,
            status="low_downloads",
            sources=[source],
            confidence=0.7,
            downloads=info.downloads,
        )

    # Package exists and has healthy downloads - not a finding
    return None


def format_console_table(findings: list[Finding]) -> Table:
    """Create a Rich table for console output."""
    table = Table(title="Dependency Confusion Findings")

    table.add_column("Package", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold")
    table.add_column("Confidence", justify="right")
    table.add_column("Source", style="dim")

    for finding in findings:
        status_style = "red" if finding.status == "not_found" else "yellow"
        status_text = finding.status.upper().replace("_", " ")

        if finding.status == "low_downloads" and finding.downloads is not None:
            status_text = f"LOW DL ({finding.downloads}/wk)"

        table.add_row(
            finding.name,
            f"[{status_style}]{status_text}[/{status_style}]",
            f"{finding.confidence:.0%}",
            finding.sources[0] if finding.sources else "-",
        )

    return table


def print_findings(findings: list[Finding], console: Optional[Console] = None) -> None:
    """Print findings to console."""
    if console is None:
        console = Console()

    if not findings:
        console.print("[green]No dependency confusion vulnerabilities found.[/green]")
        return

    table = format_console_table(findings)
    console.print(table)

    not_found = sum(1 for f in findings if f.status == "not_found")
    low_dl = sum(1 for f in findings if f.status == "low_downloads")

    console.print()
    console.print(f"[bold]Summary:[/bold] {not_found} unregistered, {low_dl} low downloads")


def export_json(
    findings: list[Finding],
    output_path: Path,
    target: str,
) -> None:
    """Export findings to JSON file."""
    data = {
        "scan_time": datetime.now().isoformat(),
        "target": target,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }

    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)


async def send_discord_notification(
    webhook_url: str,
    findings: list[Finding],
    target: str,
) -> bool:
    """Send findings to Discord webhook."""
    if not findings:
        return True

    not_found = [f for f in findings if f.status == "not_found"]

    embed = {
        "title": "Dependency Confusion Findings",
        "color": 0xFF0000 if not_found else 0xFFFF00,
        "fields": [
            {"name": "Target", "value": target, "inline": True},
            {"name": "Total Findings", "value": str(len(findings)), "inline": True},
            {"name": "Unregistered", "value": str(len(not_found)), "inline": True},
        ],
        "timestamp": datetime.now().isoformat(),
    }

    if not_found:
        pkg_list = "\n".join(f"- `{f.name}`" for f in not_found[:10])
        if len(not_found) > 10:
            pkg_list += f"\n... and {len(not_found) - 10} more"
        embed["fields"].append({
            "name": "Unregistered Packages",
            "value": pkg_list,
            "inline": False,
        })

    payload = {"embeds": [embed]}

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(webhook_url, json=payload) as response:
                return response.status == 204
    except Exception:
        return False
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_reporter.py -v
```

Expected: All 3 tests PASS

**Step 5: Commit**

```bash
git add depconf/core/reporter.py tests/test_reporter.py
git commit -m "feat: add reporter with console, JSON, and Discord output"
```

---

## Task 7: Local File Source

**Files:**
- Create: `depconf/sources/local.py`
- Create: `tests/test_source_local.py`

**Step 1: Write failing tests**

Create `tests/test_source_local.py`:

```python
"""Tests for local file source."""

import pytest
import tempfile
from pathlib import Path


def test_analyze_single_file():
    from depconf.sources.local import analyze_file

    js_content = """
    import lodash from 'lodash';
    import internal from 'acme-internal';
    """

    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
        f.write(js_content)
        f.flush()
        file_path = Path(f.name)

    try:
        packages = analyze_file(file_path)
        names = [p.name for p in packages]

        assert "lodash" in names
        assert "acme-internal" in names
    finally:
        file_path.unlink()


def test_analyze_directory():
    from depconf.sources.local import analyze_directory

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)

        # Create some JS files
        (tmpdir / "main.js").write_text("import a from 'pkg-a';")
        (tmpdir / "utils.js").write_text("import b from 'pkg-b';")
        (tmpdir / "sub").mkdir()
        (tmpdir / "sub" / "nested.js").write_text("import c from 'pkg-c';")
        (tmpdir / "ignore.txt").write_text("not javascript")

        packages = analyze_directory(tmpdir)
        names = [p.name for p in packages]

        assert "pkg-a" in names
        assert "pkg-b" in names
        assert "pkg-c" in names


def test_handles_gzipped_files():
    from depconf.sources.local import analyze_file
    import gzip

    js_content = b"import gzipped from 'gzipped-pkg';"

    with tempfile.NamedTemporaryFile(suffix=".js.gz", delete=False) as f:
        with gzip.open(f.name, "wb") as gz:
            gz.write(js_content)
        file_path = Path(f.name)

    try:
        packages = analyze_file(file_path)
        names = [p.name for p in packages]

        assert "gzipped-pkg" in names
    finally:
        file_path.unlink()
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_source_local.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement local source**

Create `depconf/sources/local.py`:

```python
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
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_source_local.py -v
```

Expected: All 3 tests PASS

**Step 5: Commit**

```bash
git add depconf/sources/local.py tests/test_source_local.py
git commit -m "feat: add local file/directory source"
```

---

## Task 8: HAR File Source

**Files:**
- Create: `depconf/sources/har.py`
- Create: `tests/test_source_har.py`

**Step 1: Write failing tests**

Create `tests/test_source_har.py`:

```python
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
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_source_har.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement HAR source**

Create `depconf/sources/har.py`:

```python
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
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_source_har.py -v
```

Expected: All 2 tests PASS

**Step 5: Commit**

```bash
git add depconf/sources/har.py tests/test_source_har.py
git commit -m "feat: add HAR file source"
```

---

## Task 9: Domain Scanner (Playwright)

**Files:**
- Create: `depconf/sources/domain.py`
- Create: `tests/test_source_domain.py`

**Step 1: Write failing tests**

Create `tests/test_source_domain.py`:

```python
"""Tests for domain scanner."""

import pytest


@pytest.mark.asyncio
async def test_extract_js_urls_from_har():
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
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_source_domain.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement domain scanner**

Create `depconf/sources/domain.py`:

```python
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
                url = response.url
                content_type = response.headers.get("content-type", "")

                is_js = (
                    "javascript" in content_type or
                    url.endswith(".js") or
                    ".js?" in url
                )

                if is_js and response.status == 200:
                    try:
                        text = await response.text()
                        js_contents[url] = text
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
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_source_domain.py -v
```

Expected: All 2 tests PASS

**Step 5: Commit**

```bash
git add depconf/sources/domain.py tests/test_source_domain.py
git commit -m "feat: add Playwright-based domain scanner"
```

---

## Task 10: GitHub Source

**Files:**
- Create: `depconf/sources/github.py`
- Create: `tests/test_source_github.py`

**Step 1: Write failing tests**

Create `tests/test_source_github.py`:

```python
"""Tests for GitHub source."""

import pytest
import json


def test_parse_package_json():
    from depconf.sources.github import _extract_from_package_json

    package_json = {
        "name": "my-app",
        "dependencies": {
            "lodash": "^4.0.0",
            "acme-internal": "^1.0.0"
        },
        "devDependencies": {
            "jest": "^29.0.0"
        }
    }

    packages = _extract_from_package_json(package_json, "org/repo")
    names = [p.name for p in packages]

    assert "lodash" in names
    assert "acme-internal" in names
    assert "jest" in names


def test_parse_package_lock():
    from depconf.sources.github import _extract_from_lockfile

    # npm v2+ lockfile format
    lock_content = {
        "packages": {
            "": {"name": "my-app"},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/@acme/internal": {"version": "1.0.0"},
        }
    }

    packages = _extract_from_lockfile(json.dumps(lock_content), "package-lock.json", "org/repo")
    names = [p.name for p in packages]

    assert "lodash" in names
    assert "@acme/internal" in names


def test_parse_yarn_lock():
    from depconf.sources.github import _extract_from_lockfile

    yarn_lock = '''
lodash@^4.0.0:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

"@acme/internal@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@acme/internal/-/internal-1.0.0.tgz"
'''

    packages = _extract_from_lockfile(yarn_lock, "yarn.lock", "org/repo")
    names = [p.name for p in packages]

    assert "lodash" in names
    assert "@acme/internal" in names
```

**Step 2: Run tests to verify they fail**

```bash
pytest tests/test_source_github.py -v
```

Expected: FAIL with `ModuleNotFoundError`

**Step 3: Implement GitHub source**

Create `depconf/sources/github.py`:

```python
"""GitHub organization scanning."""

import asyncio
import json
import re
from typing import Optional

import aiohttp
import yaml

from depconf.core.extractor import PackageCandidate


GITHUB_API = "https://api.github.com"


def _extract_from_package_json(data: dict, source: str) -> list[PackageCandidate]:
    """Extract package names from package.json content."""
    packages = []

    for dep_type in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]:
        deps = data.get(dep_type, {})
        for name in deps.keys():
            packages.append(PackageCandidate(
                name=name,
                source=source,
                confidence=0.95,
                extraction_method="package.json",
            ))

    return packages


def _extract_from_lockfile(content: str, filename: str, source: str) -> list[PackageCandidate]:
    """Extract package names from lockfile content."""
    packages = []

    if filename == "package-lock.json":
        try:
            data = json.loads(content)
            # npm v2+ format
            for pkg_path in data.get("packages", {}).keys():
                if pkg_path.startswith("node_modules/"):
                    name = pkg_path.replace("node_modules/", "", 1)
                    # Handle scoped packages
                    if name.startswith("@"):
                        parts = name.split("/")
                        if len(parts) >= 2:
                            name = f"{parts[0]}/{parts[1]}"
                    else:
                        name = name.split("/")[0]

                    if name:
                        packages.append(PackageCandidate(
                            name=name,
                            source=source,
                            confidence=0.90,
                            extraction_method="package-lock.json",
                        ))

            # npm v1 format
            for name in data.get("dependencies", {}).keys():
                packages.append(PackageCandidate(
                    name=name,
                    source=source,
                    confidence=0.90,
                    extraction_method="package-lock.json",
                ))
        except json.JSONDecodeError:
            pass

    elif filename == "yarn.lock":
        # Parse yarn.lock format
        # Pattern: "package-name@version:" or package-name@version:
        pattern = r'^"?(@?[\w.-]+(?:/[\w.-]+)?)@[^":\n]+'
        for match in re.finditer(pattern, content, re.MULTILINE):
            name = match.group(1)
            packages.append(PackageCandidate(
                name=name,
                source=source,
                confidence=0.90,
                extraction_method="yarn.lock",
            ))

    elif filename == "pnpm-lock.yaml":
        try:
            data = yaml.safe_load(content)
            for name in data.get("dependencies", {}).keys():
                packages.append(PackageCandidate(
                    name=name,
                    source=source,
                    confidence=0.90,
                    extraction_method="pnpm-lock.yaml",
                ))
            for name in data.get("devDependencies", {}).keys():
                packages.append(PackageCandidate(
                    name=name,
                    source=source,
                    confidence=0.90,
                    extraction_method="pnpm-lock.yaml",
                ))
        except yaml.YAMLError:
            pass

    return packages


async def scan_github_org(
    org: str,
    token: str,
    concurrency: int = 5,
) -> list[PackageCandidate]:
    """Scan a GitHub organization for package dependencies.

    Args:
        org: GitHub organization name
        token: GitHub personal access token
        concurrency: Max concurrent API requests

    Returns:
        List of extracted package candidates
    """
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
    }

    all_packages: dict[str, PackageCandidate] = {}
    semaphore = asyncio.Semaphore(concurrency)

    async with aiohttp.ClientSession(headers=headers) as session:
        # Get all repos in org
        repos = []
        page = 1
        while True:
            url = f"{GITHUB_API}/orgs/{org}/repos?per_page=100&page={page}"
            async with session.get(url) as response:
                if response.status != 200:
                    break
                data = await response.json()
                if not data:
                    break
                repos.extend([r["full_name"] for r in data])
                page += 1

        # Scan each repo
        async def scan_repo(repo: str):
            async with semaphore:
                packages = []

                # Files to look for
                files_to_check = [
                    "package.json",
                    "package-lock.json",
                    "yarn.lock",
                    "pnpm-lock.yaml",
                ]

                for filename in files_to_check:
                    url = f"{GITHUB_API}/repos/{repo}/contents/{filename}"
                    try:
                        async with session.get(url) as response:
                            if response.status != 200:
                                continue

                            data = await response.json()

                            # Get raw content
                            download_url = data.get("download_url")
                            if not download_url:
                                continue

                            async with session.get(download_url) as content_response:
                                if content_response.status != 200:
                                    continue
                                content = await content_response.text()

                            source = f"{repo}/{filename}"

                            if filename == "package.json":
                                try:
                                    pkg_data = json.loads(content)
                                    packages.extend(_extract_from_package_json(pkg_data, source))
                                except json.JSONDecodeError:
                                    pass
                            else:
                                packages.extend(_extract_from_lockfile(content, filename, source))

                    except Exception:
                        continue

                return packages

        tasks = [scan_repo(repo) for repo in repos]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, list):
                for pkg in result:
                    if pkg.name not in all_packages or pkg.confidence > all_packages[pkg.name].confidence:
                        all_packages[pkg.name] = pkg

    return list(all_packages.values())
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/test_source_github.py -v
```

Expected: All 3 tests PASS

**Step 5: Commit**

```bash
git add depconf/sources/github.py tests/test_source_github.py
git commit -m "feat: add GitHub org scanner"
```

---

## Task 11: Complete CLI Implementation

**Files:**
- Modify: `depconf/cli.py`

**Step 1: Update CLI with all commands**

Replace `depconf/cli.py`:

```python
"""CLI entry point for depconf."""

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from depconf import __version__

app = typer.Typer(
    name="depconf",
    help="Dependency confusion reconnaissance tool for security research",
    no_args_is_help=True,
)
console = Console()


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
    from depconf.core.reporter import classify_finding, print_findings, export_json, send_discord_notification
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
                        from depconf.core.reporter import Finding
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
    token: Optional[str] = typer.Option(None, "--token", "-t", envvar="GITHUB_TOKEN", help="GitHub token"),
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

    if not token:
        console.print("[red]Error: GitHub token required. Set GITHUB_TOKEN or use --token[/red]")
        raise typer.Exit(1)

    async def run():
        console.print(f"[cyan]Scanning GitHub org: {org}...[/cyan]")
        packages = await scan_github_org(org, token, concurrency=concurrency)
        await _process_packages(packages, f"github:{org}", output, notify_discord, concurrency, cache_path)

    _run_async(run())


if __name__ == "__main__":
    app()
```

**Step 2: Test CLI manually**

```bash
depconf --help
depconf scan --help
depconf analyze --help
depconf har --help
depconf github --help
```

Expected: All help texts display correctly

**Step 3: Commit**

```bash
git add depconf/cli.py
git commit -m "feat: complete CLI with all commands"
```

---

## Task 12: Integration Test

**Files:**
- Create: `tests/test_integration.py`

**Step 1: Write integration test**

Create `tests/test_integration.py`:

```python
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
```

**Step 2: Run integration tests**

```bash
pytest tests/test_integration.py -v
```

Expected: All tests PASS

**Step 3: Run full test suite**

```bash
pytest tests/ -v
```

Expected: All tests PASS

**Step 4: Commit**

```bash
git add tests/test_integration.py
git commit -m "test: add integration tests"
```

---

## Task 13: Install Playwright Browser

**Step 1: Install Playwright browsers**

```bash
playwright install chromium
```

**Step 2: Verify installation**

```bash
python -c "from playwright.sync_api import sync_playwright; print('Playwright OK')"
```

Expected: `Playwright OK`

**Step 3: Commit any changes to requirements if needed**

No commit needed for this step.

---

## Task 14: Final Verification

**Step 1: Run complete test suite**

```bash
pytest tests/ -v --tb=short
```

Expected: All tests PASS

**Step 2: Test CLI end-to-end**

```bash
# Create a test JS file
echo "import internal from 'test-internal-pkg-12345';" > /tmp/test.js

# Analyze it
depconf analyze --file /tmp/test.js

# Clean up
rm /tmp/test.js
```

Expected: Shows finding for `test-internal-pkg-12345` (likely not on npm)

**Step 3: Final commit for any cleanup**

```bash
git status
# If clean, no action needed
```

---

## Summary

This plan creates a complete dependency confusion reconnaissance tool with:

- **4 input sources**: Domain scanning, local files, GitHub orgs, HAR files
- **Hybrid extraction**: AST parsing + webpack patterns
- **Smart filtering**: Heuristics + registry verification
- **SQLite caching**: 24h TTL for registry checks
- **Rich output**: Console tables, JSON export, Discord webhooks
- **Full test coverage**: Unit tests + integration tests

Total: 14 tasks, ~25 tests, ~1200 lines of Python
