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
    async function loadModule() {
        const module = await import('dynamic-pkg');
        return module;
    }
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
