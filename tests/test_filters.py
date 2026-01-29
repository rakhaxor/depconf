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


def test_is_workspace_package():
    from depconf.utils.filters import is_workspace_package

    # Very obvious workspace patterns - should match
    assert is_workspace_package("example") is True
    assert is_workspace_package("root-workspace-0b6124") is True

    # Scoped example packages
    assert is_workspace_package("@scope/example") is True
    assert is_workspace_package("@react-navigation/example") is True

    # Regular packages - should NOT match (conservative filtering)
    assert is_workspace_package("lodash") is False
    assert is_workspace_package("react") is False
    assert is_workspace_package("@acme/auth-sdk") is False
    assert is_workspace_package("my-internal-utils") is False
    assert is_workspace_package("my-app-docs") is False  # Could be real internal pkg
    assert is_workspace_package("benchmarks") is False  # Could be real internal pkg


def test_should_skip_package():
    from depconf.utils.filters import should_skip_package

    # Should skip
    assert should_skip_package("fs") is True  # Node builtin
    assert should_skip_package("@babel/core") is True  # Known public scope
    assert should_skip_package("./utils") is True  # Relative import
    assert should_skip_package("react") is True  # Top package
    assert should_skip_package("lodash") is True  # Top package
    assert should_skip_package("@scope/example") is True  # Obvious workspace
    assert should_skip_package("root-workspace-123") is True  # Auto-generated workspace

    # Should NOT skip (conservative - prefer false positives)
    assert should_skip_package("acme-utils") is False
    assert should_skip_package("@acme/core") is False
    assert should_skip_package("random-internal-pkg") is False
    assert should_skip_package("my-app-docs") is False  # Could be real
    assert should_skip_package("benchmarks") is False  # Could be real
