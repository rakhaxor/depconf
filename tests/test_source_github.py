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


def test_filters_non_registry_dependencies():
    """Test that file:, git:, workspace: dependencies are filtered out."""
    from depconf.sources.github import _extract_from_package_json

    package_json = {
        "name": "my-app",
        "dependencies": {
            "lodash": "^4.0.0",
            "local-pkg": "file:./modules/local-pkg",
            "git-pkg": "git+https://github.com/org/repo.git",
            "github-pkg": "github:org/repo",
            "workspace-pkg": "workspace:*",
            "link-pkg": "link:../other-pkg",
            "url-pkg": "https://example.com/pkg.tgz",
            "acme-internal": "^1.0.0",
        }
    }

    packages = _extract_from_package_json(package_json, "org/repo")
    names = [p.name for p in packages]

    # Registry dependencies should be included
    assert "lodash" in names
    assert "acme-internal" in names

    # Non-registry dependencies should be filtered out
    assert "local-pkg" not in names
    assert "git-pkg" not in names
    assert "github-pkg" not in names
    assert "workspace-pkg" not in names
    assert "link-pkg" not in names
    assert "url-pkg" not in names


def test_filters_linked_packages_from_lockfile():
    """Test that linked/local packages are filtered from package-lock.json."""
    from depconf.sources.github import _extract_from_lockfile

    # npm v2+ lockfile with linked package
    lock_content = {
        "packages": {
            "": {"name": "my-app"},
            "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/local-pkg": {"version": "1.0.0", "link": True},
            "node_modules/file-pkg": {"version": "1.0.0", "resolved": "file:../modules/file-pkg"},
            "node_modules/@acme/internal": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@acme/internal/-/internal-1.0.0.tgz"},
        }
    }

    packages = _extract_from_lockfile(json.dumps(lock_content), "package-lock.json", "org/repo")
    names = [p.name for p in packages]

    # Registry packages should be included
    assert "lodash" in names
    assert "@acme/internal" in names

    # Linked/local packages should be filtered out
    assert "local-pkg" not in names
    assert "file-pkg" not in names
