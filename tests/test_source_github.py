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
