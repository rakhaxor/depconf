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
