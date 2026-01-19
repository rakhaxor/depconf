"""AST-based package name extraction from JavaScript."""

import re
import warnings
from dataclasses import dataclass
from typing import Optional

# Suppress FutureWarning from esprima's regex patterns
warnings.filterwarnings("ignore", category=FutureWarning, module="esprima")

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

    # Skip names that are too short (likely false positives)
    if len(name) < 3:
        return False

    # Skip names with dots (not valid npm package names, likely minified code)
    if "." in name and not name.startswith("@"):
        return False

    # Skip ALL_CAPS names (likely constants, not packages)
    if name.isupper() and len(name) <= 10:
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
        # Scope shouldn't have dots either
        if "." in pkg:
            return False
        return True

    # Regular package name - only lowercase letters, numbers, hyphens, underscores
    return bool(re.match(r'^[a-z0-9][\w-]*$', name, re.IGNORECASE))
