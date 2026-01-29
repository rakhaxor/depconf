"""GitHub organization scanning."""

import asyncio
import json
import re
from typing import Optional

import aiohttp
import yaml

from depconf.core.extractor import PackageCandidate


GITHUB_API = "https://api.github.com"


def _is_non_registry_dep(version: str) -> bool:
    """Check if a dependency version indicates a non-registry source."""
    if not isinstance(version, str):
        return False

    # Local file dependencies
    if version.startswith("file:"):
        return True

    # Git dependencies
    if version.startswith(("git:", "git+", "github:", "gitlab:", "bitbucket:")):
        return True

    # Workspace protocol (monorepos)
    if version.startswith("workspace:"):
        return True

    # npm link
    if version.startswith("link:"):
        return True

    # Direct URLs
    if version.startswith(("http://", "https://")):
        return True

    return False


def _extract_from_package_json(data: dict, source: str) -> list[PackageCandidate]:
    """Extract package names from package.json content."""
    packages = []

    for dep_type in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]:
        deps = data.get(dep_type, {})
        for name, version in deps.items():
            # Skip non-registry dependencies (file:, git:, workspace:, etc.)
            if _is_non_registry_dep(version):
                continue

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
            packages_dict = data.get("packages", {})
            for pkg_path, pkg_info in packages_dict.items():
                if pkg_path.startswith("node_modules/"):
                    # Skip linked/local packages
                    if pkg_info.get("link"):
                        continue
                    resolved = pkg_info.get("resolved", "")
                    if resolved.startswith("file:"):
                        continue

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
            for name, dep_info in data.get("dependencies", {}).items():
                # Skip linked/local packages
                if isinstance(dep_info, dict):
                    if dep_info.get("link"):
                        continue
                    resolved = dep_info.get("resolved", "")
                    if resolved.startswith("file:"):
                        continue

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
    # Strip whitespace from token (gh auth token may include newline)
    token = token.strip()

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
