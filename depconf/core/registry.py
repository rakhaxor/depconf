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
