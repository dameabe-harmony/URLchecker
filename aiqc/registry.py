"""Looks package names up on PyPI. Answers are cached for the run.

The lookup is injectable so tests (and air-gapped runs) never touch the network.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class PackageInfo:
    name: str
    exists: bool
    first_release: datetime | None = None
    release_count: int = 0
    error: str | None = None  # set when the lookup itself failed (offline, timeout)


class PyPIRegistry:
    url = "https://pypi.org/pypi/{name}/json"

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self._cache: dict[str, PackageInfo] = {}

    def lookup(self, name: str) -> PackageInfo:
        key = name.lower()
        if key not in self._cache:
            self._cache[key] = self._fetch(name)
        return self._cache[key]

    def _fetch(self, name: str) -> PackageInfo:
        req = urllib.request.Request(self.url.format(name=name), headers={"User-Agent": "aiqc-prototype"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return PackageInfo(name, exists=False)
            return PackageInfo(name, exists=True, error=f"HTTP {e.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return PackageInfo(name, exists=True, error=str(e))
        uploads = [
            f["upload_time_iso_8601"]
            for files in data.get("releases", {}).values()
            for f in files
            if f.get("upload_time_iso_8601")
        ]
        first = min(uploads) if uploads else None
        first_dt = datetime.fromisoformat(first.replace("Z", "+00:00")) if first else None
        return PackageInfo(name, exists=True, first_release=first_dt, release_count=len(data.get("releases", {})))


class OfflineRegistry:
    """Used with --offline: never reports a package as missing."""

    def lookup(self, name: str) -> PackageInfo:
        return PackageInfo(name, exists=True, error="offline")


def age_days(info: PackageInfo) -> float | None:
    if not info.first_release:
        return None
    return (datetime.now(timezone.utc) - info.first_release).total_seconds() / 86400
