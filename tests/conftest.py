import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aiqc.registry import PackageInfo  # noqa: E402


class FakeRegistry:
    """Registry stand-in: every package exists except the ones listed as missing."""

    def __init__(self, missing=(), new=()):
        self.missing = {m.lower() for m in missing}
        self.new = {n.lower() for n in new}
        self.calls = []

    def lookup(self, name):
        from datetime import datetime, timedelta, timezone
        self.calls.append(name)
        if name.lower() in self.missing:
            return PackageInfo(name, exists=False)
        first = datetime.now(timezone.utc) - timedelta(days=5 if name.lower() in self.new else 2000)
        return PackageInfo(name, exists=True, first_release=first, release_count=1 if name.lower() in self.new else 50)


@pytest.fixture
def root():
    return ROOT


@pytest.fixture
def fake_registry():
    return FakeRegistry
