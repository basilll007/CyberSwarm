"""The lockfile must install offline-ready binary wheels on both laptops (no source builds)."""
import re

import pytest

from conftest import ROOT

try:
    import tomllib
except ImportError:  # Python 3.10: pytest depends on tomli there
    import tomli as tomllib

PLATFORM_TAGS = {
    "darwin": re.compile(r"macosx_\d+_\d+_(x86_64|universal2|intel)"),
    "win32": re.compile(r"win_amd64"),
}
PY_OK = re.compile(r"-(cp310|cp3[5-9]-abi3|cp310-abi3|py3|py2\.py3)-")


def _lock():
    return tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))


def _needed_on(pkg_name, platform, lock):
    """True unless every dependency edge on this package is restricted to other platforms."""
    markers = []
    for p in lock["package"]:
        for dep in p.get("dependencies", []):
            if dep["name"] == pkg_name:
                markers.append(dep.get("marker", ""))
    if not markers:
        return True
    return any((not m) or f"sys_platform == '{platform}'" in m for m in markers)


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_every_locked_package_has_a_binary_wheel(platform):
    lock = _lock()
    missing = []
    for p in lock["package"]:
        src = p.get("source", {})
        if src.get("virtual") or src.get("editable"):
            continue
        if not _needed_on(p["name"], platform, lock):
            continue
        wheels = [w["url"].rsplit("/", 1)[-1] for w in p.get("wheels", [])]
        if any(w.endswith("-none-any.whl") for w in wheels):
            continue
        if not any(PLATFORM_TAGS[platform].search(w) and PY_OK.search(w) for w in wheels):
            missing.append(f"{p['name']}=={p['version']}")
    assert not missing, f"no {platform} binary wheel for Python 3.10: {missing}"


def test_pins_match_the_verified_environments():
    lock = _lock()
    versions = {p["name"]: p["version"] for p in lock["package"]}
    assert versions["bcrypt"] == "5.0.0"
    assert versions["cryptography"] == "48.0.1"  # 49+ ships no Intel-macOS wheels
    assert "crewai" not in versions  # never in the agent runtime (telemetry)
