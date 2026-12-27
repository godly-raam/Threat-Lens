import json
import re
from pathlib import Path

from modules import config

ROOT = Path(__file__).resolve().parent.parent


def test_versions_match_single_version_file():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
    extension_config = (ROOT / "extension" / "config.js").read_text(encoding="utf-8")
    fallback = re.search(r'version:\s*manifest[^:]+:\s*"([^"]+)"', extension_config)
    assert config.APP_VERSION == version
    assert manifest["version"] == version
    assert fallback and fallback.group(1) == version
