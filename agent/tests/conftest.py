"""Keep tests away from the developer's real database and settings."""

import os
import tempfile
from pathlib import Path

_scratch = Path(tempfile.mkdtemp(prefix="zerra-tests-"))
os.environ["ZERRA_DB_PATH"] = str(_scratch / "zerra.db")
os.environ["ZERRA_SCAN_ROOTS"] = tempfile.gettempdir()
os.environ.pop("GITHUB_TOKEN", None)
