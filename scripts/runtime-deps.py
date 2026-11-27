#!/usr/bin/env python3
"""Print the installed versions of this project's runtime dependencies.

Used by CI to audit what the image actually ships:

    python scripts/runtime-deps.py > "$RUNNER_TEMP/runtime-deps.txt"
    pip-audit -r "$RUNNER_TEMP/runtime-deps.txt"

Auditing the whole environment instead would report CVEs in the CI toolchain
(pip, pytest, the linters) and, historically, in the base image's pip — none of
which are part of the artifact. The runtime image installs no pip at all.
"""

from __future__ import annotations

import importlib.metadata as metadata
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: "name[extra]>=1.2,<2" -> "name"
_NAME = re.compile(r"[A-Za-z0-9._-]+")


def main() -> int:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    names: list[str] = []
    for spec in project.get("dependencies", []):
        match = _NAME.match(spec.strip())
        if match:
            names.append(match.group(0))
    if not names:
        print("no runtime dependencies declared", file=sys.stderr)
        return 1
    for name in names:
        print(f"{name}=={metadata.version(name)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
