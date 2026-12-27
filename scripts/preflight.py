#!/usr/bin/env python3
"""Release gate: header, lint, ABI and every offline test. Run before deploying.

    python scripts/preflight.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts" / "lacuna.py"
HEADER = ["# v0.4.0",
          '# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }']
ENV = dict(os.environ, GENVM_VERSION="v0.6.0-rc16")


def step(title: str, command: list[str]) -> None:
    print(f"\n== {title}", flush=True)
    if subprocess.run(command, cwd=ROOT, env=ENV).returncode != 0:
        raise SystemExit(f"preflight failed at: {title}")


def main() -> int:
    if CONTRACT.read_text(encoding="utf-8").splitlines()[:2] != HEADER:
        raise SystemExit("the contract header must pin the Studionet v0.4 runner")
    linter = shutil.which("genvm-lint")
    if not linter:
        raise SystemExit("genvm-lint not found: python -m pip install -r requirements.txt")
    step("GenVM lint", [linter, "lint", str(CONTRACT)])
    step("ABI matches the source", [sys.executable, "scripts/abi_schema.py", "--check",
                                    "artifacts/lacuna.abi.json"])
    step("Direct Mode, client and rehearsal tests", [sys.executable, "-m", "pytest", "-q"])
    print("\npreflight passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
