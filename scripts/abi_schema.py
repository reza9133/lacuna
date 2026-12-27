#!/usr/bin/env python3
"""Generate the contract ABI with the SDK of the runner that Studionet executes.

genvm-linter 0.11.0 cannot unpack the GenVM v0.4 runners, so this uses the runner loader of
genlayer-test: it loads the pinned SDK (host calls mocked, nothing executes) and runs the
SDK's own schema reflection, which rejects unsupported types and method signatures.

    python scripts/abi_schema.py --write artifacts/lacuna.abi.json
    python scripts/abi_schema.py --check artifacts/lacuna.abi.json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts" / "lacuna.py"
RUNNER = "v0.6.0-rc16"


def schema() -> dict:
    import numpy  # noqa: F401  (the SDK registers numpy types only if numpy is loaded)

    host = MagicMock()
    host.FAKE_VM = True
    sys.modules["_genlayer_wasi"] = host
    os.environ["GENERATING_DOCS"] = "true"
    from gltest.direct.sdk_loader import setup_sdk_paths

    setup_sdk_paths(CONTRACT, RUNNER)
    from genlayer._internal.get_schema import get_schema

    spec = importlib.util.spec_from_file_location("lacuna_for_abi", CONTRACT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return get_schema(module.Lacuna)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args(argv)
    payload = json.dumps(schema(), indent=2) + "\n"
    methods = json.loads(payload)["methods"]
    views = sum(1 for m in methods.values() if m.get("readonly"))
    print(f"runner={RUNNER} methods={len(methods)} view={views} write={len(methods) - views}")
    if args.write:
        args.write.parent.mkdir(parents=True, exist_ok=True)
        args.write.write_text(payload, encoding="utf-8")
        print(f"wrote {args.write}")
    elif not args.check.exists() or args.check.read_text(encoding="utf-8") != payload:
        print(f"{args.check} is out of date", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
