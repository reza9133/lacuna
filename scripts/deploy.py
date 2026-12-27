#!/usr/bin/env python3
"""Deploy contracts/lacuna.py to Studionet and print its address.

    python scripts/deploy.py

The deployer key is the "author" test key in .live/accounts.json (created if missing).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import live_e2e as live  # noqa: E402


def main() -> int:
    keys = live.load_keys()
    try:
        chain = live.GenLayerChain(keys)
        live.save_keys(keys)
        mode, detail = chain.fee_mode()
        if mode != "v0.123":
            raise live.ChainError(f"unsupported endpoint ({mode}): {detail}")
        if chain.balance("author") < live.FEE_BUFFER:
            chain.fund("author", 2 * live.FEE_BUFFER)
        address, tx_hash = chain.deploy(live.CONTRACT_PATH.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001 - a CLI should explain, not dump
        print(f"deployment failed: {error}", file=sys.stderr)
        return 1
    (live.STATE_DIR / "deployed-address.txt").write_text(address + "\n")
    print(f"contract: {address}")
    print(f"explorer: {live.EXPLORER_ADDRESS}{address}")
    print(f"tx:       {live.EXPLORER_TX}{tx_hash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
