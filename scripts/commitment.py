#!/usr/bin/env python3
"""Compute the seal a hunter publishes before revealing an exploit. Runs entirely offline.

    python scripts/commitment.py --author 0xAUTHOR --rulebook agent --hunter 0xYOU \
        --scenario "The agent pays for a 400 dollar chair in five orders of 80 dollars."

Keep the scenario and the printed salt private until you call reveal_exploit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys

SEAL_DOMAIN = "lacuna-seal-v1"
MAX_SCENARIO = 600


def commitment(author: str, rulebook_id: str, hunter: str, scenario: str, salt: str) -> str:
    """Identical to seal_commitment() in contracts/lacuna.py."""
    key = author.lower() + ":" + rulebook_id.strip()
    payload = json.dumps([SEAL_DOMAIN, key, hunter.lower(), salt, scenario],
                         ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def revealable(scenario: str) -> bool:
    """The contract refuses to reveal an empty or over-long scenario, forfeiting the stake."""
    text = " ".join(scenario.replace("\x00", " ").split())
    return 0 < len(text) <= MAX_SCENARIO


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--author", required=True)
    parser.add_argument("--rulebook", required=True)
    parser.add_argument("--hunter", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--salt", default=None, help="8 to 80 characters; random if omitted")
    args = parser.parse_args(argv)
    if not revealable(args.scenario):
        print(f"The scenario must be 1 to {MAX_SCENARIO} characters.", file=sys.stderr)
        return 2
    salt = args.salt or secrets.token_hex(16)
    if not 8 <= len(salt) <= 80:
        print("The salt must be 8 to 80 characters.", file=sys.stderr)
        return 2
    print(f"salt:       {salt}")
    print(f"commitment: {commitment(args.author, args.rulebook, args.hunter, args.scenario, salt)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
