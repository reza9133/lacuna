#!/usr/bin/env python3
"""Plant one bug at a time in a copy of the contract; the test suite must catch every one.

    python scripts/mutation_check.py            # all mutants
    python scripts/mutation_check.py 1 9        # mutants 1..9 only
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, GENVM_VERSION="v0.6.0-rc16")
FAST = ["tests/direct/test_rulebook.py", "tests/direct/test_exploits.py",
        "tests/direct/test_ratchet.py", "tests/direct/test_clearance.py",
        "tests/direct/test_consensus.py", "tests/direct/test_safety.py"]
SLOW = ["tests/direct/test_properties.py"]

MUTANTS = [
    ("duplicates get paid", 'return [DUPLICATE, analysis["same_gap_as"], ""]',
     'return [LOOPHOLE, 0, ""]'),
    ("winner keeps no stake", "            self._refund_stake(hunter_hex, stake)\n"
     "            rulebook.gaps", "            rulebook.gaps"),
    ("closed pool keeps bounty", "        if rulebook.closed:\n"
     "            self.total_pools = u256(int(self.total_pools) - amount)\n"
     "            self._pay(rulebook.author.as_hex.lower(), amount)\n        else:\n"
     "            rulebook.pool_free", "        if False:\n            pass\n        else:\n"
     "            rulebook.pool_free"),
    ("patch under a pending exploit", "        if rulebook.queue:", "        if False:"),
    ("author hunts itself", "if hunter_hex == rulebook.author.as_hex.lower():", "if False:"),
    ("stale version accepted", "if int(version) != int(rulebook.version):", "if False:"),
    ("reveal without matching", "if seal_commitment(key, hunter_hex, scenario, salt) != "
     "exploit.commitment:", "if False:"),
    ("queue jumping", "exploit = self._exploit(key, queue[0])",
     "exploit = self._exploit(key, queue[-1])"),
    ("judging after deadline", "if _now() >= int(exploit.judge_by):", "if False:"),
    ("expiry off by one", "exploit.status == SEALED and now >= int(exploit.reveal_by)",
     "exploit.status == SEALED and now > int(exploit.reveal_by)"),
    ("one retry too many", "MAX_UNDECIDED = 3", "MAX_UNDECIDED = 4"),
    ("build ignores flags", "    if any(analysis[flag] == YES for flag in BUILD_FLAGS):\n"
     "        return RED\n", ""),
    ("one gap treated as harbor", "(PERMITTED if index < harbor_count else PROHIBITED):\n"
     "            return RED", "(PERMITTED if index <= harbor_count else PROHIBITED):\n"
     "            return RED"),
    ("survival never resets", "        rulebook.survived = u32(0)\n", ""),
    ("closing version lost", "self._exploit(key, number).closed_in = u32(version)", "pass"),
    ("validator rubber-stamps", "return decide(their_view) == decide(mine[\"analysis\"])",
     "return True"),
    ("validator accepts any failure", "return (theirs[\"kind\"] == mine[\"kind\"]\n",
     "return True or (theirs[\"kind\"] == mine[\"kind\"]\n"),
    ("failure reason unbound", "\n                    and theirs[\"reason\"] == mine[\"reason\"])", ")"),
    ("any failure reason accepted", "and theirs.get(\"reason\") in FAILURE_REASONS",
     "and True"),
    ("unstated gap number means none", "    if isinstance(value, str):\n        text = value.strip()\n",
     "    if value in (None, \"\", \"none\"):\n        return 0\n    if isinstance(value, str):\n"
     "        text = value.strip()\n"),
    ("doubled gap prefix accepted", "            text = text[1:]\n",
     "            text = text.lstrip(\"Gg#\")\n"),
    ("withdraw keeps credit", "        self._spend(owner.as_hex.lower(), amount)\n"
     "        gl.chain", "        gl.chain"),
    ("close keeps the pool", "        rulebook.pool_free = u256(0)\n        self.total_pools",
     "        self.total_pools"),
    ("stale clearances survive", '+ str(int(rulebook.revision)) + ":"', '+ ":"'),
    ("answers can be re-rolled", 'if earlier is not None and json.loads(earlier)["verdict"] '
     "!= UNCLEAR:", "if False:"),
    ("delimiters can be forged", r'return re.sub(r"(?i)(begin|end)_untrusted_", '
     r'r"\1-untrusted-", visible)', "return visible"),
    ("predictable fence", "return _digest(FENCE_DOMAIN + \"|\" + canonical)[:16]",
     'return "0" * 16'),
    ("forfeit breaks the books", "            rulebook.pool_free = u256(int(rulebook.pool_free)"
     " + amount)\n            self.total_pools = u256(int(self.total_pools) + amount)\n\n"
     "    def _refund_stake", "            rulebook.pool_free = u256(int(rulebook.pool_free)"
     " + amount)\n\n    def _refund_stake"),
    ("closed gaps stay open", "numbers = _numbers(rulebook.gaps)[int(rulebook.gaps_closed):]",
     "numbers = _numbers(rulebook.gaps)"),
    ("suite grows without bound", "len(queue) + len(_numbers(rulebook.gaps)) >= MAX_GAPS",
     "False"),
    ("known gap out of thin air", "if verdict == KNOWN_GAP and not has_gaps:", "if False:"),
]


def caught(index: int) -> tuple[bool, str]:
    name, old, new = MUTANTS[index]
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder) / "lacuna"
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(
            ".venv", ".live", "reports", "__pycache__", ".git"))
        target = work / "contracts" / "lacuna.py"
        source = target.read_text(encoding="utf-8")
        if source.count(old) != 1:
            raise SystemExit(f"mutant '{name}' no longer matches the contract exactly once")
        target.write_text(source.replace(old, new), encoding="utf-8")
        for group in (FAST, SLOW):
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-x", "-q", *group], cwd=work, env=ENV,
                capture_output=True, text=True)
            if result.returncode != 0:
                failed = [line for line in result.stdout.splitlines() if line.startswith("FAILED")]
                return True, (failed[0][7:90] if failed else "error")
    return False, ""


def main() -> int:
    first = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    last = int(sys.argv[2]) if len(sys.argv) > 2 else len(MUTANTS)
    survivors = 0
    for index in range(first - 1, min(last, len(MUTANTS))):
        ok, evidence = caught(index)
        survivors += not ok
        print(f"{index + 1:2} {'caught' if ok else 'SURVIVED'}  {MUTANTS[index][0]:32} {evidence}",
              flush=True)
    print(f"survivors: {survivors}")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
