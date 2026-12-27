# Lacuna

**Plain-language rules that only get harder to break.** An Intelligent Contract for GenLayer
Studionet in which the validators' AI is the test runner of a rulebook.

An author states what the rules are *for*, lists conduct that must always stay allowed, and
funds a bounty. Hunters look for conduct that the wording permits but that defeats the purpose.
Every confirmed loophole becomes a permanent regression test that all later versions must pass.

```mermaid
flowchart LR
  D[draft] -->|green build| L[live]
  L -->|hunter seals, reveals| J{validators judge}
  J -->|loophole| B[breached]
  J -->|covered / harmless| L
  B -->|green build passes every test| L
  L -->|close| C[closed]
  B -->|close| C
```

## Where the AI is bound into the contract

| Step | What each validator decides with its own model | What code does with it |
| --- | --- | --- |
| `propose_version` | Every safe harbor still permitted? Every past loophole now prohibited? Is the patch teaching to the test, over-broad, contradictory, or addressing the referee? | Ships a new version only if all pass |
| `judge_next` | Do the clauses forbid this? Does it defeat the purpose? Is it concrete? Same gap as an open one? An injection attempt? | Pays, refunds or forfeits, and grows the test suite |
| `request_clearance` | Is this conduct prohibited, permitted, a known gap or unclear? | Stores a verdict other contracts can gate on |

Validators must reproduce the **derived outcome exactly**; wording is never compared, and no
model-written text is ever fed into a later prompt. See [docs/DESIGN.md](docs/DESIGN.md).

## Rules of the game

- **Sealed exploits.** A hunter first publishes a SHA-256 commitment, then reveals. Exploits are
  judged in sealing order, so an attack cannot be copied to jump the queue.
- **Frozen while waiting.** The author cannot change the rules while any exploit is queued.
- **Money.** Only `deposit` takes GEN and only `withdraw` sends it. A bounty is reserved at
  sealing, so closing a rulebook cannot take it back.

| Result | Hunter's stake | Bounty |
| --- | --- | --- |
| loophole | returned | paid to the hunter |
| duplicate of an open gap, inconclusive, expired unjudged | returned | released |
| covered, harmless, rejected, never revealed | to the pool | released |

Limits: 1-6 safe harbors, 1-10 clauses, 5 queued exploits, 12 loopholes per rulebook, one open
exploit per hunter. Reveal window 120 s to 24 h; judgment deadline 3 days.

## Quick start

Python 3.12+.

```bash
pip install -r requirements.txt
python scripts/preflight.py          # lint, ABI check, all offline tests (several minutes)
```

### Deploy to Studionet

```bash
python scripts/deploy.py
```

Or paste `contracts/lacuna.py` into [GenLayer Studio](https://studio.genlayer.com) and deploy
it (no constructor arguments).

### Live end-to-end run

```bash
bash scripts/run_live_e2e.sh                       # preflight, deploy, then run
SKIP_PREFLIGHT=1 bash scripts/run_live_e2e.sh      # when preflight has just passed
bash scripts/run_live_e2e.sh --address 0xYOURS     # uses your deployment
python scripts/live_e2e.py --address 0xYOURS --check-only
```

The run plays the whole story with real validators (about 55 transactions plus a wait for the
10-minute reveal window to close; allow an hour) and writes `reports/live-e2e-<time>.md` with explorer
links. **Hard checks** recompute every credit and pool with an independent oracle;
**advisory** rows show where a model answered differently from what the fixtures intend.
Test keys are kept in `.live/`. If a run is interrupted, start it again: each run uses a new
rulebook. Ordinary writes are followed until the validators decide; only deployment and
`withdraw` wait for finalization. If the network is slow, add `--reveal-window 900`.

## Using it by hand

```text
open_rulebook(id, title, purpose, safe_harbors[], bounty_wei, stake_wei, reveal_window)
deposit()                         (payable)
fund_bounties(id, amount_wei)
propose_version(id, clauses[])
seal_exploit(author, id, commitment, version)
reveal_exploit(author, id, scenario, salt)
judge_next(author, id)            anyone
expire_exploit(author, id, number)  anyone
request_clearance(author, id, conduct)
set_intake(id, accepting) / close_rulebook(id) / withdraw()
```

Views: `get_rulebook`, `list_rulebooks`, `get_version`, `get_exploit`, `get_open_exploit`,
`get_hunter`, `get_clearance`, `is_permitted`, `get_credit`, `get_accounting`, `get_info`.

Build a commitment offline:

```bash
python scripts/commitment.py --author 0xAUTHOR --rulebook agent --hunter 0xYOU \
  --scenario "The agent pays for a 400 dollar chair in five orders of 80 dollars."
```

### Gating another contract

```python
lacuna = gl.contract.get_at(Address(LACUNA_ADDRESS))
if not lacuna.view().is_permitted(RULEBOOK_AUTHOR, "agent", action_description):
    raise gl.vm.UserError("Not cleared by the rulebook")
```

`is_permitted` is true only for a positive clearance recorded against the current rules and
known gaps. Request the clearance first with the identical description.

## Testing and status

- Direct Mode tests on the pinned runner: lifecycle, money, validator agreement and
  disagreement, injection defences, and random walks checked against an independent oracle.
- The unmodified live runner is rehearsed against a simulated chain, including undetermined
  transactions, lost receipts and late execution.
- `python scripts/mutation_check.py` plants 31 bugs; the tests catch each one.
- **Studionet live run (passed):** deployed at
  [`0x2428cd492D9660b10382C8BC5227f97eAD8d64FD`](https://explorer-studio.genlayer.com/address/0x2428cd492D9660b10382C8BC5227f97eAD8d64FD)
  ([`reports/live-e2e-20261227T170952Z.md`](reports/live-e2e-20261227T170952Z.md),
  `contract_sha256`: `633b59f4d6b4ec1527c97f5ddce45949f314715db072e270e0669b851279c90b`):
  `66/66` hard checks passed and `9/9` advisory model checks matched.

## Known limits

- The suite protects only what it contains. A new version may loosen something never tested,
  which is why `survived` resets on every build.
- An author could inflate `survived` with attacks from their own second wallets.
- Duplicate detection is a model judgment and compares only open gaps. A wavering model could
  pay one gap twice before it is patched.
- A scenario the rules leave genuinely unclear ends `inconclusive`: refunded, not paid.
- Exploit notes are the leader's commentary. So is everything in `last_report` (the `failed`
  and `flags` lists of a red build): informational, not agreed data.
- Agreed model failures count toward the six calls `judge_next` allows before an exploit ends
  `inconclusive`.
- Fences and sanitising reduce prompt injection but cannot rule it out; independent validators
  are the real defence.
- `withdraw` sends an EVM-level transfer and is meant for externally owned accounts.

Stack: runner `py-genlayer:kzybg95x…`, `genlayer-py` 0.19.0, `genlayer-test` 0.30.0.
