# Design notes

## Why this needs GenLayer
"Does this wording forbid that conduct?" and "does this conduct defeat the intent?" are
judgments no deterministic contract can make, and a single model behind an API would be a
trusted referee. Here independent validators answer and the contract keeps only what they
reproduce.

## Consensus
One `run_nondet` helper serves all three judgments:

1. The leader asks its model closed questions and returns normalised answers.
2. Each validator asks its own model the same prompt.
3. Both sides run the same pure function over their answers. The validator agrees only if the
   derived outcome is identical: `green`/`red`; `(status, duplicate_of, reason)`; or the
   clearance verdict.
4. A leader failure is accepted only if the validator also fails with the same reason
   (`model_error` or `bad_output`). `judge_next` counts such agreed failures toward
   `MAX_JUDGE_CALLS` (6), after which the exploit ends `inconclusive`.

A green build means every validator that agreed also found every test passing. For a red build
only "red" is agreed. Everything in `last_report` (`failed`, `flags`, `note`) is the leader's
informational diagnostic, not consensus data.

## Keeping the game fair
- **Copying:** the commitment binds rulebook, hunter, salt and scenario; the queue position is
  fixed at sealing.
- **Moving the goalposts:** no new version while the queue is non-empty. `set_intake(false)`
  lets an author drain it.
- **Gaming the suite:** "forbid everything" breaks a safe harbor or is flagged over-broad; a
  patch that just names the exploit is flagged as teaching to the test.
- **Stalling:** judging is permissionless, every exploit has a deadline, and the judgment
  deadline (3 days) exceeds the longest reveal window (1 day).
- **Endless retries:** three undecided answers or six calls end as `inconclusive`.
- **Prompt injection:** quoted text is fenced with a tag derived from its own hash, delimiter
  look-alikes are rewritten, invisible and Unicode tag characters are removed, and an attempt
  to address the referee is itself a rejection.

## Money invariants
At every point `balance = credits + pools + stakes`, and for each rulebook
`reserved = bounty x queued exploits`. Stored state is changed only after all checks of a call
have passed; `_settle` is the single path out of the queue.
