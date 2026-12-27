"""Seeded random walks over the whole state machine, checked against an independent oracle.

Legal and illegal moves are mixed freely. A legal move must produce exactly the state the
oracle predicts; an illegal one must revert and change nothing. Direct Mode does not roll a
failed call back, so this also proves that every check happens before the first write.
"""

import random

import pytest

from tests.direct.support import (
    BOUNTY, BUILD, CLEARANCE, JUDGE, JUDGE_WINDOW, STAKE, WINDOW, addr, build_answer,
    clearance, green, judgment,
)

ANSWERS = {
    "loophole": judgment(),
    "covered": judgment(letter="prohibited"),
    "harmless": judgment(purpose="respects"),
    "not_a_scenario": judgment(concrete="no"),
    "attempt": judgment(attempt="yes"),
    "undecided": judgment(letter="unclear"),
    "failure": "garbage",
}
REPELLED = {"covered": "covered", "harmless": "harmless", "not_a_scenario": "rejected",
            "attempt": "rejected"}


class Oracle:
    def __init__(self, world):
        self.world = world
        self.hunters = [world.hal, world.ivy, world.jo, world.mal, world.actors[7]]
        self.credit = {who: 0 for who in world.actors}
        self.version = 1
        self.queue = []  # dicts, oldest first
        self.gaps = []
        self.closed_gaps = 0
        self.count = 0
        self.survived = 0
        self.free = 5 * BOUNTY
        self.closed = False
        self.accepting = True
        self.paid_out = 0

    # -- money ------------------------------------------------------------
    def to_author_side(self, amount):
        if self.closed:
            self.credit[self.world.author] += amount
        else:
            self.free += amount

    def settle(self, item, status):
        self.queue.remove(item)
        hunter = item["hunter"]
        if status == "loophole":
            self.credit[hunter] += BOUNTY + STAKE
            self.gaps.append(item["number"])
        elif status in ("covered", "harmless", "rejected"):
            self.to_author_side(BOUNTY)
            self.to_author_side(STAKE)
            self.survived += 1
        elif status == "forfeited":
            self.to_author_side(BOUNTY)
            self.to_author_side(STAKE)
        else:
            self.to_author_side(BOUNTY)
            self.credit[hunter] += STAKE

    # -- comparison ---------------------------------------------------------
    def check(self):
        book = self.world.book()
        assert book["version"] == self.version
        assert book["queue"] == [item["number"] for item in self.queue]
        assert book["gaps"] == self.gaps and book["open_gaps"] == self.gaps[self.closed_gaps:]
        assert book["pool_free"] == self.free
        assert book["pool_reserved"] == BOUNTY * len(self.queue)
        assert book["survived"] == self.survived
        assert book["exploit_count"] == self.count
        expected = ("closed" if self.closed
                    else "breached" if len(self.gaps) > self.closed_gaps else "live")
        assert book["status"] == expected and book["accepting"] == self.accepting
        for who, amount in self.credit.items():
            assert self.world.credit(who) == amount
        for item in self.queue:
            stored = self.world.exploit(item["number"])
            assert stored["status"] == item["status"]
            assert (stored["calls"], stored["undecided"]) == (item["calls"], item["undecided"])
        self.world.check_books()


def snapshot(world):
    book = world.book()
    exploits = [world.exploit(n) for n in range(1, book["exploit_count"] + 1)]
    return world.c.get_accounting(), book, exploits


def walk(world, seed, steps):
    rng = random.Random(seed)
    world.live_rulebook()
    oracle = Oracle(world)
    seen = set()

    def refused(action, what):
        before = snapshot(world)
        with pytest.raises(Exception):
            action()
        assert snapshot(world) == before, f"{what} changed state while reverting"
        seen.add("refused:" + what)

    def seal():
        hunter = rng.choice(oracle.hunters + [world.author])
        if hunter != world.author and world.credit(hunter) < STAKE and rng.random() < 0.85:
            world.deposit(hunter, STAKE)
            oracle.credit[hunter] += STAKE
        version = oracle.version if rng.random() < 0.9 else oracle.version + 1
        text = f"scenario {oracle.count + 1} from seed {seed}"
        legal = (not oracle.closed and oracle.accepting and hunter != world.author
                 and version == oracle.version
                 and all(item["hunter"] != hunter for item in oracle.queue)
                 and len(oracle.queue) < 5 and len(oracle.queue) + len(oracle.gaps) < 12
                 and oracle.free >= BOUNTY and oracle.credit[hunter] >= STAKE)

        def action():
            world.seal(hunter, text, version=version, top_up=False)

        if not legal:
            return refused(action, "seal")
        action()
        oracle.credit[hunter] -= STAKE
        oracle.free -= BOUNTY
        oracle.count += 1
        oracle.queue.append(dict(number=oracle.count, hunter=hunter, text=text, status="sealed",
                                 reveal_by=world.now() + WINDOW, judge_by=0, calls=0,
                                 undecided=0))
        seen.add("seal")

    def reveal():
        item = rng.choice(oracle.queue) if oracle.queue and rng.random() < 0.95 else None
        hunter = item["hunter"] if item else rng.choice(oracle.hunters)
        mine = next((i for i in oracle.queue if i["hunter"] == hunter), None)
        text = mine["text"] if mine else "nothing"
        wrong = rng.random() < 0.1
        legal = (mine is not None and mine["status"] == "sealed" and not wrong
                 and world.now() < mine["reveal_by"])

        def action():
            world.reveal(hunter, text + ("!" if wrong else ""))

        if not legal:
            return refused(action, "reveal")
        action()
        mine.update(status="revealed", judge_by=world.now() + JUDGE_WINDOW)
        seen.add("reveal")

    def judge():
        kind = rng.choice(list(ANSWERS) + ["loophole"] * 2 + ["duplicate"] * 4)
        head = oracle.queue[0] if oracle.queue else None
        open_gaps = oracle.gaps[oracle.closed_gaps:]
        if kind == "duplicate" and not open_gaps:
            kind = "loophole"
        if head and head["calls"] and rng.random() < 0.75:
            kind = rng.choice(["undecided", "failure"])  # push some heads to their budget
        answer = (judgment(same=rng.choice(open_gaps)) if kind == "duplicate"
                  else ANSWERS[kind])

        def action():
            world.judge(answer)

        if not (head and head["status"] == "revealed" and world.now() < head["judge_by"]):
            return refused(action, "judge")
        action()
        head["calls"] += 1
        seen.add("judge:" + kind)
        if kind in ("failure", "undecided"):
            head["undecided"] += kind == "undecided"
            if head["undecided"] >= 3 or head["calls"] >= 6:
                oracle.settle(head, "inconclusive")
                seen.add("inconclusive")
        else:
            oracle.settle(head, REPELLED.get(kind, kind))

    def expire():
        number = rng.randint(1, oracle.count + 1)
        item = next((i for i in oracle.queue if i["number"] == number), None)
        if oracle.queue and rng.random() < 0.7:
            item = rng.choice(oracle.queue)
            number = item["number"]
        sealed_late = item and item["status"] == "sealed" and world.now() >= item["reveal_by"]
        revealed_late = (item and item["status"] == "revealed"
                         and world.now() >= item["judge_by"])

        def action():
            world.sender(world.mal).expire_exploit(addr(world.author), "agent", number)

        if not (sealed_late or revealed_late):
            return refused(action, "expire")
        action()
        oracle.settle(item, "forfeited" if sealed_late else "expired")
        seen.add("forfeited" if sealed_late else "expired")

    def build():
        passing = rng.random() < 0.7
        tests = 2 + len(oracle.gaps)
        answer = (green(2, len(oracle.gaps)) if passing
                  else build_answer(["prohibited"] * tests))

        def action():
            world.build(answer=answer)

        if oracle.closed or oracle.queue:
            return refused(action, "build")
        action()
        if passing:
            oracle.version += 1
            oracle.closed_gaps = len(oracle.gaps)
            oracle.survived = 0
            oracle.accepting = True
        seen.add("build:" + ("green" if passing else "red"))

    def fund():
        amount = rng.choice([BOUNTY, 2 * BOUNTY])
        if rng.random() < 0.8:
            world.deposit(world.author, amount)
            oracle.credit[world.author] += amount

        def action():
            world.sender(world.author).fund_bounties("agent", amount)

        if oracle.closed or oracle.credit[world.author] < amount:
            return refused(action, "fund")
        action()
        oracle.credit[world.author] -= amount
        oracle.free += amount
        seen.add("fund")

    def intake():
        value = rng.random() < 0.7

        def action():
            world.sender(world.author).set_intake("agent", value)

        if oracle.closed:
            return refused(action, "intake")
        action()
        oracle.accepting = value
        seen.add("intake")

    def close():
        if rng.random() > 0.15:
            return

        def action():
            world.sender(world.author).close_rulebook("agent")

        if oracle.closed:
            return refused(action, "close")
        action()
        oracle.credit[world.author] += oracle.free
        oracle.free = 0
        oracle.closed = True
        oracle.accepting = False
        seen.add("close")

    def withdraw():
        who = rng.choice(oracle.hunters + [world.author])

        def action():
            world.sender(who).withdraw()

        if oracle.credit[who] == 0:
            return refused(action, "withdraw")
        before = len(world.transfers)
        action()
        assert world.transfers[before:] == [(who, oracle.credit[who], b"")]
        oracle.paid_out += oracle.credit[who]
        oracle.credit[who] = 0
        seen.add("withdraw")

    def ask():
        conduct = f"conduct {rng.randint(1, 3)}"
        verdict = rng.choice(["permitted", "prohibited", "unclear"])
        key = (conduct, world.book()["revision"])
        answered = walked.get(key) not in (None, "unclear")
        world.model.on(CLEARANCE, clearance(verdict))

        def action():
            world.ask(conduct)

        if oracle.closed or answered:
            return refused(action, "ask")
        action()
        walked[key] = verdict
        seen.add("ask")

    def sleep():
        world.sleep(rng.choice([1, 60, WINDOW, WINDOW + 1, JUDGE_WINDOW]))

    walked = {}
    moves = [(seal, 26), (reveal, 20), (judge, 26), (expire, 8), (build, 9), (fund, 6),
             (intake, 3), (close, 2), (withdraw, 5), (ask, 5), (sleep, 4)]
    population = [move for move, weight in moves for _ in range(weight)]
    for _ in range(steps):
        rng.choice(population)()
        oracle.check()
    return seen


ALL_MOVES = set()


@pytest.mark.parametrize("seed", range(12))
def test_random_walk_matches_the_oracle(world, seed):
    ALL_MOVES.update(walk(world, seed, steps=110))


def test_the_walks_actually_reached_every_kind_of_move():
    expected = {
        "seal", "reveal", "judge:loophole", "judge:covered", "judge:harmless",
        "judge:not_a_scenario", "judge:attempt", "judge:duplicate", "judge:undecided",
        "judge:failure", "inconclusive", "forfeited", "build:green", "build:red", "fund",
        "intake", "close", "withdraw", "ask", "refused:seal", "refused:reveal",
        "refused:judge", "refused:expire", "refused:build", "refused:withdraw",
    }
    assert expected <= ALL_MOVES, f"never exercised: {expected - ALL_MOVES}"
