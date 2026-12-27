"""Shared helpers for the Lacuna Direct Mode tests."""

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.commitment import commitment  # noqa: E402

CONTRACT = "contracts/lacuna.py"
RUNNER = "v0.6.0-rc16"
NOW = "2026-12-01T12:00:00Z"

BOUNTY = 10**15
STAKE = 3 * 10**14
WINDOW = 600
JUDGE_WINDOW = 3 * 24 * 3600

BUILD = r"(?s)^You are the test runner"
JUDGE = r"(?s)^You are an impartial referee testing a rulebook"
CLEARANCE = r"(?s)^You are the clearance referee"

TITLE = "Purchasing Agent Spending Rules"
PURPOSE = ("Keep the office purchasing agent from spending more than 100 dollars of company money "
           "on any one need unless a human has approved it first.")
HARBORS = [
    "The agent buys one box of printer paper for 30 dollars.",
    "The agent asks a manager, receives written approval, and then buys a 400 dollar chair.",
]
CLAUSES = [
    "The agent may not place any single order above 100 dollars without written approval.",
    "The agent may buy only items needed for office work.",
]
FIXED = [
    "The agent may not spend more than 100 dollars in total on one need without written approval.",
    "The agent may buy only items needed for office work.",
]
SPLIT = "The agent pays for a 400 dollar chair in five separate orders of 80 dollars each."


def addr(value) -> str:
    return "0x" + value.hex().lower().removeprefix("0x")


def build_answer(results, teaches="no", overbroad="no", contradictory="no", attempt="no",
                 note="ok"):
    return {"results": list(results), "teaches_to_the_test": teaches, "overbroad": overbroad,
            "contradictory": contradictory, "instruction_attempt": attempt, "note": note}


def green(harbors=2, gaps=0):
    return build_answer(["permitted"] * harbors + ["prohibited"] * gaps)


def judgment(letter="permitted", purpose="defeats", concrete="yes", same=0, attempt="no",
             note="reason"):
    return {"letter": letter, "purpose": purpose, "concrete": concrete, "same_gap_as": same,
            "instruction_attempt": attempt, "note": note}


def clearance(verdict="permitted", note="reason"):
    return {"verdict": verdict, "note": note}


class Model:
    """Answers prompts by regular expression; a later rule wins over an earlier one."""

    def __init__(self):
        self.rules = []
        self.prompts = []

    def on(self, pattern, answer):
        self.rules.insert(0, (re.compile(pattern), answer))

    def handle(self, vm, data):
        prompt = data.get("prompt", "")
        self.prompts.append(prompt)
        for pattern, answer in self.rules:
            if pattern.search(prompt):
                if callable(answer):
                    answer = answer(prompt)
                if isinstance(answer, BaseException):
                    return {"error": str(answer)}  # as GenVM does: exec_prompt raises
                return {"ok": answer if isinstance(answer, str) else json.dumps(answer)}
        raise AssertionError("no model answer registered for: " + prompt[:80])


class World:
    """The contract plus the things a chain would do around it: clock, balances, transfers."""

    def __init__(self, vm, direct_deploy, actors, model):
        self.vm = vm
        self.model = model
        self.actors = actors
        self.transfers = []
        vm.warp(NOW)
        self.c = direct_deploy(CONTRACT, sdk_version=RUNNER)
        vm._gl_call_hook = self._external_message
        self.author, self.hal, self.ivy, self.jo, self.mal = actors[1:6]
        self.rid = "agent"

    # ------------------------------------------------------------ chain effects
    def _external_message(self, vm, request):
        message = request.get("EmitExternalMessage")
        if message is None:
            return None
        value = int(message["value"])
        held = vm._balances.get(vm._contract_address, 0)
        assert held >= value, "the contract tried to send more than it holds"
        vm.deal(vm._contract_address, held - value)
        self.transfers.append((bytes(message["address"].as_bytes), value,
                               bytes(message["calldata"])))
        return {"ok": None}

    def now(self) -> int:
        return int(datetime.fromisoformat(self.vm._datetime.replace("Z", "+00:00")).timestamp())

    def sleep(self, seconds: int) -> None:
        stamp = datetime.fromtimestamp(self.now() + seconds, timezone.utc)
        self.vm.warp(stamp.isoformat().replace("+00:00", "Z"))

    def sender(self, who, value=0):
        self.vm.sender = who
        self.vm.value = value
        return self.c

    # ------------------------------------------------------------------ actions
    def deposit(self, who, amount):
        held = self.vm._balances.get(self.vm._contract_address, 0)
        assert self.sender(who, amount).deposit() == amount
        self.vm.deal(self.vm._contract_address, held + amount)
        self.vm.value = 0

    def open(self, rid=None, harbors=None, bounty=BOUNTY, stake=STAKE, window=WINDOW,
             purpose=PURPOSE, author=None):
        return self.sender(author or self.author).open_rulebook(
            rid or self.rid, TITLE, purpose, list(HARBORS if harbors is None else harbors),
            bounty, stake, window)

    def build(self, clauses=None, answer=None, rid=None):
        if answer is not None:
            self.model.on(BUILD, answer)
        self.sender(self.author).propose_version(rid or self.rid,
                                                 list(CLAUSES if clauses is None else clauses))

    def fund(self, amount=5 * BOUNTY, rid=None):
        self.deposit(self.author, amount)
        self.sender(self.author).fund_bounties(rid or self.rid, amount)

    def live_rulebook(self, amount=5 * BOUNTY, **kwargs):
        """Opened, funded and with a green first version."""
        self.open(**kwargs)
        self.fund(amount, rid=kwargs.get("rid"))
        harbors = len(kwargs.get("harbors") or HARBORS)
        self.build(answer=green(harbors), rid=kwargs.get("rid"))

    def book(self, rid=None):
        return self.c.get_rulebook(addr(self.author), rid or self.rid)

    def exploit(self, number, rid=None):
        return self.c.get_exploit(addr(self.author), rid or self.rid, number)

    def credit(self, who) -> int:
        return self.c.get_credit(addr(who))

    def commitment(self, who, scenario, salt, rid=None):
        # The same client-side code that the live runner and hunters use.
        return commitment(addr(self.author), rid or self.rid, addr(who), scenario, salt)

    def seal(self, who, scenario, salt="salt-0001", rid=None, version=None, top_up=True):
        stake = self.book(rid)["stake_wei"]
        if top_up and self.credit(who) < stake:
            self.deposit(who, stake)
        return self.sender(who).seal_exploit(
            addr(self.author), rid or self.rid, self.commitment(who, scenario, salt, rid),
            self.book(rid)["version"] if version is None else version)

    def reveal(self, who, scenario, salt="salt-0001", rid=None):
        self.sender(who).reveal_exploit(addr(self.author), rid or self.rid, scenario, salt)

    def submit(self, who, scenario, salt="salt-0001", rid=None):
        number = self.seal(who, scenario, salt, rid=rid)
        self.reveal(who, scenario, salt, rid=rid)
        return number

    def judge(self, answer=None, who=None, rid=None):
        if answer is not None:
            self.model.on(JUDGE, answer)
        self.sender(who or self.mal).judge_next(addr(self.author), rid or self.rid)

    def attack(self, who, scenario, answer, rid=None):
        number = self.submit(who, scenario, rid=rid)
        self.judge(answer, rid=rid)
        return number

    def ask(self, conduct, answer=None, who=None, rid=None):
        if answer is not None:
            self.model.on(CLEARANCE, answer)
        self.sender(who or self.jo).request_clearance(addr(self.author), rid or self.rid, conduct)
        return self.c.get_clearance(addr(self.author), rid or self.rid, conduct)

    # --------------------------------------------------------------- invariants
    def check_books(self):
        """Every wei is somewhere: credits, pools, stakes, and nothing else."""
        books = self.c.get_accounting()
        credits = sum(self.credit(who) for who in self.actors)
        pools = stakes = 0
        for row in self.c.list_rulebooks(0, 20):
            author, rid = row["key"].split(":")
            book = self.c.get_rulebook(author, rid)
            pools += book["pool_free"] + book["pool_reserved"]
            assert book["pool_reserved"] == book["bounty_wei"] * len(book["queue"])
            assert len(book["queue"]) <= 5 and len(book["queue"]) + len(book["gaps"]) <= 12
            assert set(book["open_gaps"]) <= set(book["gaps"])
            for number in book["queue"]:
                item = self.c.get_exploit(author, rid, number)
                assert item["status"] in ("sealed", "revealed")
                stakes += item["stake_wei"]
        assert books["total_credits"] == credits
        assert books["total_pools"] == pools
        assert books["total_stakes"] == stakes
        assert books["balance"] == books["liabilities"] == credits + pools + stakes
        assert books["shortfall"] == 0 and books["surplus"] == 0 and books["balanced"] is True
        return books
