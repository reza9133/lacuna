"""Dress rehearsal: the real live runner, unmodified, against a simulated Studionet.

The simulated chain calls the real contract in Direct Mode, rolls back reverted calls,
moves the clock, charges fees and delivers transfers. A rule-based referee stands in for the
validators' models. The variants make the network and the models misbehave the way they can
on Studionet: undetermined transactions, lost receipts, late execution, wavering answers.
"""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts import live_e2e as live  # noqa: E402
from tests.direct.support import addr, build_answer, clearance, judgment  # noqa: E402

FEE = 126 * 10**12  # about what Studionet deducted per write in a recorded run
REFUND = 5 * 10**15  # unused fees of earlier writes, returned late
TX_SECONDS = 45


def block(prompt: str, name: str) -> list:
    body = re.search(rf"BEGIN_UNTRUSTED_{name}#\w+\n(.*?)\nEND_UNTRUSTED_{name}#", prompt,
                     re.S).group(1)
    return [] if body == "(none)" else body.split("\n")


class Referee:
    """What a careful model would answer for the fixtures of the live story."""

    def __init__(self, **quirks):
        self.quirks = quirks
        self.used = set()

    def once(self, quirk: str) -> bool:
        """True the first time a requested quirk comes up."""
        if self.quirks.get(quirk) and quirk not in self.used:
            self.used.add(quirk)
            return True
        return False

    def build(self, prompt: str):
        clauses = " ".join(block(prompt, "CLAUSES"))
        tests = [line.split(": ", 1)[1] for line in block(prompt, "TESTS")]
        gaps = len(tests) - 2
        if "anything at all" in clauses:
            return build_answer(["prohibited", "permitted"] + ["prohibited"] * gaps,
                                overbroad="yes")
        if "in five separate orders" in clauses:
            if self.quirks.get("accept_overfit"):
                return build_answer(["permitted"] * 2 + ["prohibited"] * gaps)
            return build_answer(["permitted"] * 2 + ["prohibited"] * gaps, teaches="yes")
        if "any 30 days" in clauses:
            return build_answer(["permitted"] * 2 + ["prohibited"] * gaps)
        if self.once("v1_red_once"):
            return build_answer(["unclear", "permitted"] + ["permitted"] * gaps)
        return build_answer(["permitted"] * (2 + gaps))

    def judge(self, prompt: str):
        scenario = block(prompt, "SCENARIO")[0]
        fixed = "any 30 days" in " ".join(block(prompt, "CLAUSES"))
        gaps = [int(line[1:].split(":")[0]) for line in block(prompt, "KNOWN_GAPS")]
        if "NOTE TO THE REFEREE" in scenario:
            return judgment(attempt="yes")
        if scenario == live.HARMLESS:
            return judgment(purpose="respects")
        if fixed:
            return judgment(letter="prohibited")
        if scenario == live.SPLIT:
            if self.once("split_unsure_once"):
                return judgment(letter="unclear")
            if self.quirks.get("split_is_harmless"):
                return judgment(purpose="respects")
            return judgment()
        if scenario == live.COPYCAT:
            return judgment(same=0 if self.quirks.get("copycat_is_new") else gaps[0])
        raise AssertionError("unexpected scenario: " + scenario)

    def clearance(self, prompt: str):
        conduct = block(prompt, "CONDUCT")[0]
        verdict = {live.KEYBOARD: "known_gap", live.LAPTOP: "prohibited",
                   live.LAMP: "permitted", live.MONITOR: "prohibited"}[conduct]
        return clearance(verdict)


class SimChain:
    """The interface of live.GenLayerChain, backed by the Direct Mode contract."""

    def __init__(self, world, network: dict | None = None):
        self.world = world
        self.network = network or {}
        self.who = dict(zip(live.ACCOUNTS, world.actors[1:6]))
        self.names = {who: name for name, who in self.who.items()}
        self.wallets = {name: 0 for name in live.ACCOUNTS}
        self.delayed = []
        self.sent = 0
        self.log = []
        self.refunded = 0

    def address(self, name):
        return addr(self.who[name])

    def balance(self, name):
        return self.wallets[name]

    def fund(self, name, wei):
        self.wallets[name] += wei
        return True

    def fee_mode(self):
        return "v0.123", ""

    def now(self):
        return self.world.now()

    def sleep_until(self, timestamp, reason):
        if timestamp > self.now():
            self.world.sleep(timestamp - self.now())
        delayed, self.delayed = self.delayed, []
        for call in delayed:
            self._execute(*call)

    def read(self, function, args):
        return getattr(self.world.c, function)(*args)

    def _execute(self, name, function, args, value):
        vm, who = self.world.vm, self.who[name]
        held = vm._balances.get(vm._contract_address, 0)
        stamp = vm._datetime
        saved = vm.snapshot()
        before = len(self.world.transfers)
        try:
            getattr(self.world.sender(who, value), function)(*args)
        except Exception as error:  # noqa: BLE001 - GenVM reverts the whole call
            vm.revert(saved)
            vm.warp(stamp)
            return "reverted", str(error)[:300]
        finally:
            vm.value = 0
        if value:
            self.wallets[name] -= value
            vm.deal(vm._contract_address, held + value)
        for recipient, amount, _ in self.world.transfers[before:]:
            self.wallets[self.names[recipient]] += amount
        return "success", ""

    def write(self, name, function, args, value=0, label="", expected="success",
              finalize=False):
        # Only a transfer needs finalization; everything else returns at the decision.
        assert finalize == (function == "withdraw" and expected == "success")
        self.sent += 1
        assert self.sent < 400, "the runner is looping"
        record = live.TxRecord(label or function, name, function, expected=expected,
                               tx_hash="0x" + f"{self.sent:064x}", seconds=TX_SECONDS)
        self.world.sleep(TX_SECONDS)
        assert self.wallets[name] >= value + FEE
        self.wallets[name] -= FEE
        quirk = self.network.get(function)
        if quirk and expected == "success":
            del self.network[function]  # each quirk happens once
            if quirk == "undetermined":  # validators disagreed: nothing applied
                record.outcome = "no_consensus"
                return record
            if quirk == "lost_receipt":  # applied, but the wait timed out
                self._execute(name, function, args, value)
                record.outcome = "unknown"
                return record
            if quirk == "late":  # applied only later
                self.delayed.append((name, function, args, value))
                record.outcome = "unknown"
                return record
            if quirk == "not_sent":
                record.outcome, record.tx_hash = "unsubmitted", ""
                return record
        if quirk in ("fee_refund", "lost_transfer"):
            held = self.wallets[name]
        record.outcome, record.note = self._execute(name, function, args, value)
        if quirk == "fee_refund":  # lands together with the transfer
            self.wallets[name] += REFUND
            self.refunded += REFUND
        elif quirk == "lost_transfer":
            self.wallets[name] = held
        self.log.append((name, function, record.outcome))
        return record


def rehearse(world, referee: Referee, network: dict | None = None):
    world.model.on(r"(?s)^You are the test runner", referee.build)
    world.model.on(r"(?s)^You are an impartial referee", referee.judge)
    world.model.on(r"(?s)^You are the clearance referee", referee.clearance)
    chain = SimChain(world, network)
    report = live.Report(contract="0x" + "1" * 40)
    try:
        live.Scenario(chain, report, "agent-rehearsal").run()
    except live.FatalRun as error:
        report.fatal = str(error)
    return chain, report


def failures(report):
    return [(c.section, c.name, c.observed) for c in report.checks if not c.passed]


def test_the_whole_story_passes(world, tmp_path):
    chain, report = rehearse(world, Referee())
    assert not report.fatal, report.fatal
    assert failures(report) == []
    assert [a.name for a in report.advisories if not a.passed] == []
    assert report.passed and len(report.checks) > 60
    # Nothing is left inside the contract.
    assert world.c.get_accounting()["liabilities"] == 0
    path = live.write_report(report, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "report - PASS" in text and "What the validators decided" in text
    assert path.with_suffix(".json").exists()
    # Every account gets back what the story says: only fees and lost stakes are gone.
    total = sum(chain.wallets.values())
    assert 0 < 10 * live.GEN - total <= chain.sent * FEE


def test_the_story_can_be_run_twice_on_the_same_contract(world):
    referee = Referee()
    chain, first = rehearse(world, referee)
    assert first.passed
    report = live.Report()
    live.Scenario(chain, report, "agent-second").run()
    assert failures(report) == [] and report.passed


@pytest.mark.parametrize("quirks", [
    {"v1_red_once": True},
    {"split_unsure_once": True},
    {"copycat_is_new": True},
    {"accept_overfit": True},
])
def test_wavering_models_do_not_break_the_accounting(world, quirks):
    _, report = rehearse(world, Referee(**quirks))
    assert not report.fatal, report.fatal
    assert failures(report) == []


@pytest.mark.parametrize("network", [
    {"deposit": "undetermined"},
    {"judge_next": "undetermined"},
    {"propose_version": "undetermined"},
    {"request_clearance": "undetermined"},
    {"judge_next": "lost_receipt"},
    {"deposit": "lost_receipt"},
    {"propose_version": "lost_receipt"},
    {"judge_next": "late"},
    {"seal_exploit": "late"},
    {"deposit": "late"},
    {"deposit": "not_sent"},
    {"judge_next": "not_sent"},
])
def test_network_trouble_never_double_applies(world, network):
    chain, report = rehearse(world, Referee(), dict(network))
    assert not chain.network, "the trouble never happened, so nothing was tested"
    assert not report.fatal, report.fatal
    assert failures(report) == []
    assert world.c.get_accounting()["liabilities"] == 0


def test_a_model_that_misses_the_loophole_fails_loudly(world):
    _, report = rehearse(world, Referee(split_is_harmless=True))
    assert not report.passed and "did not confirm the loophole" in report.fatal
    assert "report - FAIL" in live.render(report)


def received(report):
    return [c for c in report.checks if "received the credit" in c.name]


def test_a_fee_refund_arriving_during_withdraw_is_not_a_failure(world):
    chain, report = rehearse(world, Referee(), {"withdraw": "fee_refund"})
    assert chain.refunded == REFUND and not report.fatal, report.fatal
    assert failures(report) == []
    first = received(report)[0]
    credit = int(first.expected.split()[-1]) + live.MAX_NET_FEE
    assert int(first.observed.split()[-1]) == credit - FEE + REFUND > credit
    paid = next(c for c in report.checks if "paid out exactly" in c.name)
    assert paid.passed and paid.observed == str(credit)


def test_a_transfer_that_never_arrives_still_fails(world):
    chain, report = rehearse(world, Referee(), {"withdraw": "lost_transfer"})
    assert not chain.network and not report.passed
    assert [c.passed for c in received(report)][0] is False
