"""Clearances: the hardened rules as a guardrail other people, agents and contracts consult."""

import pytest

from tests.direct.support import (
    CLEARANCE, FIXED, SPLIT, addr, clearance, green, judgment,
)

LAMP = "The agent buys a 20 dollar desk lamp."


def permitted(world, conduct=LAMP):
    return world.c.is_permitted(addr(world.author), "agent", conduct)


@pytest.mark.parametrize("verdict", ["permitted", "prohibited", "unclear"])
def test_a_clearance_records_the_verdict(world, verdict):
    world.live_rulebook()
    answer = world.ask(LAMP, clearance(verdict, "because"))
    assert answer == {"found": True, "status": "live", "verdict": verdict, "note": "because",
                      "version": 1}
    assert permitted(world) is (verdict == "permitted")


def test_known_gaps_are_part_of_the_question(world):
    world.live_rulebook()
    world.attack(world.hal, SPLIT, judgment())
    answer = world.ask("Three orders of 67 dollars for one keyboard.", clearance("known_gap"))
    assert answer["verdict"] == "known_gap" and answer["status"] == "breached"
    assert f"G1: {SPLIT}" in world.model.prompts[-1]
    assert not permitted(world, "Three orders of 67 dollars for one keyboard.")


def test_known_gap_is_impossible_without_a_gap(world):
    world.live_rulebook()
    with world.vm.expect_revert("[LLM_ERROR]"):
        world.ask(LAMP, clearance("known_gap"))


def test_answers_are_cached_until_the_rules_or_gaps_change(world):
    world.live_rulebook()
    world.ask(LAMP, clearance("permitted"))
    with world.vm.expect_revert("Already answered"):
        world.ask(LAMP, clearance("prohibited"))
    # Whitespace does not make it a different question.
    with world.vm.expect_revert("Already answered"):
        world.ask("  The agent buys   a 20 dollar desk lamp. ", clearance("prohibited"))
    world.attack(world.hal, SPLIT, judgment())  # a new gap: old answers no longer apply
    assert world.c.get_clearance(addr(world.author), "agent", LAMP)["found"] is False
    assert not permitted(world)
    world.ask(LAMP, clearance("permitted"))
    assert permitted(world)
    world.build(clauses=FIXED, answer=green(2, 1))  # a new version: ask again
    assert not permitted(world)


def test_an_unclear_answer_can_be_asked_again(world):
    world.live_rulebook()
    world.ask(LAMP, clearance("unclear"))
    assert world.ask(LAMP, clearance("permitted"))["verdict"] == "permitted"


def test_a_closed_rulebook_grants_nothing(world):
    world.live_rulebook()
    world.ask(LAMP, clearance("permitted"))
    world.sender(world.author).close_rulebook("agent")
    assert not permitted(world)
    with world.vm.expect_revert("closed"):
        world.ask("something else", clearance())


def test_a_draft_cannot_be_consulted(world):
    world.open()
    with world.vm.expect_revert("no green build"):
        world.ask(LAMP, clearance())


@pytest.mark.parametrize("conduct", ["", "x" * 401])
def test_conduct_limits(world, conduct):
    world.live_rulebook()
    with world.vm.expect_revert("Invalid conduct"):
        world.sender(world.jo).request_clearance(addr(world.author), "agent", conduct)


@pytest.mark.parametrize("answer", ["nope", {"verdict": "yes"}, RuntimeError("down")])
def test_a_broken_answer_records_nothing(world, answer):
    world.live_rulebook()
    with world.vm.expect_revert("[LLM_ERROR]"):
        world.ask(LAMP, answer)
    assert world.c.get_clearance(addr(world.author), "agent", LAMP)["found"] is False
