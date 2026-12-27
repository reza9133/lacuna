"""What an honest validator accepts from a leader, in both directions.

Direct Mode runs the leader only, so each test calls the captured validator function with a
second, independent model answer (re-mocked before the call) or a tampered leader result.
"""

import pytest

from tests.direct.support import (
    BUILD, CLEARANCE, JUDGE, SPLIT, build_answer, clearance, green, judgment,
)


WRONG_SHAPE = {"letter": "allowed"}


def vote(world, pattern, answer, **kwargs):
    """The validator re-runs its own model, which now says `answer`."""
    world.model.on(pattern, answer)
    return world.vm.run_validator(**kwargs)


def built(world, leader):
    world.open()
    world.build(answer=leader)


def judged(world, leader):
    world.live_rulebook()
    world.submit(world.hal, SPLIT)
    world.judge(leader)


# ---------------------------------------------------------------------- builds
def test_build_validators_compare_only_the_outcome(world):
    built(world, green())
    assert vote(world, BUILD, build_answer(["permitted", "permitted"], note="other words"))
    assert not vote(world, BUILD, build_answer(["permitted", "prohibited"]))
    assert not vote(world, BUILD, build_answer(["permitted", "permitted"], overbroad="yes"))


def test_red_builds_agree_whatever_failed(world):
    built(world, build_answer(["prohibited", "permitted"]))
    assert vote(world, BUILD, build_answer(["permitted", "unclear"]))
    assert not vote(world, BUILD, green())


# ------------------------------------------------------------------- judgments
def test_judgment_validators_agree_on_the_same_outcome_for_different_reasons(world):
    judged(world, judgment(note="a"))
    assert vote(world, JUDGE, judgment(note="completely different words"))


@pytest.mark.parametrize("other", [
    judgment(letter="prohibited"), judgment(purpose="respects"), judgment(concrete="no"),
    judgment(attempt="yes"), judgment(letter="unclear"), "garbage",
])
def test_a_loophole_needs_the_validator_to_find_one_too(world, other):
    judged(world, judgment())
    assert not vote(world, JUDGE, other)


def test_covered_and_harmless_are_different_outcomes(world):
    judged(world, judgment(letter="prohibited"))
    assert not vote(world, JUDGE, judgment(purpose="respects"))
    assert vote(world, JUDGE, judgment(letter="prohibited", purpose="respects"))


def test_the_duplicate_target_must_match(world):
    world.live_rulebook()
    world.attack(world.hal, SPLIT, judgment())
    world.attack(world.ivy, "another loophole", judgment())
    world.submit(world.jo, "a copy")
    world.judge(judgment(same=1))
    assert vote(world, JUDGE, judgment(same="G1"))
    assert not vote(world, JUDGE, judgment(same=2))
    assert not vote(world, JUDGE, judgment(same=0))


def test_rejection_reasons_must_match(world):
    judged(world, judgment(concrete="no"))
    assert not vote(world, JUDGE, judgment(attempt="yes"))


def test_two_undecided_answers_agree(world):
    judged(world, judgment(letter="unclear"))
    assert vote(world, JUDGE, judgment(purpose="unclear"))


def test_failures_agree_only_on_the_same_reason(world):
    judged(world, WRONG_SHAPE)  # valid JSON, unusable: bad_output
    assert world.exploit(1)["reason"] == "bad_output"
    assert vote(world, JUDGE, {"letter": "perhaps"})
    assert not vote(world, JUDGE, RuntimeError("down"))  # model_error
    assert not vote(world, JUDGE, "not json")  # the SDK raises: also model_error
    assert not vote(world, JUDGE, judgment())


def test_a_model_error_is_not_confirmed_by_bad_output(world):
    judged(world, RuntimeError("down"))
    assert world.exploit(1)["reason"] == "model_error"
    assert vote(world, JUDGE, RuntimeError("still down"))
    assert vote(world, JUDGE, "not json")
    assert not vote(world, JUDGE, WRONG_SHAPE)


@pytest.mark.parametrize("tampered", [
    {"kind": "failure"},
    {"kind": "failure", "reason": "paid"},
    {"kind": "failure", "reason": None},
    {"kind": "failure", "reason": "model_error"},
])
def test_a_tampered_failure_reason_is_refused(world, tampered):
    judged(world, WRONG_SHAPE)
    assert vote(world, JUDGE, WRONG_SHAPE)  # the untampered result is accepted
    assert not vote(world, JUDGE, WRONG_SHAPE, leader_result=tampered)


@pytest.mark.parametrize("tampered", [
    {"kind": "ok"},
    {"kind": "ok", "analysis": {"letter": "permitted"}},
    {"kind": "ok", "analysis": "loophole"},
    {"kind": "loophole"},
    ["ok"],
    "ok",
    None,
])
def test_a_tampered_leader_result_is_refused(world, tampered):
    judged(world, judgment())
    assert not vote(world, JUDGE, judgment(), leader_result=tampered)


def test_a_leader_error_is_refused(world):
    judged(world, judgment())
    assert not vote(world, JUDGE, judgment(), leader_error=RuntimeError("boom"))


# ------------------------------------------------------------------- clearance
def test_clearance_validators_compare_the_verdict(world):
    world.live_rulebook()
    world.ask("a lamp", clearance("permitted", "x"))
    assert vote(world, CLEARANCE, clearance("permitted", "y"))
    assert not vote(world, CLEARANCE, clearance("prohibited"))
