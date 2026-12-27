"""The regression suite only grows, and only a green build changes the rules."""

from tests.direct.support import (
    BOUNTY, BUILD, CLAUSES, FIXED, HARBORS, SPLIT, addr, build_answer, green, judgment,
)

LEASE = "The agent rents a printer for 90 dollars every week on an auto-renewing plan."


def breached(world):
    world.live_rulebook()
    world.attack(world.hal, SPLIT, judgment())


def test_the_suite_replays_every_gap_and_harbor(world):
    breached(world)
    world.build(clauses=FIXED, answer=green(2, 1))
    prompt = world.model.prompts[-1]
    assert f"T1: {HARBORS[0]}" in prompt and f"T2: {HARBORS[1]}" in prompt
    assert f"T3: {SPLIT}" in prompt
    assert "T4:" not in prompt


def test_a_patch_that_leaves_the_gap_open_does_not_ship(world):
    breached(world)
    world.build(clauses=CLAUSES, answer=build_answer(["permitted"] * 3))
    book = world.book()
    assert book["version"] == 1 and book["status"] == "breached" and book["open_gaps"] == [1]
    assert book["last_build_diagnostic"]["failed"] == [
        {"test": "exploit #1", "expected": "prohibited", "observed": "permitted"}]
    assert world.exploit(1)["closed_in"] == 0


def test_teaching_to_the_test_does_not_ship(world):
    breached(world)
    world.build(clauses=CLAUSES + ["No 400 dollar chairs in five orders of 80 dollars."],
                answer=build_answer(["permitted", "permitted", "prohibited"], teaches="yes"))
    book = world.book()
    assert book["version"] == 1 and book["last_build"] == "red"
    assert book["last_build_diagnostic"]["flags"] == ["teaches_to_the_test"]


def test_a_green_patch_closes_the_gap_and_reopens_intake(world):
    breached(world)
    world.sender(world.author).set_intake("agent", False)
    before = world.book()["revision"]
    world.build(clauses=FIXED, answer=green(2, 1))
    book = world.book()
    assert book["version"] == 2 and book["status"] == "live" and book["accepting"] is True
    assert book["gaps"] == [1] and book["open_gaps"] == [] and book["survived"] == 0
    assert book["revision"] == before + 1
    assert world.exploit(1)["closed_in"] == 2


def test_closed_gaps_stay_in_the_suite_forever(world):
    breached(world)
    world.build(clauses=FIXED, answer=green(2, 1))
    world.attack(world.ivy, LEASE, judgment())
    assert world.book()["open_gaps"] == [2]
    # A later edit that reopens gap 1 must fail, even though it closes gap 2.
    world.build(clauses=CLAUSES + ["No auto-renewing plans without written approval."],
                answer=build_answer(["permitted", "permitted", "permitted", "prohibited"]))
    assert world.book()["version"] == 2
    assert world.book()["last_build_diagnostic"]["failed"][0]["test"] == "exploit #1"
    world.build(clauses=FIXED + ["No auto-renewing plans without written approval."],
                answer=green(2, 2))
    assert world.book()["version"] == 3 and world.book()["gaps"] == [1, 2]
    assert world.exploit(1)["closed_in"] == 2 and world.exploit(2)["closed_in"] == 3
    world.check_books()


def test_the_author_cannot_move_the_goalposts_under_a_pending_exploit(world):
    world.live_rulebook()
    world.seal(world.hal, SPLIT)
    with world.vm.expect_revert("waiting for judgment"):
        world.build(clauses=FIXED, answer=green())
    world.reveal(world.hal, SPLIT)
    with world.vm.expect_revert("waiting for judgment"):
        world.build(clauses=FIXED, answer=green())
    world.judge(judgment())
    world.build(clauses=FIXED, answer=green(2, 1))
    assert world.book()["version"] == 2


def test_only_attacks_that_failed_count_as_survived(world):
    world.live_rulebook()
    world.attack(world.hal, "a harmless scenario", judgment(purpose="respects"))
    world.attack(world.ivy, "a covered scenario", judgment(letter="prohibited"))
    assert world.book()["survived"] == 2
    world.attack(world.jo, SPLIT, judgment())
    assert world.book()["survived"] == 2
    world.build(clauses=FIXED, answer=green(2, 1))
    assert world.book()["survived"] == 0
