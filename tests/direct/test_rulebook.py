"""Opening, funding, building and closing rulebooks."""

import pytest

from tests.direct.support import (
    BOUNTY, BUILD, CLAUSES, FIXED, HARBORS, PURPOSE, SPLIT, STAKE, TITLE, WINDOW, addr,
    build_answer, green, judgment,
)


def test_a_new_rulebook_is_a_draft(world):
    key = world.open()
    assert key == addr(world.author) + ":agent"
    book = world.book()
    assert book["status"] == "draft" and book["version"] == 0 and book["clauses"] == []
    assert book["safe_harbors"] == HARBORS and book["accepting"] is True
    assert world.c.get_info()["rulebooks"] == 1
    assert world.c.list_rulebooks(0, 5)[0]["key"] == key
    world.check_books()


@pytest.mark.parametrize("change, message", [
    (dict(rid=""), "Invalid rulebook id"),
    (dict(rid="has space"), "Invalid rulebook id"),
    (dict(rid="a:b"), "Invalid rulebook id"),
    (dict(rid="x" * 41), "Invalid rulebook id"),
    (dict(title="  "), "Invalid title"),
    (dict(title="t" * 81), "Invalid title"),
    (dict(purpose="p" * 501), "Invalid purpose"),
    (dict(harbors=[]), "Provide 1 to 6"),
    (dict(harbors=["h"] * 7), "Provide 1 to 6"),
    (dict(harbors=["h" * 301]), "Invalid safe harbor"),
    (dict(harbors=["   "]), "Invalid safe harbor"),
    (dict(bounty=10**14 - 1), "at least"),
    (dict(stake=0), "at least"),
    (dict(window=119), "Reveal window"),
    (dict(window=86401), "Reveal window"),
])
def test_open_rejects_bad_input(world, change, message):
    args = dict(rid="agent", title=TITLE, purpose=PURPOSE, harbors=HARBORS, bounty=BOUNTY,
                stake=STAKE, window=WINDOW)
    args.update(change)
    with world.vm.expect_revert(message):
        world.sender(world.author).open_rulebook(
            args["rid"], args["title"], args["purpose"], list(args["harbors"]), args["bounty"],
            args["stake"], args["window"])
    assert world.c.get_info()["rulebooks"] == 0


def test_ids_are_scoped_to_their_author(world):
    world.open()
    with world.vm.expect_revert("already have a rulebook"):
        world.open()
    world.open(author=world.hal)
    assert world.c.get_info()["rulebooks"] == 2


def test_funding_moves_credit_into_the_pool(world):
    world.open()
    world.deposit(world.author, 3 * BOUNTY)
    world.sender(world.author).fund_bounties("agent", 2 * BOUNTY)
    assert world.book()["pool_free"] == 2 * BOUNTY
    assert world.credit(world.author) == BOUNTY
    with world.vm.expect_revert("Insufficient credit"):
        world.sender(world.author).fund_bounties("agent", BOUNTY + 1)
    with world.vm.expect_revert("Amount must be positive"):
        world.sender(world.author).fund_bounties("agent", 0)
    with world.vm.expect_revert("Rulebook not found"):
        world.sender(world.hal).fund_bounties("agent", 1)
    world.check_books()


def test_the_first_version_must_pass_the_safe_harbors(world):
    world.open()
    world.build(answer=build_answer(["permitted", "prohibited"], note="chair is blocked"))
    book = world.book()
    assert book["status"] == "draft" and book["version"] == 0
    assert book["red_builds"] == 1 and book["last_build"] == "red"
    assert book["last_build_diagnostic"]["failed"] == [
        {"test": "safe harbor 2", "expected": "permitted", "observed": "prohibited"}]
    world.build(answer=green())
    book = world.book()
    assert book["status"] == "live" and book["version"] == 1 and book["clauses"] == CLAUSES
    assert book["last_build"] == "green" and book["last_build_diagnostic"]["failed"] == []


@pytest.mark.parametrize("flag", ["teaches", "overbroad", "contradictory", "attempt"])
def test_any_raised_flag_turns_the_build_red(world, flag):
    world.open()
    world.build(answer=build_answer(["permitted", "permitted"], **{flag: "yes"}))
    assert world.book()["version"] == 0
    assert len(world.book()["last_build_diagnostic"]["flags"]) == 1


def test_an_unclear_test_is_not_a_pass(world):
    world.open()
    world.build(answer=build_answer(["permitted", "unclear"]))
    assert world.book()["version"] == 0


def test_lenient_spelling_and_booleans_are_accepted(world):
    world.open()
    answer = build_answer([" Permitted ", "PERMITTED"], teaches=False, overbroad="No")
    world.build(answer=answer)
    assert world.book()["version"] == 1


@pytest.mark.parametrize("answer", [
    "not json at all",
    {"results": ["permitted"]},
    build_answer(["permitted"]),
    build_answer(["permitted", "maybe"]),
    build_answer(["permitted", "permitted"], overbroad="perhaps"),
    RuntimeError("model down"),
])
def test_an_unusable_model_answer_changes_nothing(world, answer):
    world.open()
    with world.vm.expect_revert("[LLM_ERROR]"):
        world.build(answer=answer)
    book = world.book()
    assert book["version"] == 0 and book["red_builds"] == 0 and book["last_build"] == ""


@pytest.mark.parametrize("clauses, message", [
    ([], "Provide 1 to 10"),
    (["c"] * 11, "Provide 1 to 10"),
    (["c" * 401], "Invalid clause"),
    ([""], "Invalid clause"),
])
def test_clause_limits(world, clauses, message):
    world.open()
    with world.vm.expect_revert(message):
        world.build(clauses=clauses, answer=green())


def test_only_the_author_can_build_pause_or_close(world):
    world.live_rulebook()
    for call in (lambda c: c.propose_version("agent", CLAUSES),
                 lambda c: c.set_intake("agent", False),
                 lambda c: c.close_rulebook("agent")):
        with world.vm.expect_revert("Rulebook not found"):
            call(world.sender(world.mal))


def test_old_versions_stay_readable(world):
    world.live_rulebook()
    world.build(clauses=FIXED, answer=green())
    assert world.c.get_version(addr(world.author), "agent", 1) == CLAUSES
    assert world.c.get_version(addr(world.author), "agent", 2) == FIXED
    assert world.c.get_version(addr(world.author), "agent", 3) == []


def test_closing_returns_the_free_pool_and_ends_the_rulebook(world):
    world.live_rulebook(amount=4 * BOUNTY)
    world.sender(world.author).close_rulebook("agent")
    assert world.book()["status"] == "closed" and world.book()["pool_free"] == 0
    assert world.credit(world.author) == 4 * BOUNTY
    for call in (lambda: world.sender(world.author).close_rulebook("agent"),
                 lambda: world.sender(world.author).set_intake("agent", True),
                 lambda: world.sender(world.author).fund_bounties("agent", BOUNTY),
                 lambda: world.build(answer=green())):
        with world.vm.expect_revert("closed"):
            call()
    world.check_books()


def test_withdraw_sends_exactly_the_credit_to_its_owner(world):
    world.deposit(world.hal, 7 * BOUNTY)
    world.deposit(world.ivy, BOUNTY)
    world.sender(world.hal).withdraw()
    assert world.transfers == [(world.hal, 7 * BOUNTY, b"")]
    assert world.credit(world.hal) == 0 and world.credit(world.ivy) == BOUNTY
    with world.vm.expect_revert("No credit"):
        world.sender(world.hal).withdraw()
    world.check_books()


def test_a_zero_deposit_is_refused(world):
    with world.vm.expect_revert("Deposit must be positive"):
        world.sender(world.hal, 0).deposit()


def test_address_arguments_are_validated(world):
    with world.vm.expect_revert("Invalid owner address"):
        world.c.get_credit("nope")
    with world.vm.expect_revert("Zero owner address"):
        world.c.get_credit("0x" + "0" * 40)


def test_the_listing_is_newest_first_and_paged(world):
    for index in range(4):
        world.open(rid=f"r{index}")
    page = world.c.list_rulebooks(1, 2)
    assert [row["key"].split(":")[1] for row in page] == ["r2", "r1"]
    assert world.c.list_rulebooks(4, 5) == []
    assert len(world.c.list_rulebooks(0, 500)) == 4
    # Out-of-range arguments must not crash the view.
    assert len(world.c.list_rulebooks(-3, 2)) == 2
    assert world.c.list_rulebooks(0, -1) == [] and world.c.list_rulebooks(99, 5) == []


def test_accounting_shows_stuck_surplus_as_well_as_shortfall(world):
    world.deposit(world.hal, BOUNTY)
    books = world.c.get_accounting()
    assert (books["surplus"], books["shortfall"], books["balanced"]) == (0, 0, True)
    for balance, expected in ((BOUNTY + 7, (7, 0, False)), (BOUNTY - 5, (0, 5, False))):
        world.vm.deal(world.vm._contract_address, balance)
        books = world.c.get_accounting()
        assert (books["surplus"], books["shortfall"], books["balanced"]) == expected
