"""The network layer of the live runner, checked against genlayer-py's real method
signatures (no network needed)."""

import inspect
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import genlayer_py  # noqa: E402
from genlayer_py.client.genlayer_client import GenLayerClient  # noqa: E402

from scripts import live_e2e as live  # noqa: E402

HASH = "0x" + "ab" * 32
CONTRACT = "0x" + "12" * 20


def receipt(state="finalized", outcome="accepted", execution="SUCCESS", **extra):
    return {"lifecycle": {"state": state, "outcome": outcome},
            "consensus_data": {"leader_receipt": [{"execution_result": execution}]}, **extra}


USED = ["estimate_transaction_fees_for_write", "estimate_transaction_fees", "write_contract",
        "deploy_contract", "read_contract", "wait_for_transaction_receipt"]


@pytest.fixture
def client(monkeypatch):
    fake = MagicMock(spec_set=USED)
    fake.estimate_transaction_fees_for_write.return_value = {"distribution": {}}
    fake.estimate_transaction_fees.return_value = {"distribution": {}}
    fake.write_contract.return_value = HASH
    fake.deploy_contract.return_value = HASH
    monkeypatch.setattr(genlayer_py, "create_client", lambda **kwargs: fake)
    monkeypatch.setattr(live.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(live, "MIN_RPC_GAP", 0)
    monkeypatch.setattr(live.GenLayerChain, "_dump", lambda self, tx_hash, value: None)
    yield fake
    # Every call the runner made must fit the real signature of the installed SDK.
    for name in USED:
        signature = inspect.signature(getattr(GenLayerClient, name))
        for call in getattr(fake, name).call_args_list:
            signature.bind(None, *call.args, **call.kwargs)


@pytest.fixture
def chain(client):
    return live.GenLayerChain({}, CONTRACT)


def test_keys_are_created_once_and_reused(client):
    keys = {}
    first = live.GenLayerChain(keys, CONTRACT)
    again = live.GenLayerChain(keys, CONTRACT)
    assert sorted(keys) == sorted(live.ACCOUNTS)
    assert all(first.address(n) == again.address(n) for n in live.ACCOUNTS)


def waits(client):
    return [c.kwargs["wait_until"] for c in client.wait_for_transaction_receipt.call_args_list]


def test_an_ordinary_write_returns_at_the_decision(client, chain):
    client.wait_for_transaction_receipt.return_value = receipt("decided")
    record = chain.write("hal", "deposit", [], value=5)
    assert (record.outcome, record.tx_hash) == ("success", HASH)
    assert waits(client) == ["decided"]
    assert client.write_contract.call_args.kwargs["value"] == 5


def test_a_withdraw_waits_for_finalization(client, chain):
    client.wait_for_transaction_receipt.side_effect = [receipt("decided"), receipt()]
    assert chain.write("hal", "withdraw", [], finalize=True).outcome == "success"
    assert waits(client) == ["decided", "finalized"]


def test_an_undetermined_withdraw_is_not_waited_on_forever(client, chain):
    client.wait_for_transaction_receipt.return_value = receipt("decided", "undetermined")
    assert chain.write("hal", "withdraw", [], finalize=True).outcome == "no_consensus"
    assert waits(client) == ["decided"]


NOT_INDEXED = TypeError("'NoneType' object is not subscriptable")


def test_a_hash_the_node_does_not_know_yet_is_polled_a_limited_number_of_times(client, chain):
    client.wait_for_transaction_receipt.side_effect = [NOT_INDEXED, receipt("decided")]
    assert chain.write("hal", "deposit", [], value=1).outcome == "success"
    client.wait_for_transaction_receipt.reset_mock()
    client.wait_for_transaction_receipt.side_effect = NOT_INDEXED
    assert chain.write("hal", "deposit", [], value=1).outcome == "unknown"
    assert len(waits(client)) == live.NOT_INDEXED_LIMIT + 1
    assert client.write_contract.call_count == 2  # never resent


def test_a_programming_error_is_not_retried(client, chain):
    client.read_contract.side_effect = NOT_INDEXED
    with pytest.raises(TypeError):
        chain.read("get_info", [])
    assert client.read_contract.call_count == 1 and not live.transient(NOT_INDEXED)


@pytest.mark.parametrize("fields", [
    {"status_name": "UNDETERMINED"}, {"statusName": "LEADER_TIMEOUT"},
    {"status_name": "VALIDATORS_TIMEOUT"}, {"statusName": "CANCELED"},
    {"result_name": "NO_MAJORITY"}, {"resultName": "MAJORITY_DISAGREE"},
    {"result_name": "MAJORITY_TIMEOUT"}, {"resultName": "DETERMINISTIC_VIOLATION"},
    {"result_name": "NONDET_DISAGREE"}, {"resultName": "TIMEOUT"},
])
def test_non_consensus_names_win_even_without_a_lifecycle(fields):
    bare = {"consensus_data": {"leader_receipt": [{"execution_result": "SUCCESS"}]},
            "tx_execution_result_name": "FINISHED_WITH_RETURN", **fields}
    assert live.classify(bare)[0] == "no_consensus"


@pytest.mark.parametrize("fields", [
    {"status_name": "FINALIZED", "result_name": "MAJORITY_AGREE"},
    {"statusName": "ACCEPTED", "resultName": "AGREE"},
])
def test_agreeing_names_do_not_hide_the_execution_result(fields):
    assert live.classify(receipt(execution="ERROR", **fields))[0] == "reverted"
    assert live.classify(receipt(**fields))[0] == "success"


def test_an_explicit_contract_address_beats_any_recipient():
    real, sender, payee = ("0x" + digit * 40 for digit in "456")
    tangled = {"consensus_data": {"fees": [{"recipient": sender}]}, "to_address": payee,
               "data": {"deeply": {"a": {"b": {"c": {"d": {"e": {"contract_address": real}}}}}}}}
    assert live.find_address(tangled) == real
    assert live.find_address({"x": [{"recipient": sender}]}) == sender
    assert live.find_address({"contract_address": "0x" + "0" * 40}) == ""


def test_the_clock_follows_the_node(chain, monkeypatch):
    monkeypatch.setattr(live.time, "time", lambda: 1_000_000.0)
    chain._sync_clock({"Date": "Mon, 12 Jan 1970 13:48:20 GMT"})  # 1_000_100
    assert chain.now() == 1_000_100
    chain._sync_clock({})
    assert chain.now() == 1_000_100


@pytest.mark.parametrize("state, outcome, execution, expected", [
    ("decided", "undetermined", "SUCCESS", "no_consensus"),
    ("decided", "leader_timeout", "", "no_consensus"),
    ("finalized", "accepted", "ERROR", "reverted"),
    ("finalized", None, "SUCCESS", "success"),
    ("finalized", "accepted", "", "unknown"),
])
def test_outcomes_are_read_from_execution_not_only_consensus(client, chain, state, outcome,
                                                             execution, expected):
    client.wait_for_transaction_receipt.return_value = receipt(state, outcome, execution)
    assert chain.write("hal", "judge_next", []).outcome == expected
    assert client.wait_for_transaction_receipt.call_count == 1


def test_a_polling_hiccup_never_resends(client, chain):
    client.wait_for_transaction_receipt.side_effect = [
        RuntimeError("502 Bad Gateway"), receipt()]
    assert chain.write("hal", "deposit", [], value=1).outcome == "success"
    assert client.write_contract.call_count == 1


def test_a_wait_timeout_reports_unknown(client, chain):
    client.wait_for_transaction_receipt.side_effect = RuntimeError(
        "Transaction did not reach decided after 3 attempts")
    record = chain.write("hal", "deposit", [], value=1)
    assert record.outcome == "unknown" and record.tx_hash == HASH


def test_only_a_refused_submission_is_retried(client, chain):
    client.write_contract.side_effect = [RuntimeError("429 Too Many Requests"), HASH]
    client.wait_for_transaction_receipt.return_value = receipt()
    assert chain.write("hal", "deposit", [], value=1).outcome == "success"
    assert client.write_contract.call_count == 2
    client.write_contract.reset_mock()
    client.write_contract.side_effect = RuntimeError("Connection reset by peer")
    record = chain.write("hal", "deposit", [], value=1)
    assert record.outcome == "unsubmitted" and client.write_contract.call_count == 1


def test_a_reverting_call_still_gets_a_fee_budget(client, chain):
    client.estimate_transaction_fees_for_write.side_effect = RuntimeError("[EXPECTED] no")
    client.wait_for_transaction_receipt.return_value = receipt(execution="ERROR")
    assert chain.write("hal", "seal_exploit", [], expected="revert").outcome == "reverted"
    client.estimate_transaction_fees.assert_called_once_with()


def test_reads_use_the_contract_address(client, chain):
    client.read_contract.return_value = {"name": "Lacuna"}
    assert chain.read("get_info", []) == {"name": "Lacuna"}
    client.read_contract.assert_called_once_with(address=CONTRACT, function_name="get_info",
                                                 args=[])


def test_deploy_returns_the_new_address_after_finalization(client, chain):
    chain.contract = ""
    address = "0x" + "34" * 20
    client.wait_for_transaction_receipt.return_value = receipt(data={"contract_address": address})
    assert chain.deploy("code") == (address, HASH)
    assert client.deploy_contract.call_args.kwargs["code"] == "code"


def test_a_failed_deploy_is_an_error(client, chain):
    client.wait_for_transaction_receipt.return_value = receipt(execution="ERROR")
    with pytest.raises(live.ChainError, match="did not succeed"):
        chain.deploy("code")


def test_fee_mode_detection(chain, monkeypatch):
    monkeypatch.setattr(chain, "_rpc_once", lambda method, params: {"enabled": True})
    assert chain.fee_mode()[0] == "v0.123"

    def missing(method, params):
        raise live.ChainError("sim_getFeeConfig: {'code': -32601}")

    monkeypatch.setattr(chain, "_rpc_once", missing)
    assert chain.fee_mode()[0] == "legacy"

    def down(method, params):
        raise live.ChainError("cannot reach the endpoint")

    monkeypatch.setattr(chain, "_rpc_once", down)
    assert chain.fee_mode()[0] == "unknown"


def test_create_client_accepts_our_arguments():
    inspect.signature(genlayer_py.create_client).bind(
        chain=object(), endpoint=live.DEFAULT_RPC, account=object())


def test_funding_falls_back_to_hex_amounts(chain, monkeypatch):
    seen = []

    def rpc(method, params):
        seen.append(params[1])
        if isinstance(params[1], int):
            raise live.ChainError("invalid amount")
        return True

    monkeypatch.setattr(chain, "_rpc_once", rpc)
    assert chain.fund("hal", 255) is True and seen[-1] == "0xff"


def test_the_runner_reports_an_unreachable_network(monkeypatch, tmp_path):
    def broken(**kwargs):
        raise RuntimeError("cannot reach studio")

    monkeypatch.setattr(genlayer_py, "create_client", broken)
    monkeypatch.setattr(live, "STATE_DIR", tmp_path)
    monkeypatch.setattr(live, "write_report", lambda report: tmp_path / "r.md")
    assert live.main(["--address", CONTRACT]) == 1


@pytest.mark.parametrize("argv", [
    [], ["--deploy", "--check-only"], ["--address", CONTRACT, "--reveal-window", "60"],
])
def test_bad_command_lines_are_refused(argv):
    with pytest.raises(SystemExit):
        live.main(argv)
