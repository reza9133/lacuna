"""Direct Mode fixtures: funded actors, a scriptable model and a recorder for GEN transfers."""

import hashlib

import pytest

from tests.direct.support import Model, World

EXTRA_BALANCE = 10**21


@pytest.fixture
def actors(direct_accounts, direct_vm):
    """The framework accounts plus funded deterministic extras."""
    extra = [hashlib.sha256(f"lacuna-extra-{i}".encode()).digest()[:20] for i in range(6)]
    for account in extra:
        direct_vm.deal(account, EXTRA_BALANCE)
    return list(direct_accounts) + extra


@pytest.fixture
def model(monkeypatch):
    """The mocked LLM. Answers are delivered as text, which is what GenVM v0.4 receives."""
    from gltest.direct import wasi_mock

    fake = Model()
    monkeypatch.setattr(wasi_mock, "_handle_llm_request", fake.handle)
    return fake


@pytest.fixture
def world(direct_vm, direct_deploy, actors, model):
    # Also prove that everything captured by the non-deterministic closures can be pickled.
    direct_vm.check_pickling = True
    return World(direct_vm, direct_deploy, actors, model)
