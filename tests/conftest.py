import pytest

from ai_guardrails_gateway import Gateway, load_default_policy


@pytest.fixture(scope="session")
def policy():
    return load_default_policy()


@pytest.fixture()
def gateway(policy):
    return Gateway(policy)
