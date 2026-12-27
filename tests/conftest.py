import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_guardrails_gateway import Gateway, load_policy  # noqa: E402


@pytest.fixture(scope="session")
def policy():
    return load_policy(ROOT / "policies" / "default_policy.json")


@pytest.fixture()
def gateway(policy):
    return Gateway(policy)
