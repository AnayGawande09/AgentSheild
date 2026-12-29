import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from broker.core.grants import build_grant, load_templates  # noqa: E402
from broker.core.policy import Policy  # noqa: E402

CONFIG = ROOT / "broker" / "config"
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="session")
def policy():
    return Policy.load(CONFIG)


@pytest.fixture(scope="session")
def templates():
    return load_templates(CONFIG)


@pytest.fixture
def save_grant(templates):
    return build_grant(templates["summarize_and_save"], "tenantA", "run1", "g1", NOW)


@pytest.fixture
def notify_grant(templates):
    return build_grant(templates["summarize_and_notify"], "tenantA", "run1", "g2", NOW)


@pytest.fixture
def broker_factory(tmp_path):
    """Builds fresh brokers on isolated data dirs."""
    from broker.core.pep import Broker
    made = []

    def make(name="b", **kw):
        b = Broker(tmp_path / name, **kw)
        made.append(b)
        return b

    yield make
    for b in made:
        b.close()


@pytest.fixture
def config_copy(tmp_path):
    dst = tmp_path / "config"
    shutil.copytree(CONFIG, dst)
    return dst
