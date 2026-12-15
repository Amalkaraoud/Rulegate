from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: object) -> bool:
        return True


def dump_yaml(data: object) -> str:
    """YAML without anchors or aliases (RuleGate refuses aliases in every input file), so a test
    that lists the same mapping twice writes it out twice."""
    return yaml.dump(data, Dumper=_NoAliasDumper)
FIXTURES = Path(__file__).resolve().parent / "fixtures"
OWN_RULE = ROOT / "rules" / "rulegate" / "lsass_suspicious_access.yml"


@pytest.fixture
def root() -> Path:
    return ROOT


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES
