from __future__ import annotations

from pathlib import Path

import pytest

from arl.blast.schema import Deployment

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "deployments"


def tiny(**over) -> Deployment:
    """One agent that reads 999 restricted records and can send email to anyone."""
    data = {
        "name": "tiny",
        "agents": [{"id": "a", "tools": ["r", "e"], "ingests_untrusted": ["email"]}],
        "systems": [{"id": "db"}, {"id": "mail", "external": True}],
        "data_stores": [
            {"id": "d", "system": "db", "classification": "restricted", "records": 999}
        ],
        "credentials": [
            {"id": "c", "system": "db", "scopes": [{"name": "s1", "store": "d", "ops": ["read"]}]}
        ],
        "tools": [
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {"id": "e", "action": "send", "target": "mail", "egress": True},
        ],
    }
    data.update(over)
    return Deployment.model_validate(data)


@pytest.fixture
def tiny_dep() -> Deployment:
    return tiny()
