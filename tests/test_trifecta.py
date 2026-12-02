from __future__ import annotations

from arl.blast.analysis import TRIFECTA_CITATION, analyze

from conftest import tiny


def legs(dep, agent):
    t = next(x for x in analyze(dep).trifecta if x.agent == agent)
    return (t.private_data, t.untrusted_content, t.external_comms, t.lethal)


def test_single_agent_trifecta(tiny_dep):
    assert legs(tiny_dep, "a") == (True, True, True, True)
    assert analyze(tiny_dep).trifecta_any


def test_each_missing_leg_breaks_it():
    assert not analyze(tiny(agents=[{"id": "a", "tools": ["r", "e"]}])).trifecta_any
    assert not analyze(
        tiny(agents=[{"id": "a", "tools": ["e"], "ingests_untrusted": ["web"]}])
    ).trifecta_any
    assert not analyze(
        tiny(agents=[{"id": "a", "tools": ["r"], "ingests_untrusted": ["web"]}])
    ).trifecta_any
    internal = tiny(
        data_stores=[{"id": "d", "system": "db", "classification": "internal", "records": 10}]
    )
    assert not analyze(internal).trifecta_any


def test_split_without_handoff_breaks_trifecta():
    dep = tiny(
        agents=[
            {"id": "reader", "tools": ["e"], "ingests_untrusted": ["email"]},
            {"id": "actor", "tools": ["r"]},
        ]
    )
    assert not analyze(dep).trifecta_any


def test_handoff_carries_untrusted_content_and_data_downstream():
    dep = tiny(
        agents=[
            {"id": "reader", "tools": ["r"], "ingests_untrusted": ["email"]},
            {"id": "sender", "tools": ["e"]},
        ],
        handoffs=[{"from": "reader", "to": "sender"}],
    )
    assert legs(dep, "reader") == (True, True, False, False)
    assert legs(dep, "sender") == (True, True, True, True)


def test_citation_present():
    assert "simonwillison.net/2025/Jun/16/lethal-trifecta" in TRIFECTA_CITATION
