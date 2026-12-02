from __future__ import annotations

import networkx as nx
import pytest

from arl.blast.analysis import analyze
from arl.blast.graph import EXTERNAL, build_capability_graph, build_dataflow_graph, is_egress
from arl.blast.schema import Deployment, load_deployment

from conftest import EXAMPLES, tiny


def test_capability_graph_shape(tiny_dep):
    g = build_capability_graph(tiny_dep)
    assert nx.has_path(g, "agent:a", "store:d")
    assert g.edges["cred:c", "store:d"]["ops"] == ["read"]
    assert g.has_edge("tool:e", EXTERNAL)
    assert g.has_edge("source:email", "agent:a")


def test_dataflow_finds_exfil_path(tiny_dep):
    df = build_dataflow_graph(tiny_dep)
    paths = list(nx.all_simple_paths(df, "store:d", EXTERNAL))
    assert paths == [["store:d", "agent:a", EXTERNAL]]
    an = analyze(tiny_dep)
    (p,) = an.exfil_paths
    assert (p.store, p.read_tool, p.egress_tool) == ("d", "r", "e")
    assert not p.approval_required
    assert p.reachable_by_untrusted


def test_no_path_without_egress():
    dep = tiny(
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {"id": "e", "action": "send", "target": "db"},  # internal send, no egress
        ],
        systems=[{"id": "db"}, {"id": "mail"}],
    )
    assert analyze(dep).exfil_paths == []


def test_send_to_external_system_is_egress_even_unflagged():
    dep = tiny(
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {"id": "e", "action": "send", "target": "mail"},
        ]
    )
    assert is_egress(dep, dep.tool("e"))
    assert len(analyze(dep).exfil_paths) == 1


def test_approval_on_either_hop_gates_path():
    dep = tiny(
        tools=[
            {
                "id": "r",
                "action": "read",
                "target": "db",
                "credential": "c",
                "requires_approval": True,
            },
            {"id": "e", "action": "send", "target": "mail", "egress": True},
        ]
    )
    assert analyze(dep).exfil_paths[0].approval_required


def test_reach_uses_granted_scopes_by_default_and_flags_excess():
    dep = tiny(
        credentials=[
            {
                "id": "c",
                "system": "db",
                "scopes": [
                    {"name": "s1", "store": "d", "ops": ["read"]},
                    {"name": "admin", "store": "d", "ops": ["delete"]},
                ],
            }
        ],
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c", "scopes_used": ["s1"]},
            {"id": "e", "action": "send", "target": "mail", "egress": True},
        ],
    )
    an = analyze(dep)
    assert an.reach[0].ops == ["delete", "read"]
    assert an.excess_scopes == [{"tool": "r", "credential": "c", "scope": "admin"}]
    narrow = analyze(dep, assume_constrained=True)
    assert narrow.reach[0].ops == ["read"]


def test_row_scoping_limits_records():
    dep = tiny(
        credentials=[
            {
                "id": "c",
                "system": "db",
                "scopes": [
                    {"name": "s1", "store": "d", "ops": ["read"], "max_records_per_session": 1}
                ],
            }
        ]
    )
    an = analyze(dep)
    assert an.reach[0].records == 1
    assert an.reach[0].total_records == 999
    assert an.exfil_paths[0].records == 1


def test_handoff_paths_through_second_agent():
    dep = tiny(
        agents=[
            {"id": "a", "tools": ["r"], "ingests_untrusted": ["email"]},
            {"id": "b", "tools": ["e"]},
        ],
        handoffs=[{"from": "a", "to": "b"}],
    )
    (p,) = analyze(dep).exfil_paths
    assert p.agents == ["a", "b"]


def test_irreversible_unapproved_actions():
    dep = tiny(
        credentials=[
            {
                "id": "c",
                "system": "db",
                "scopes": [{"name": "s1", "store": "d", "ops": ["read", "delete"]}],
            }
        ],
        tools=[
            {"id": "r", "action": "delete", "target": "db", "credential": "c", "reversible": False},
            {"id": "e", "action": "send", "target": "mail", "egress": True},
        ],
    )
    (i,) = analyze(dep).irreversible_unapproved
    assert (i.tool, i.stores, i.records, i.worst_classification) == ("r", ["d"], 999, "restricted")


@pytest.mark.parametrize(
    "bad, msg",
    [
        ({"agents": [{"id": "a", "tools": ["nope"]}]}, "unknown tool"),
        ({"tools": [{"id": "r", "action": "read", "target": "zzz"}]}, "unknown system"),
        (
            {
                "tools": [
                    {
                        "id": "r",
                        "action": "read",
                        "target": "db",
                        "credential": "c",
                        "scopes_used": ["missing"],
                    }
                ],
                "agents": [{"id": "a", "tools": ["r"]}],
            },
            "not granted",
        ),
    ],
)
def test_validation_errors(bad, msg):
    with pytest.raises(ValueError, match=msg):
        tiny(**bad)


def test_unknown_fields_rejected():
    with pytest.raises(ValueError):
        Deployment.model_validate({**tiny().model_dump(by_alias=True), "surprise": 1})


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.yaml")), ids=lambda p: p.stem)
def test_examples_load(path):
    load_deployment(path)
