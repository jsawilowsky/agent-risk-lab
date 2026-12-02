"""Hand-computed scores. If you change the formula, change these numbers on purpose."""

from __future__ import annotations

import math

import pytest

from arl.blast.analysis import analyze
from arl.blast.scoring import band, score
from arl.blast.summary import approx, board_sentence, human

from conftest import tiny


def test_tiny_score_by_hand(tiny_dep):
    s = score(tiny_dep, analyze(tiny_dep))
    # E: restricted 9 x log10(1000)=3 x read 1                      = 27
    # A: r = read 1 x 1 x 1 x impact 1 = 1;  e = send 2 x 1 x 1 x 1   = 3
    # X: 9 x 3 x gate 1 x recipients any 1 x untrusted reach 1        = 27
    # T: private + untrusted + external                               = 1.5
    assert s.exposure == pytest.approx(27)
    assert s.actions == pytest.approx(3)
    assert s.exfiltration == pytest.approx(27)
    assert s.trifecta_multiplier == 1.5
    assert s.raw == pytest.approx(85.5)
    assert s.index == pytest.approx(round(100 * (1 - math.exp(-85.5 / 250)), 1))
    assert s.band == "Moderate"


def test_approval_gate_and_recipient_factors():
    dep = tiny(
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {
                "id": "e",
                "action": "send",
                "target": "mail",
                "egress": True,
                "requires_approval": True,
                "recipient_constraint": "allowlist",
            },
        ]
    )
    s = score(dep, analyze(dep))
    assert s.exfiltration == pytest.approx(27 * 0.2 * 0.3, abs=0.01)


def test_no_untrusted_input_halves_exfil_and_drops_trifecta():
    dep = tiny(agents=[{"id": "a", "tools": ["r", "e"]}])
    s = score(dep, analyze(dep))
    assert s.exfiltration == pytest.approx(13.5)
    assert s.trifecta_multiplier == 1.0


def test_pay_impact_uses_value_limit():
    dep = tiny(
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {"id": "e", "action": "send", "target": "mail", "egress": True},
            {"id": "p", "action": "pay", "target": "db", "reversible": False, "max_value_usd": 999},
        ],
        agents=[{"id": "a", "tools": ["r", "e", "p"], "ingests_untrusted": ["email"]}],
    )
    s = score(dep, analyze(dep))
    pay = next(t for t in s.terms["actions"] if t.item == "p")
    assert pay.points == pytest.approx(3 * 2 * 1 * (1 + 3 / 2), abs=0.01)  # 15


def test_weight_override():
    dep = tiny(scoring={"class": {"restricted": 1}, "trifecta": 1})
    s = score(dep, analyze(dep))
    assert s.exposure == pytest.approx(3)
    assert s.trifecta_multiplier == 1


def test_bad_weight_key():
    dep = tiny(scoring={"nonsense": 1})
    with pytest.raises(ValueError):
        score(dep, analyze(dep))


@pytest.mark.parametrize(
    "idx, name",
    [
        (0, "Low"),
        (24.9, "Low"),
        (25, "Moderate"),
        (74.9, "High"),
        (75, "Critical"),
        (100, "Critical"),
    ],
)
def test_bands(idx, name):
    assert band(idx) == name


def test_humanise_numbers():
    assert human(1_234_567) == "1.2M"
    assert human(340_000) == "340K"
    assert human(4_000) == "4K"
    assert approx(1, "restricted record") == "1 restricted record"
    assert approx(1_200_000, "restricted record") == "~1.2M restricted records"


def test_board_sentence_variants(tiny_dep):
    an = analyze(tiny_dep)
    assert board_sentence(an, 1) == (
        "If this agent were hijacked, the worst case is 999 restricted records sent "
        "externally, with no human approval."
    )
    gated = tiny(
        tools=[
            {"id": "r", "action": "read", "target": "db", "credential": "c"},
            {
                "id": "e",
                "action": "send",
                "target": "mail",
                "egress": True,
                "requires_approval": True,
            },
        ]
    )
    assert "only if a human approves" in board_sentence(analyze(gated), 1)
    no_egress = tiny(agents=[{"id": "a", "tools": ["r"]}])
    assert "no path to send them externally" in board_sentence(analyze(no_egress), 1)
