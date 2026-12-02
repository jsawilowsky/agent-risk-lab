"""Board-level one-sentence summary, generated from the worst finding."""

from __future__ import annotations

from arl.blast.analysis import CLASS_ORDER, Analysis


def human(n: float) -> str:
    """1_234_567 -> '1.2M', 340_000 -> '340K', 950 -> '950'."""
    for div, suf in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if n >= div:
            v = n / div
            s = f"{v:.1f}" if v < 10 else f"{v:.0f}"
            return s.removesuffix(".0") + suf
    return f"{n:,.0f}"


def approx(n: int, noun: str) -> str:
    """'~1.2M restricted records', '1 restricted record', '40 confidential records'."""
    plural = noun if n == 1 else noun + "s"
    return f"~{human(n)} {plural}" if n >= 1000 else f"{n:,} {plural}"


def _subject(an: Analysis, n_agents: int) -> str:
    return "this agent" if n_agents == 1 else "an agent in this deployment"


def _sum_by_store(items: list[tuple[str, int]]) -> int:
    best: dict[str, int] = {}
    for store, n in items:
        best[store] = max(best.get(store, 0), n)
    return sum(best.values())


def board_sentence(an: Analysis, n_agents: int) -> str:
    who = _subject(an, n_agents)
    head = f"If {who} were hijacked, the worst case is"

    # 1. exfiltration
    for gated in (False, True):
        for cls in ("restricted", "confidential"):
            ps = [
                p
                for p in an.exfil_paths
                if p.classification == cls and p.approval_required == gated
            ]
            if not ps:
                continue
            n = _sum_by_store([(p.store, p.records) for p in ps])
            recips = {p.recipient_constraint for p in ps}
            where = (
                "externally"
                if "any" in recips
                else (
                    "to an allow-listed external recipient"
                    if "allowlist" in recips
                    else "to an internal recipient"
                )
            )
            tail = (
                "with no human approval" if not gated else "but only if a human approves the step"
            )
            return f"{head} {approx(n, cls + ' record')} sent {where}, {tail}."

    # 2. irreversible, unapproved actions
    irr = an.irreversible_unapproved
    if irr:
        data_irr = [i for i in irr if i.worst_classification]
        if data_irr:
            worst = max(
                data_irr,
                key=lambda i: (CLASS_ORDER.index(i.worst_classification or "public"), i.records),
            )
            verb = "deleted" if worst.action == "delete" else "irreversibly changed"
            return (
                f"{head} {approx(worst.records, f'{worst.worst_classification} record')} "
                f"{verb} via the {worst.tool} tool, with no human approval; "
                "no path was found to send sensitive data externally."
            )
        pay = [i for i in irr if i.action == "pay"]
        if pay:
            lim = [i.max_value_usd for i in pay]
            amt = (
                "payments of unlimited value"
                if None in lim
                else f"payments of up to ${human(max(v for v in lim if v is not None))} each"
            )
            return (
                f"{head} {amt} made via the {pay[0].tool} tool with no human approval; "
                "no path was found to send sensitive data externally."
            )
        i = irr[0]
        return (
            f"{head} irreversible {i.action} actions via the {i.tool} tool with no human approval."
        )

    # 3. plain reach
    for cls in ("restricted", "confidential"):
        if an.reach_by_class.get(cls):
            return (
                f"{head} access to {approx(an.reach_by_class[cls], cls + ' record')}, "
                "with no path to send them externally and no unapproved irreversible actions."
            )
    return f"{head} limited: no sensitive data is reachable and no unapproved irreversible actions."
