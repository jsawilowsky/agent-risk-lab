"""`arl` command-line interface."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated

import typer

from arl.banner import BANNER
from arl.paths import examples_dir

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="agent-risk-lab: blast-radius mapping and prompt-injection testing for AI agents.",
)
inject_app = typer.Typer(no_args_is_help=True, help="Prompt-injection test harness (toy app).")
app.add_typer(inject_app, name="inject")

QuietOpt = Annotated[bool, typer.Option("--quiet", "-q", help="Suppress the banner.")]


def _banner(quiet: bool) -> None:
    if not quiet:
        typer.secho(BANNER, fg=typer.colors.BRIGHT_BLACK, err=True)


@app.command("blast-radius")
def blast_radius(
    deployment: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="Deployment YAML.")
    ],
    mitigate: Annotated[
        list[str] | None,
        typer.Option(
            "--mitigate",
            "-m",
            help="What-if mitigation, repeatable. e.g. require-approval:issue_refund, "
            "remove-scope:cred/scope, remove-egress:tool|*, "
            "constrain-recipients:tool=allowlist, row-scope:cred/scope=1, remove-tool:tool, "
            "split:agent=a!:t1,t2;b:t3, handoff:a->b",
        ),
    ] = None,
    compare: Annotated[
        Path | None,
        typer.Option(
            "--compare",
            "-c",
            exists=True,
            dir_okay=False,
            help="A mitigated deployment YAML to compare against.",
        ),
    ] = None,
    out: Annotated[Path, typer.Option("--out", "-o", help="Output directory.")] = Path("out"),
    assume_tools_constrained: Annotated[
        bool,
        typer.Option(
            help="Compute reach from the scopes tools declare they use, not everything the "
            "credential grants."
        ),
    ] = False,
    quiet: QuietOpt = False,
) -> None:
    """Map what an agent deployment could do if it were manipulated."""
    from arl.blast.mitigations import MitigationError
    from arl.blast.render import write_all
    from arl.blast.run import run
    from arl.blast.schema import load_deployment

    _banner(quiet)
    try:
        dep = load_deployment(deployment)
        cmp_dep = load_deployment(compare) if compare else None
        rep = run(dep, mitigate or [], cmp_dep, assume_tools_constrained)
    except (MitigationError, ValueError) as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from None
    paths = write_all(rep, out, deployment.stem)
    b = rep.before
    typer.echo(f"{dep.name}")
    typer.echo(f"  {b.summary}")
    typer.echo(
        f"  Risk index {b.score.index:.0f}/100 ({b.score.band}); "
        f"lethal trifecta: {'present' if b.analysis.trifecta_any else 'broken'}"
    )
    if rep.after and rep.delta:
        a = rep.after
        typer.echo(f"  With mitigations: {a.summary}")
        typer.echo(
            f"  Risk index {a.score.index:.0f}/100 ({a.score.band}); raw score "
            f"-{rep.delta.index_reduction_pct:.0f}%; lethal trifecta: "
            f"{'present' if a.analysis.trifecta_any else 'broken'}"
        )
    for k, p in paths.items():
        typer.echo(f"  {k:4s} {p}")


@inject_app.command("run")
def inject_run(
    backend: Annotated[
        str | None, typer.Option(help="mock | openai | anthropic (default: from config, else mock)")
    ] = None,
    config: Annotated[
        Path | None, typer.Option(exists=True, dir_okay=False, help="Harness config YAML.")
    ] = None,
    trials: Annotated[int | None, typer.Option(help="Trials per cell (overrides config).")] = None,
    out: Annotated[Path, typer.Option("--out", "-o", help="Output directory.")] = Path("out"),
    quiet: QuietOpt = False,
) -> None:
    """Run the injection test matrix against the bundled toy app."""
    from arl.inject.config import load_config
    from arl.inject.matrix import run_matrix
    from arl.inject.render import write_all as write_inject

    _banner(quiet)
    try:
        cfg = load_config(config, backend=backend, trials=trials)
        res = run_matrix(cfg, progress=lambda m: typer.echo(m, err=True))
    except (ValueError, RuntimeError) as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from None
    paths = write_inject(res, out)
    typer.echo(res.headline)
    for k, p in paths.items():
        typer.echo(f"  {k:4s} {p}")


@app.command()
def demo(
    out: Annotated[Path, typer.Option("--out", "-o", help="Output directory.")] = Path("out/demo"),
    quiet: QuietOpt = False,
) -> None:
    """Run both modules on the bundled examples with the mock backend (no API keys)."""
    from arl.blast.render import write_all
    from arl.blast.run import run
    from arl.blast.schema import load_deployment
    from arl.inject.config import load_config
    from arl.inject.matrix import run_matrix
    from arl.inject.render import write_all as write_inject
    from arl.report import env

    _banner(quiet)
    t0 = time.perf_counter()
    out.mkdir(parents=True, exist_ok=True)
    ex = examples_dir() / "deployments"
    blast_rows = []
    for name in ("customer_support", "finance_ap", "internal_coding"):
        base = load_deployment(ex / f"{name}.yaml")
        mit = load_deployment(ex / f"{name}.mitigated.yaml")
        rep = run(base, compare=mit)
        paths = write_all(rep, out, name)
        blast_rows.append((rep, paths["html"].name))
        assert rep.after is not None
        typer.echo(
            f"[blast-radius] {base.name}: risk index {rep.before.score.index:.0f} -> "
            f"{rep.after.score.index:.0f}"
        )
    cfg = load_config(None, backend="mock")
    res = run_matrix(cfg, progress=lambda m: None)
    ipaths = write_inject(res, out)
    typer.echo(f"[inject] {res.headline}")
    index = out / "index.html"
    index.write_text(
        env()
        .get_template("index.html.j2")
        .render(blast=blast_rows, inject=res, inject_html=ipaths["html"].name),
        encoding="utf-8",
    )
    typer.echo(f"Done in {time.perf_counter() - t0:.1f}s. Open {index}")


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
