"""``dns-eyes`` — unified CLI entry point."""

from __future__ import annotations

import typer

from dns_eyes import __version__

app = typer.Typer(
    name="dns-eyes",
    help="DNS 千里眼 — Global DNS Assurance for Infoblox Infrastructure.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"dns-eyes {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """DNS 千里眼 — Global DNS Assurance for Infoblox Infrastructure."""


# ── Register subcommands ─────────────────────────────────────────────

from dns_eyes.cli.dc import app as dc_app  # noqa: E402
from dns_eyes.cli.grid import app as grid_app  # noqa: E402
from dns_eyes.cli.infoblox import app as infoblox_app  # noqa: E402
from dns_eyes.cli.matrix import app as matrix_app  # noqa: E402
from dns_eyes.cli.preflight import app as preflight_app  # noqa: E402
from dns_eyes.cli.probe import app as probe_app  # noqa: E402
from dns_eyes.cli.profiles import app as profiles_app  # noqa: E402
from dns_eyes.cli.report import app as report_app  # noqa: E402
from dns_eyes.cli.serve import app as serve_app  # noqa: E402
from dns_eyes.cli.verify import app as verify_app  # noqa: E402

app.add_typer(verify_app, name="verify")
app.add_typer(preflight_app, name="preflight")
app.add_typer(probe_app, name="probe")
app.add_typer(infoblox_app, name="infoblox")
app.add_typer(report_app, name="report")
app.add_typer(dc_app, name="dc")
app.add_typer(serve_app, name="serve")
app.add_typer(matrix_app, name="matrix")
app.add_typer(profiles_app, name="profiles")
app.add_typer(grid_app, name="grid")


if __name__ == "__main__":
    app()
