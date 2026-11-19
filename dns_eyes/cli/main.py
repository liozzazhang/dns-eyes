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


from dns_eyes.cli.serve import app as serve_app  # noqa: E402

app.add_typer(serve_app, name="serve")


if __name__ == "__main__":
    app()
