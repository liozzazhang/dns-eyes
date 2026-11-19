"""``dns-eyes serve`` — launch the website portal backend (FastAPI + uvicorn)."""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Optional

import typer

app = typer.Typer(help="Start the dns-eyes website portal server.")

_FORCE_EXIT_TIMEOUT = 5

_LOG_FORMAT = "%(asctime)s  %(levelname)-8s  %(name)-30s  %(message)s"
_LOG_DATE = "%Y-%m-%d %H:%M:%S"


def _configure_logging(level: str = "INFO", *, access_log: bool = False) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format=_LOG_FORMAT,
        datefmt=_LOG_DATE,
        force=True,
    )
    # Access logs are useful while troubleshooting but noisy in steady state.
    # Startup/error messages from uvicorn.error will propagate to root
    # and appear in our unified format when log_config=None is passed.
    logging.getLogger("uvicorn.access").setLevel(
        logging.INFO if access_log else logging.WARNING,
    )
    # Remove any handlers uvicorn may have installed on a prior import so
    # that its loggers fall back to propagating to root (our format).
    for _name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        _lg = logging.getLogger(_name)
        _lg.handlers = []
        _lg.propagate = True


@app.callback(invoke_without_command=True)
def serve(
    host: str = typer.Option("0.0.0.0", help="Bind address."),
    port: int = typer.Option(8080, help="Port number."),
    reload: bool = typer.Option(False, help="Enable auto-reload (development)."),
    config: Path | None = typer.Option(None, "--config", "-c", help="dns-eyes.yaml path."),
    workers: int = typer.Option(1, help="Number of uvicorn workers."),
    log_level: str = typer.Option(
        "info",
        "--log-level",
        envvar="DNS_EYES_LOG_LEVEL",
        help="Logging level (debug/info/warning/error).",
    ),
    access_log: bool = typer.Option(
        False,
        "--access-log/--no-access-log",
        envvar="DNS_EYES_ACCESS_LOG",
        help="Emit uvicorn HTTP access logs for request-level troubleshooting.",
    ),
    forwarded_allow_ips: Optional[str] = typer.Option(  # noqa: UP045 — typer resolves Optional[...] reliably
        None,
        "--forwarded-allow-ips",
        envvar="FORWARDED_ALLOW_IPS",
        help=(
            "Comma-separated peers whose X-Forwarded-For/-Proto headers are trusted "
            "(the reverse proxy address, or '*' when only the proxy can reach this port). "
            "Without it uvicorn keeps scheme=http behind an HTTPS proxy, and redirects "
            "point at http:// — which browsers block as mixed content."
        ),
    ),
) -> None:
    """Launch the FastAPI server backing the dns-eyes website portal.

    \b
    Requires the [server] extra:  pip install dns-eyes[server]
    \b
    Needs no configuration: the database, keys, verify.yaml and
    ssh_profiles.yaml are created under $DNS_EYES_DATA_DIR (default ./data)
    and edited from the portal.

    \b
    Examples:
      dns-eyes serve                              # defaults
      dns-eyes serve --port 9000 --reload         # dev mode
      dns-eyes serve --workers 4                  # production
    """
    _configure_logging(log_level, access_log=access_log)

    try:
        import uvicorn
    except ImportError as exc:
        typer.echo(
            "uvicorn is not installed. Install the server extras:\n  pip install dns-eyes[server]",
            err=True,
        )
        raise typer.Exit(1) from exc

    from dns_eyes.config.bootstrap import prepare_runtime
    from dns_eyes.config.loader import data_dir, load_config

    if config is not None:
        # The uvicorn factory re-loads the config in the worker process(es).
        os.environ["DNS_EYES_CONFIG"] = str(config.expanduser().resolve())
    cfg = load_config(config)
    prepare_runtime(cfg)

    effective_host = cfg.portal.host if host == "0.0.0.0" else host
    effective_port = cfg.portal.port if port == 8080 else port

    ssl_kwargs: dict[str, str] = {}
    tls = cfg.portal.tls
    if tls.enabled and tls.certfile and tls.keyfile:
        ssl_kwargs["ssl_certfile"] = str(tls.certfile)
        ssl_kwargs["ssl_keyfile"] = str(tls.keyfile)
        scheme = "https"
    else:
        scheme = "http"

    proxy_kwargs: dict[str, object] = {}
    if forwarded_allow_ips:
        proxy_kwargs["proxy_headers"] = True
        proxy_kwargs["forwarded_allow_ips"] = forwarded_allow_ips

    typer.echo(f"Starting dns-eyes portal on {scheme}://{effective_host}:{effective_port}")
    typer.echo(f"Data directory: {data_dir().resolve()}")
    typer.echo(f"API docs: {scheme}://{effective_host}:{effective_port}/docs")
    if forwarded_allow_ips:
        typer.echo(f"Trusting X-Forwarded-* from: {forwarded_allow_ips}")

    if reload or workers > 1:
        uvicorn.run(
            "dns_eyes.api.app:create_app",
            factory=True,
            host=effective_host,
            port=effective_port,
            reload=reload,
            workers=workers,
            log_config=None,
            access_log=access_log,
            **ssl_kwargs,
            **proxy_kwargs,
        )
        return

    import asyncio

    uv_config = uvicorn.Config(
        "dns_eyes.api.app:create_app",
        factory=True,
        host=effective_host,
        port=effective_port,
        log_config=None,
        access_log=access_log,
        **ssl_kwargs,
        **proxy_kwargs,
    )
    server = uvicorn.Server(uv_config)

    _orig_handle_exit = server.handle_exit

    def _enhanced_handle_exit(sig: int, frame) -> None:
        already_exiting = server.should_exit
        _orig_handle_exit(sig, frame)
        if not already_exiting:
            threading.Thread(
                target=_force_exit_watchdog,
                args=(_FORCE_EXIT_TIMEOUT,),
                daemon=True,
            ).start()
        else:
            typer.echo("\nForce exit.", err=True)
            os._exit(1)

    server.handle_exit = _enhanced_handle_exit

    try:
        asyncio.run(server.serve())
    except (KeyboardInterrupt, SystemExit):
        pass


def _force_exit_watchdog(timeout: float) -> None:
    """Kill the process if graceful shutdown exceeds *timeout* seconds."""
    import time

    time.sleep(timeout)
    typer.echo(
        f"\nShutdown timed out ({timeout}s) — forcing exit.",
        err=True,
    )
    os._exit(1)
