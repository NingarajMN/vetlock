from typing import Annotated

import typer

from vetlock import __version__

app = typer.Typer(
    name="vetlock",
    help="Local-first offline static security scanner for AI coding environments.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vetlock {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the VetLock version and exit.",
        ),
    ] = False,
) -> None:
    """VetLock CLI entrypoint."""
