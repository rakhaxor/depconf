"""CLI entry point for depconf."""

import typer

app = typer.Typer(
    name="depconf",
    help="Dependency confusion reconnaissance tool for security research",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
)


@app.callback()
def callback():
    """Dependency confusion reconnaissance tool for security research."""
    pass


@app.command()
def version():
    """Show version."""
    from depconf import __version__
    typer.echo(f"depconf {__version__}")


if __name__ == "__main__":
    app()
