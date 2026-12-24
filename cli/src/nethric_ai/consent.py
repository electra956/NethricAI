"""Explicit consent for downloads, upgrades and destructive operations.

- With ``--yes`` the operator has consented on the command line.
- Interactively, the default answer is always *no*.
- Without a terminal and without ``--yes``, the CLI refuses rather than assuming consent.
- Destructive actions additionally require typing a confirmation word, unless ``--yes``.
"""

from __future__ import annotations

import sys

import typer

EXIT_NO_CONSENT = 3


class ConsentRefused(Exception):  # noqa: N818 - reads naturally at call sites
    pass


def _interactive() -> bool:
    return sys.stdin.isatty()


def ask(question: str, *, assume_yes: bool) -> None:
    if assume_yes:
        typer.echo(f"{question} -> yes (--yes)")
        return
    if not _interactive():
        raise ConsentRefused(f"{question} (no terminal: rerun with --yes to consent)")
    if not typer.confirm(question, default=False):
        raise ConsentRefused(question)


def ask_destructive(question: str, word: str, *, assume_yes: bool) -> None:
    if assume_yes:
        typer.echo(f"{question} -> confirmed (--yes)")
        return
    if not _interactive():
        raise ConsentRefused(f"{question} (no terminal: rerun with --yes to consent)")
    typer.secho(question, fg=typer.colors.RED, bold=True)
    answer = typer.prompt(f"Type '{word}' to continue", default="", show_default=False)
    if answer.strip() != word:
        raise ConsentRefused(question)
