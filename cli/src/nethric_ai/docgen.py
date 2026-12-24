"""Generate docs/cli-reference.md from the live Typer app (single source of truth).

    python -m nethric_ai.docgen > ../docs/cli-reference.md

A test regenerates it and fails when the committed file differs, so the reference can
never describe a command or option that does not exist.
"""

from __future__ import annotations

from typing import Any

import typer.main

from nethric_ai import __version__
from nethric_ai.cli import app


def _params(cmd: Any) -> list[str]:
    # Duck-typed: Typer vendors its own click, so no click classes are imported here.
    rows = []
    for p in cmd.params:
        if p.name == "help":
            continue
        if p.param_type_name == "argument":
            rows.append(f"| `{p.name.upper() if p.name else ''}` | argument | "
                        f"{'required' if p.required else 'optional'} |")
            continue
        names = ", ".join(f"`{o}`" for o in p.opts + p.secondary_opts)
        default = "" if p.is_flag or p.default in (None, "") else f" (default `{p.default}`)"
        rows.append(f"| {names} | {(p.help or '').strip()}{default} | |")
    return rows


def _section(path: str, cmd: Any, out: list[str]) -> None:
    if hasattr(cmd, "commands"):
        for name in sorted(cmd.commands):
            _section(f"{path} {name}", cmd.commands[name], out)
        return
    out += [f"### `{path}`", "", (cmd.help or "").strip().split("\n\n")[0], ""]
    rows = _params(cmd)
    if rows:
        out += ["| Option / argument | Description | |", "|---|---|---|", *rows, ""]


def generate() -> str:
    root: Any = typer.main.get_command(app)
    out = [
        "# nethric-ai CLI reference",
        "",
        f"Generated from nethric-ai {__version__} by `python -m nethric_ai.docgen`. "
        "Do not edit by hand.",
        "",
        "Exit codes: `0` success · `1` operation failed · `2` prerequisite or configuration "
        "problem · `3` consent not given (no change was made).",
        "",
        "Environment: `NETHRIC_HOME` (default `~/.nethric-ai`), `NETHRIC_ADMIN_PASSWORD` "
        "(setup only), `NETHRIC_DOCKER` (path to the docker CLI).",
        "",
        "## Commands",
        "",
    ]
    for name in sorted(root.commands):
        _section(f"nethric-ai {name}", root.commands[name], out)
    return "\n".join(out).rstrip() + "\n"


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.stdout.buffer.write(generate().encode("utf-8"))  # UTF-8 regardless of console
