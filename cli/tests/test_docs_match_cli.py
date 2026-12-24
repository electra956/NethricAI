"""Documentation must match the supported commands (Phase 10 acceptance).

1. docs/cli-reference.md equals the output of the generator (no hand edits, no drift).
2. Every `nethric-ai <command> [--option ...]` mentioned in user-facing documents names a
   real command and real options.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import typer.main

from nethric_ai import docgen
from nethric_ai.cli import app

ROOT = Path(__file__).resolve().parents[2]
DOCS = ["docs/install.md", "docs/cli-reference.md", "docs/release-notes.md",
        "docs/release-readiness.md", "docs/owner-approval-checklist.md", "docs/index.md",
        "README.md", "SUPPORT.md", "SECURITY.md", "cli/README.md", "DEMO_GUIDE.md"]
MENTION = re.compile(r"nethric-ai ((?:config )?[a-z][a-z-]*)([^`\n|]*)")


def _commands() -> dict[str, set[str]]:
    root: Any = typer.main.get_command(app)
    out: dict[str, set[str]] = {}

    def walk(prefix: str, cmd: Any) -> None:
        if hasattr(cmd, "commands"):
            for n, c in cmd.commands.items():
                walk(f"{prefix} {n}".strip(), c)
            return
        opts = {o for p in cmd.params if p.param_type_name == "option"
                for o in (*p.opts, *p.secondary_opts)}
        out[prefix] = opts | {"--help"}

    walk("", root)
    return out


def test_cli_reference_is_generated_and_current() -> None:
    committed = (ROOT / "docs/cli-reference.md").read_text(encoding="utf-8")
    assert committed == docgen.generate(), (
        "docs/cli-reference.md is stale: run `python -m nethric_ai.docgen > "
        "../docs/cli-reference.md`")


def _problems(text: str) -> list[str]:
    commands = _commands()
    problems = []
    for m in MENTION.finditer(text):
        name, rest = m.group(1), m.group(2)
        if name not in commands:
            problems.append(f"unknown command `nethric-ai {name}`")
            continue
        for opt in re.findall(r"(?<![\w-])(--[a-z][a-z-]*|-[a-z])\b", rest):
            if opt not in commands[name]:
                problems.append(f"`nethric-ai {name}` has no option {opt}")
    return sorted(set(problems))


def test_checker_catches_invented_commands_and_options() -> None:
    bad = "Run `nethric-ai frobnicate` or `nethric-ai start --turbo` or `nethric-ai config wipe`."
    assert _problems(bad) == ["`nethric-ai start` has no option --turbo",
                              "unknown command `nethric-ai config wipe`",
                              "unknown command `nethric-ai frobnicate`"]
    assert _problems("`nethric-ai update --rollback --yes`") == []


@pytest.mark.parametrize("doc", DOCS)
def test_documents_mention_only_real_commands_and_options(doc: str) -> None:
    path = ROOT / doc
    if not path.exists():
        pytest.skip(f"{doc} not present")
    problems = _problems(path.read_text(encoding="utf-8"))
    assert not problems, f"{doc}: " + "; ".join(problems)
