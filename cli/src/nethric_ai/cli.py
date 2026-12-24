"""nethric-ai command-line interface (Typer).

Principles (ADR-059):
- **No silent actions.** No OS packages are installed. Services start only on `start`,
  `restart` and `update`, and diagnostics are never shared.
- **Consent first.** Downloads (image pulls), upgrades and destructive operations need
  explicit consent: an interactive prompt (default *no*) or `--yes`.
- **Private by default.** Loopback bind, same-origin dashboard, no external processing,
  non-root containers.
"""

from __future__ import annotations

import getpass
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, NoReturn

import typer

from nethric_ai import DEFAULT_PRODUCT_VERSION, __version__, ops, render, secrets_store, tls
from nethric_ai import config as cfgmod
from nethric_ai.checks import FAIL, WARN, port_free, run_checks, summary
from nethric_ai.consent import EXIT_NO_CONSENT, ConsentRefused, ask, ask_destructive
from nethric_ai.paths import Paths
from nethric_ai.runner import Compose, Docker

app = typer.Typer(
    name="nethric-ai", no_args_is_help=True, add_completion=False,
    help="Install, operate and upgrade a private Nethric AI deployment.")
config_app = typer.Typer(help="Show or change deployment configuration.", no_args_is_help=True)
app.add_typer(config_app, name="config")

EXIT_PREREQ, EXIT_FAILED = 2, 1
YES = typer.Option(False, "--yes", "-y", help="Consent to downloads/changes without prompting.")
DEMO = typer.Option(False, "--demo", help="Act on the isolated local demo project instead.")


def _ctx() -> tuple[Paths, Docker]:
    return Paths.default(), Docker()


def _die(msg: str, code: int = EXIT_FAILED) -> NoReturn:
    typer.secho(msg, fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


def _load(paths: Paths) -> dict[str, Any]:
    try:
        cfg = cfgmod.load(paths.config)
    except cfgmod.ConfigError as exc:
        _die(str(exc), EXIT_PREREQ)
    problems = cfgmod.validate(cfg)
    if problems:
        _die("configuration problems:\n  - " + "\n  - ".join(problems), EXIT_PREREQ)
    return cfg


def _state(paths: Paths) -> dict[str, Any]:
    return cfgmod.load_state(paths.state)


def _save_state(paths: Paths, state: dict[str, Any]) -> None:
    cfgmod.save(paths.state, state)


def _need_docker(docker: Docker) -> None:
    if not docker.available or docker.server_version() is None:
        _die("Docker is not available. Run `nethric-ai doctor` for details; nethric-ai never "
             "installs OS packages itself.", EXIT_PREREQ)
    if docker.compose_version() is None:
        _die("The Docker Compose v2 plugin is missing (see `nethric-ai doctor`).", EXIT_PREREQ)


def _consent(fn: Any) -> Any:
    try:
        return fn()
    except ConsentRefused as exc:
        _die(f"Not done: consent not given ({exc}).", EXIT_NO_CONSENT)


def _running(compose: Compose) -> list[dict[str, Any]]:
    return [c for c in compose.ps() if str(c.get("State", "")).lower() == "running"]


def _ensure_images(docker: Docker, refs: list[str], assume_yes: bool) -> None:
    missing = [r for r in refs if not docker.image_present(r)]
    if not missing:
        return
    typer.echo("These images are not present locally and must be downloaded:")
    for r in missing:
        typer.echo(f"  - {r}")
    _consent(lambda: ask(f"Download {len(missing)} image(s) from their registries?",
                         assume_yes=assume_yes))
    for r in missing:
        for attempt in range(1, 4):  # transient registry/network resets are common
            res = docker.run(["pull", r], capture=False, timeout=3600)
            if res.ok:
                break
            if attempt < 3:
                typer.echo(f"Download of {r} failed (attempt {attempt}/3); retrying ...")
        else:
            _die(f"Could not download {r} after 3 attempts. Check your network connection; "
                 "if the registry is private, run `docker login` first.")


def _check_ports(cfg: dict[str, Any], compose: Compose, demo: bool) -> None:
    if _running(compose):
        return  # our own containers hold the ports
    n = cfg["network"]
    ports = [int(cfg.get("demo_port", 9443))] if demo else [int(n["https_port"]),
                                                            int(n["http_port"])]
    busy = [p for p in ports if not port_free(n["bind_address"], p)]
    if busy:
        _die(f"Port(s) {', '.join(map(str, busy))} on {n['bind_address']} are already in use. "
             "Stop the other service or change the port, e.g. "
             "`nethric-ai config set network.https_port 9444`.", EXIT_PREREQ)


# ======================================================================= doctor
@app.command()
def doctor(json_out: bool = typer.Option(False, "--json", help="Machine-readable output.")
           ) -> None:
    """Check prerequisites and configuration (read-only; installs nothing)."""
    paths, docker = _ctx()
    owned = False
    try:
        cfg = cfgmod.load(paths.config)
        if docker.available:
            owned = bool(_running(render.compose_for(paths, cfg, docker)))
    except cfgmod.ConfigError:
        pass
    checks = run_checks(paths, docker, ports_owned_by_us=owned)
    if json_out:
        typer.echo(json.dumps([c.as_dict() for c in checks], indent=2))
    else:
        colors = {"ok": typer.colors.GREEN, "warn": typer.colors.YELLOW,
                  "fail": typer.colors.RED, "info": typer.colors.BLUE}
        for c in checks:
            typer.secho(f"[{c.status.upper():>4}] {c.name:<12} {c.detail}", fg=colors[c.status])
            if c.status in (FAIL, WARN) and c.remedy:
                typer.echo(f"{'':19}-> {c.remedy}")
    worst = summary(checks)
    if not json_out:
        typer.echo(f"\nresult: {worst}")
    raise typer.Exit(EXIT_PREREQ if worst == FAIL else 0)


# ======================================================================= setup
def _prompt(text: str, default: Any, interactive: bool, **kw: Any) -> Any:
    return typer.prompt(text, default=default, **kw) if interactive else default


def _choose(text: str, options: tuple[str, ...], default: str, interactive: bool) -> str:
    while True:
        v = str(_prompt(f"{text} [{'/'.join(options)}]", default, interactive))
        if v in options:
            return v
        if not interactive:
            _die(f"{text}: {v!r} is not one of {options}", EXIT_PREREQ)
        typer.echo(f"Choose one of: {', '.join(options)}")


@app.command()
def setup(
    non_interactive: bool = typer.Option(False, "--non-interactive",
                                         help="Use defaults/answers; never prompt."),
    answers: Path | None = typer.Option(None, help="JSON file with config answers."),
    admin_email: str | None = typer.Option(None, help="Administrator e-mail."),
    admin_password_file: Path | None = typer.Option(
        None, help="File containing the initial administrator password (12+ chars). "
                   "Alternatively set NETHRIC_ADMIN_PASSWORD."),
    reconfigure: bool = typer.Option(False, help="Change settings of an existing setup "
                                                 "(secrets are kept)."),
    yes: bool = YES,
) -> None:
    """First-run administrator wizard. Writes local config, secrets and TLS; starts nothing."""
    paths, _docker = _ctx()
    interactive = not non_interactive and sys.stdin.isatty()
    exists = paths.config.exists()
    if exists and not reconfigure:
        _die(f"Already set up ({paths.config}). Use `nethric-ai setup --reconfigure` to change "
             "settings or `nethric-ai config set`.", EXIT_PREREQ)
    cfg = cfgmod.load(paths.config) if exists else cfgmod.migrate({})
    if answers:
        cfg = cfgmod.migrate(cfgmod._merge(cfg, json.loads(answers.read_text("utf-8"))))
    typer.secho("Nethric AI setup: private deployment wizard", bold=True)
    typer.echo("Nothing will be started or downloaded. Press Enter to accept defaults.\n")

    typer.secho("1/7 Administrator", bold=True)
    cfg["admin"]["email"] = admin_email or _prompt("Administrator e-mail",
                                                   cfg["admin"]["email"] or None, interactive)
    cfg["admin"]["display_name"] = _prompt("Display name", cfg["admin"]["display_name"],
                                           interactive)
    password = ""
    if not paths.secrets_env.exists():
        if admin_password_file:
            password = admin_password_file.read_text(encoding="utf-8").strip()
        elif os.environ.get("NETHRIC_ADMIN_PASSWORD"):
            password = os.environ["NETHRIC_ADMIN_PASSWORD"]
        elif interactive:
            while len(password) < 12:
                password = getpass.getpass("Initial administrator password (12+ chars): ")
                if password != getpass.getpass("Repeat: "):
                    typer.echo("Passwords differ.")
                    password = ""
        if len(password) < 12:
            _die("An administrator password of at least 12 characters is required "
                 "(--admin-password-file or NETHRIC_ADMIN_PASSWORD).", EXIT_PREREQ)

    typer.secho("\n2/7 Private networking", bold=True)
    n = cfg["network"]
    typer.echo("Default: listen on loopback only (127.0.0.1). Use a private interface "
               "address only if other people must reach the dashboard.")
    n["bind_address"] = _prompt("Bind address", n["bind_address"], interactive)
    n["hostname"] = _prompt("Dashboard hostname", n["hostname"], interactive)
    n["https_port"] = int(_prompt("HTTPS port", n["https_port"], interactive))
    n["http_port"] = int(_prompt("HTTP redirect port", n["http_port"], interactive))
    n["tls"] = _choose("TLS certificate", ("self-signed", "provided"), n["tls"], interactive)
    if n["tls"] == "provided":
        n["cert_path"] = _prompt("Certificate (fullchain.pem) path", n["cert_path"] or None,
                                 interactive)
        n["key_path"] = _prompt("Private key (privkey.pem) path", n["key_path"] or None,
                                interactive)
    if n["bind_address"] in ("0.0.0.0", "::"):  # noqa: S104 - comparison only
        typer.secho("Warning: listening on all interfaces exposes the dashboard to your "
                    "network.", fg=typer.colors.YELLOW)

    typer.secho("\n3/7 Model providers", bold=True)
    typer.echo("Default: none. The platform works without an LLM (rule-based agents). "
               "External providers need an allow-list here AND per-project consent; their API "
               "keys are entered per project in the dashboard (encrypted vault).")
    m = cfg["models"]
    m["provider"] = _choose("Model provider", cfgmod.MODEL_PROVIDERS, m["provider"],
                            interactive)
    if m["provider"] != "none":
        hosts = _prompt("Allowed external hosts (comma-separated)",
                        ",".join(m["allowed_egress_hosts"]) or
                        ("api.anthropic.com" if m["provider"] == "anthropic" else ""),
                        interactive)
        m["allowed_egress_hosts"] = [h.strip() for h in str(hosts).split(",") if h.strip()]

    typer.secho("\n4/7 Embeddings", bold=True)
    typer.echo("Default: local (deterministic, no data leaves the host).")
    e = cfg["embeddings"]
    e["provider"] = _choose("Embedding provider", cfgmod.EMBEDDING_PROVIDERS, e["provider"],
                            interactive)
    emb_key = ""
    if e["provider"] != "local":
        e["base_url"] = _prompt("Embedding base URL (https)", e["base_url"] or None,
                                interactive)
        e["model"] = _prompt("Embedding model", e["model"] or None, interactive)
        if interactive:
            emb_key = getpass.getpass("Embedding API key (stored in the private secrets "
                                      "file): ")
        from urllib.parse import urlsplit
        host = urlsplit(str(e["base_url"])).hostname or ""
        if host and host not in m["allowed_egress_hosts"]:
            m["allowed_egress_hosts"].append(host)

    typer.secho("\n5/7 Governance", bold=True)
    g = cfg["governance"]
    g["workers_enabled"] = bool(_prompt("Enable execution workers? (usually no)",
                                        g["workers_enabled"], interactive, type=bool))
    g["session_hours"] = int(_prompt("Session lifetime (hours)", g["session_hours"],
                                     interactive))
    g["login_max_failures"] = int(_prompt("Failed sign-ins before throttling",
                                          g["login_max_failures"], interactive))
    g["retention_days"] = int(_prompt("Evidence retention target (days)", g["retention_days"],
                                      interactive))
    g["metrics"] = bool(_prompt("Expose token-protected /metrics?", g["metrics"], interactive,
                                type=bool))
    g["trace_export"] = False  # never enabled by the wizard; see docs/configuration.md

    typer.secho("\n6/7 Knowledge", bold=True)
    k = cfg["knowledge"]
    k["default_visibility"] = _choose("Default collection visibility", ("project", "private"),
                                      k["default_visibility"], interactive)
    k["max_upload_mb"] = int(_prompt("Maximum upload size (MB)", k["max_upload_mb"],
                                     interactive))

    typer.secho("\n7/7 Optional services", bold=True)
    o = cfg["optional_services"]
    o["egress"] = m["provider"] != "none" or e["provider"] != "local"
    typer.echo(f"Egress proxy: {'on (required by your provider choice)' if o['egress'] else 'off'}")
    o["monitoring"] = bool(_prompt("Run Prometheus monitoring?", o["monitoring"], interactive,
                                   type=bool)) and g["metrics"]

    problems = cfgmod.validate(cfg)
    if problems:
        _die("Cannot save this configuration:\n  - " + "\n  - ".join(problems), EXIT_PREREQ)
    if exists:
        _consent(lambda: ask("Save the changed configuration (secrets are kept)?",
                             assume_yes=yes or not interactive))
    paths.ensure()
    if not paths.secrets_env.exists():
        secrets_store.generate(paths, admin_password=password, db_user=ops.DB_USER,
                               db_name=ops.DB_NAME,
                               extra={"SECASSESS_EMBEDDING_API_KEY": emb_key})
    if n["tls"] == "self-signed" and not (paths.tls_dir / "fullchain.pem").exists():
        tls.self_signed(paths.tls_dir, n["hostname"], n["bind_address"])
    cfgmod.save(paths.config, cfg)
    render.render(paths, cfg)
    typer.secho(f"\nSaved configuration to {paths.config}", fg=typer.colors.GREEN)
    typer.echo("Secrets were generated locally in " + str(paths.secrets_dir) + " (never "
               "printed). Back them up in your secret manager: database backups cannot be "
               "verified or decrypted without them.")
    typer.echo("\nNext: `nethric-ai doctor`, then `nethric-ai start`.")


# ======================================================================= start / stop
@app.command()
def start(yes: bool = YES, demo: bool = DEMO,
          timeout: int = typer.Option(300, help="Seconds to wait for readiness.")) -> None:
    """Start the deployment (downloads images only with consent)."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    render.render(paths, cfg)
    compose = render.compose_for(paths, cfg, docker, demo=demo)
    _check_ports(cfg, compose, demo)
    _ensure_images(docker, render.images(cfg, demo=demo), yes)
    r = compose("up", "-d", capture=False, timeout=900)
    if not r.ok:
        _die("`docker compose up` failed; see `nethric-ai logs`.")
    if demo:
        port = cfg.get("demo_port", 9443)
        typer.secho(f"Demo starting at https://{cfg['network']['hostname']}:{port} "
                    "(simulated target; the demo prints its sign-ins in its logs).",
                    fg=typer.colors.GREEN)
        return
    typer.echo("Waiting for readiness ...")
    body = ops.wait_ready(paths, cfg, timeout=timeout)
    if body is None:
        _die("Started, but not ready in time. Check `nethric-ai status` and "
             "`nethric-ai logs backend`.")
    state = _state(paths)
    state["installed_version"] = cfg["version"]
    if not state.get("first_start_done"):
        if secrets_store.clear_bootstrap_password(paths):
            typer.echo("Administrator account is initialised; the bootstrap password was "
                       "removed from the secrets file.")
        state["first_start_done"] = True
    _save_state(paths, state)
    n = cfg["network"]
    typer.secho(f"Ready: https://{n['hostname']}:{n['https_port']}  (audit chain "
                f"{body.get('audit_chain')}, database {body.get('database')})",
                fg=typer.colors.GREEN)


@app.command()
def stop(demo: bool = DEMO) -> None:
    """Stop containers. Data, configuration and backups are kept."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    r = render.compose_for(paths, cfg, docker, demo=demo)("stop", capture=False, timeout=600)
    if not r.ok:
        _die("stop failed")
    typer.echo("Stopped. Data and configuration are unchanged.")


@app.command()
def restart(demo: bool = DEMO, timeout: int = typer.Option(300)) -> None:
    """Restart running services."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    render.render(paths, cfg)
    compose = render.compose_for(paths, cfg, docker, demo=demo)
    if not compose("up", "-d", "--force-recreate", capture=False, timeout=1800).ok:
        _die("restart failed")
    if not demo and ops.wait_ready(paths, cfg, timeout=timeout) is None:
        _die("Restarted, but not ready in time; see `nethric-ai logs`.")
    typer.secho("Restarted.", fg=typer.colors.GREEN)


@app.command()
def status(demo: bool = DEMO, json_out: bool = typer.Option(False, "--json")) -> None:
    """Show container state, readiness and versions."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    compose = render.compose_for(paths, cfg, docker, demo=demo)
    rows = compose.ps()
    health: dict[str, Any] | None = None
    code = 0
    if not demo:
        code, health = ops.probe(paths, cfg)
    out = {"version": cfg["version"], "installed_version": _state(paths).get("installed_version"),
           "services": [{"service": r.get("Service"), "state": r.get("State"),
                         "health": r.get("Health", ""), "image": r.get("Image")} for r in rows],
           "ready": code == 200 and health is not None and health.get("status") == "ready",
           "health": health}
    if json_out:
        typer.echo(json.dumps(out, indent=2))
        return
    typer.echo(f"version {out['version']} (installed: {out['installed_version']})")
    if not rows:
        typer.echo("no containers (not started)")
    for s in out["services"]:
        typer.echo(f"  {s['service']:<14} {s['state']:<10} {s['health']}")
    if not demo:
        typer.secho(f"ready: {out['ready']}", fg=typer.colors.GREEN if out["ready"]
                    else typer.colors.YELLOW)


@app.command()
def logs(service: str | None = typer.Argument(None, help="Service name, e.g. backend."),
         tail: int = typer.Option(200), follow: bool = typer.Option(False, "--follow", "-f"),
         demo: bool = DEMO) -> None:
    """Show service logs (local only; nothing is sent anywhere)."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    args = ["logs", "--no-color", "--tail", str(tail)]
    if follow:
        args.append("--follow")
    if service:
        args.append(service)
    render.compose_for(paths, cfg, docker, demo=demo)(*args, capture=False, timeout=None)


# ======================================================================= update
def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("-")[0].split(".") if x.isdigit())


@app.command()
def update(to: str = typer.Option(DEFAULT_PRODUCT_VERSION,
                                  help="Target product version (default: this CLI's)."),
           rollback: bool = typer.Option(False, help="Return to the version and database "
                                                     "state before the last update."),
           yes: bool = YES, timeout: int = typer.Option(600)) -> None:
    """Upgrade (backup, download, migrate, restart) or roll back the last upgrade."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    compose = render.compose_for(paths, cfg, docker)
    state = _state(paths)
    if rollback:
        prev, bk = state.get("previous_version"), state.get("last_update_backup")
        if not prev or not bk:
            _die("Nothing to roll back: no recorded update.", EXIT_PREREQ)
        typer.echo(f"Rollback plan: stop services, restore {Path(bk).name} (taken before the "
                   f"update), switch {cfg['version']} -> {prev}, start.")
        _consent(lambda: ask_destructive(
            "This REPLACES the current database with the pre-update backup; changes made "
            "since the update are lost.", "rollback", assume_yes=yes))
        cfg["version"] = prev
        render.render(paths, cfg)
        compose = render.compose_for(paths, cfg, docker)
        _ensure_images(docker, render.images(cfg), yes)
        try:
            ops.restore(paths, cfg, compose, Path(bk))
        except ops.OpError as exc:
            _die(f"rollback failed: {exc}")
        cfgmod.save(paths.config, cfg)
        if not compose("up", "-d", capture=False, timeout=900).ok or \
                ops.wait_ready(paths, cfg, timeout=timeout) is None:
            _die("Rolled back, but the service is not ready; see `nethric-ai logs`.")
        state.update(installed_version=prev, previous_version=None, last_update_backup=None)
        state.setdefault("history", []).append({"rollback_to": prev, "backup": bk})
        _save_state(paths, state)
        typer.secho(f"Rolled back to {prev}.", fg=typer.colors.GREEN)
        return

    current = cfg["version"]
    if _vtuple(to) == _vtuple(current) and to == current:
        typer.echo(f"Already at {current}.")
        return
    if _vtuple(to) < _vtuple(current):
        _die(f"{to} is older than {current}. Use `nethric-ai update --rollback` (restores the "
             "pre-update backup); schema downgrades are not run automatically.", EXIT_PREREQ)
    if not _running(compose):
        _die("Start the deployment first (`nethric-ai start`): update takes a backup of the "
             "running database before changing anything.", EXIT_PREREQ)
    typer.echo(f"Update plan {current} -> {to}:\n  1. back up the database\n  2. download "
               f"the {to} images\n  3. run database migrations\n  4. restart and check "
               "readiness\nRollback afterwards: `nethric-ai update --rollback`.")
    _consent(lambda: ask(f"Update to {to}?", assume_yes=yes))
    try:
        bk = ops.backup(paths, cfg, compose, label=f"pre-update-{to}")
    except ops.OpError as exc:
        _die(f"Update aborted, nothing changed: backup failed ({exc}).")
    typer.echo(f"backup: {bk['path']} (sha256 {bk['sha256'][:16]}...)")
    target = dict(cfg, version=to)
    _ensure_images(docker, render.images(target), True)  # consent was given for the update
    cfgmod.save(paths.config, target)
    render.render(paths, target)
    state.update(previous_version=current, last_update_backup=bk["path"])
    _save_state(paths, state)
    if not compose("up", "-d", capture=False, timeout=900).ok or \
            ops.wait_ready(paths, target, timeout=timeout) is None:
        _die(f"Update to {to} did not become ready. Inspect `nethric-ai logs`; to return to "
             f"{current} run `nethric-ai update --rollback`.")
    state.update(installed_version=to)
    state.setdefault("history", []).append({"update": f"{current}->{to}", "backup": bk["path"]})
    _save_state(paths, state)
    typer.secho(f"Updated to {to}.", fg=typer.colors.GREEN)


# ======================================================================= backup / restore
@app.command()
def backup(output: Path | None = typer.Option(None, help="Directory for the backup."),
           ) -> None:
    """Back up the database (pg_dump + manifest with SHA-256). Secrets are not included."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    compose = render.compose_for(paths, cfg, docker)
    try:
        bk = ops.backup(paths, cfg, compose, dest_dir=output)
    except ops.OpError as exc:
        _die(str(exc))
    typer.echo(json.dumps(bk, indent=2))


@app.command()
def restore(backup_file: Path = typer.Argument(..., exists=True, dir_okay=False),
            yes: bool = YES, timeout: int = typer.Option(600)) -> None:
    """Replace the database with a backup (destructive; asks for confirmation)."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    try:
        manifest = ops.verify_backup_file(backup_file)
    except ops.OpError as exc:
        _die(str(exc))
    if manifest["product_version"] != cfg["version"]:
        typer.secho(f"Note: backup is from {manifest['product_version']}; this deployment runs "
                    f"{cfg['version']}. Migrations run forward on start.", fg=typer.colors.YELLOW)
    _consent(lambda: ask_destructive(
        f"This REPLACES the current database with {backup_file.name}.", "restore",
        assume_yes=yes))
    compose = render.compose_for(paths, cfg, docker)
    try:
        res = ops.restore(paths, cfg, compose, backup_file)
    except ops.OpError as exc:
        _die(str(exc))
    if not compose("up", "-d", capture=False, timeout=900).ok or \
            ops.wait_ready(paths, cfg, timeout=timeout) is None:
        _die("Restored, but not ready; see `nethric-ai logs`.")
    try:
        ver = ops.verify_in_container(compose, paths, cfg)
    except ops.OpError as exc:
        _die(f"Restored and running, but verification failed: {exc}")
    typer.echo(json.dumps({"restored": res["restored"], "schema_revision":
                           res["schema_revision"], "audit_chain_ok": ver.get("audit_chain_ok"),
                           "audit_events": ver.get("audit_events"),
                           "verifier_image": ver.get("verifier_image")}, indent=2))
    if not ver.get("audit_chain_ok"):
        _die("Audit chain verification FAILED after restore (wrong keys or tampered backup).")


# ======================================================================= support bundle
@app.command("support-bundle")
def support_bundle(include_logs: bool = typer.Option(
        False, help="Include the last 500 log lines per service (redacted)."),
        output: Path | None = typer.Option(None, help="Zip file to write.")) -> None:
    """Write a local, redacted diagnostics archive. Nothing is uploaded or shared."""
    paths, docker = _ctx()
    try:
        cfg: dict[str, Any] | None = cfgmod.load(paths.config)
    except cfgmod.ConfigError:
        cfg = None
    compose = render.compose_for(paths, cfg, docker) if cfg and docker.available else None
    checks = [c.as_dict() for c in run_checks(paths, docker)]
    out = ops.support_bundle(paths, cfg, docker, compose, checks, include_logs=include_logs,
                             out=output)
    typer.echo(f"Wrote {out}\nNothing was sent. Review the files before sharing them with "
               "support.")


# ======================================================================= config
@config_app.command("show")
def config_show() -> None:
    """Print the configuration (it contains no secrets)."""
    paths, _ = _ctx()
    typer.echo(json.dumps(_load(paths), indent=2, sort_keys=True))


@config_app.command("get")
def config_get(key: str) -> None:
    """Print one value, e.g. `network.https_port`."""
    paths, _ = _ctx()
    try:
        typer.echo(json.dumps(cfgmod.get_key(_load(paths), key)))
    except cfgmod.ConfigError as exc:
        _die(str(exc))


@config_app.command("set")
def config_set(key: str, value: str) -> None:
    """Change one value (validated, re-rendered; restart to apply)."""
    paths, _ = _ctx()
    cfg = _load(paths)
    if key == "version":
        _die("Use `nethric-ai update --to VERSION` to change versions.", EXIT_PREREQ)
    try:
        new = cfgmod.set_key(cfg, key, value)
    except cfgmod.ConfigError as exc:
        _die(str(exc), EXIT_PREREQ)
    problems = cfgmod.validate(new)
    if problems:
        _die("not saved:\n  - " + "\n  - ".join(problems), EXIT_PREREQ)
    cfgmod.save(paths.config, new)
    render.render(paths, new)
    typer.echo(f"{key} = {json.dumps(cfgmod.get_key(new, key))}  (run `nethric-ai restart` "
               "to apply)")


@config_app.command("path")
def config_path() -> None:
    """Print where configuration, secrets and backups are stored."""
    paths, _ = _ctx()
    for name in ("home", "config", "secrets_dir", "compose_dir", "tls_dir", "backups",
                 "bundles"):
        typer.echo(f"{name:<12} {getattr(paths, name)}")


@config_app.command("validate")
def config_validate() -> None:
    """Validate the configuration."""
    paths, _ = _ctx()
    _load(paths)
    typer.secho("configuration is valid", fg=typer.colors.GREEN)


# ======================================================================= uninstall
@app.command()
def uninstall(purge_data: bool = typer.Option(
        False, help="Also delete database volumes, configuration and secrets."),
        purge_backups: bool = typer.Option(False, help="Also delete backups."),
        remove_images: bool = typer.Option(False, help="Also delete downloaded images."),
        yes: bool = YES, demo: bool = DEMO) -> None:
    """Remove containers. Data, configuration and backups are kept unless purged."""
    paths, docker = _ctx()
    cfg = _load(paths)
    _need_docker(docker)
    compose = render.compose_for(paths, cfg, docker, demo=demo)
    plan = ["stop and remove containers and networks"]
    if purge_data:
        plan.append("DELETE database volumes, configuration and secrets in " + str(paths.home))
    if purge_backups:
        plan.append("DELETE backups in " + str(paths.backups))
    if remove_images:
        plan.append("delete Nethric images")
    typer.echo("Uninstall plan:\n  - " + "\n  - ".join(plan))
    if purge_data or purge_backups:
        _consent(lambda: ask_destructive("This permanently deletes data.",
                                         f"delete {cfg['project_name']}", assume_yes=yes))
    else:
        _consent(lambda: ask("Remove the containers?", assume_yes=yes))
    args = ["down", "--remove-orphans"] + (["--volumes"] if purge_data else [])
    if remove_images:
        args += ["--rmi", "all"]
    if not compose(*args, capture=False, timeout=1200).ok:
        _die("compose down failed")
    if purge_data and not demo:
        for p in (paths.config, paths.state):
            p.unlink(missing_ok=True)
        for d in (paths.secrets_dir, paths.compose_dir, paths.tls_dir, paths.bundles):
            shutil.rmtree(d, ignore_errors=True)
    if purge_backups and not demo:
        shutil.rmtree(paths.backups, ignore_errors=True)
    kept = [] if purge_data else ["database volumes", "configuration and secrets"]
    if not purge_backups:
        kept.append(f"backups ({paths.backups})")
    typer.echo("Done. Kept: " + (", ".join(kept) or "nothing") + ". To remove the CLI itself: "
               "`pipx uninstall nethric-ai`.")


@app.command()
def version() -> None:
    """Print CLI and default product versions."""
    typer.echo(f"nethric-ai {__version__} (deploys product {DEFAULT_PRODUCT_VERSION})")


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
