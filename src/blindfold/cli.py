"""blindfold run | log | receipts | replay | mask | check | explain | presets | init"""

from __future__ import annotations

import html
import json
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer

from .audit import AuditError, AuditLog, VerifyResult, read_records, verify
from .config import load_policy, load_preset, preset_names
from .keys import KeyStoreError, key_store

app = typer.Typer(add_completion=False, help="A local privacy firewall for screen agents.")

EXAMPLE = Path(__file__).with_name("blindfold.example.yaml")


@app.command()
def run(
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to blindfold.yaml"),
    port: Optional[int] = typer.Option(None, help="Port (default 7777)"),
) -> None:
    """Start the proxy. Point your agent's model base URL at it."""
    import uvicorn

    from .proxy import create_app

    policy = load_policy(config)
    if port:
        policy.port = port
    try:
        application = create_app(policy)
    except (AuditError, KeyStoreError) as e:
        typer.secho(f"Blindfold can't start: {e}", fg="red")
        raise typer.Exit(1)
    typer.echo(f"Blindfold on http://{policy.host}:{policy.port}  (log: {policy.log_dir / 'audit.jsonl'})")
    typer.echo(f"  OpenAI-compatible base URL: http://{policy.host}:{policy.port}/v1")
    typer.echo(f"  Anthropic base URL:         http://{policy.host}:{policy.port}/anthropic")
    typer.echo(f"  Blocked apps: {', '.join(policy.blocked_apps) or 'none'}")
    if policy.presets:
        typer.echo(f"  Presets: {', '.join(policy.presets)}")
    if policy.action_rules:
        from .approve import approver_for

        typer.echo(f"  Action rules: {len(policy.action_rules)} (asks with: {approver_for(policy.ask_with).name}, "
                   f"no answer in {policy.ask_timeout:.0f} s means no)")
    uvicorn.run(application, host=policy.host, port=policy.port, log_level="warning")


@app.command()
def log(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    verify_chain: bool = typer.Option(False, "--verify", help="Check the hash chain end to end"),
    tail: int = typer.Option(20, help="Show the last N records"),
    path: Optional[Path] = typer.Option(None, help="audit.jsonl to read (default: from config)"),
) -> None:
    """Show recent records, or verify the hash chain."""
    p, keys = _log_and_keys(config, path)
    if verify_chain:
        _print_verify(verify(p, keys), p)
        return
    if not p.exists():
        typer.echo(f"no log yet at {p}")
        return
    for rec in list(read_records(p))[-tail:]:
        typer.echo(_summary(rec))


def _log_and_keys(config: Optional[Path], path: Optional[Path]):
    policy = load_policy(config)
    try:
        keys = key_store(policy.receipts_key)
    except KeyStoreError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1)
    return path or policy.log_dir / "audit.jsonl", keys


def _checked(res: VerifyResult) -> str:
    """What was checked, in words. Says so when MACs are there but weren't."""
    if not res.keyed:
        return "hash chain intact"
    if not res.macs_checked:
        return f"hash chain intact, but {res.keyed} signatures NOT checked (receipts_key is off)"
    old = res.count - res.keyed
    return (f"hash chain and {res.keyed} signatures intact, {len(res.kids)} key{'s' if len(res.kids) > 1 else ''}"
            + (f"; {old} older records from before signing have only the hash chain" if old else ""))


def _print_verify(res: VerifyResult, p: Path) -> None:
    if not res.ok:
        typer.secho(f"BROKEN after {res.count} good records: {res.error}", fg="red")
        raise typer.Exit(1)
    typer.secho(f"OK: {res.count} records, {_checked(res)} ({p})", fg="green")


def _summary(rec: dict) -> str:
    ts = datetime.fromtimestamp(rec["ts"]).strftime("%H:%M:%S")
    k = rec["kind"]
    if k == "frame":
        masks = ", ".join(sorted({m["label"] for m in rec["masks"]})) or "nothing"
        return f"{ts} frame   {rec['size'][0]}x{rec['size'][1]} masked: {masks}{' (cached)' if rec.get('cached') else ''}"
    if k == "request":
        return f"{ts} request {rec.get('method', '')} /{rec['path']} -> {rec['upstream']} {rec['status']} ({rec.get('ms', '?')} ms)"
    if k == "actions":
        parts = []
        for a in rec["actions"]:
            flag = " RISKY: " + "; ".join(a["reasons"]) if a["risky"] else ""
            where = f" ({a['x']:.0f},{a['y']:.0f})" if a.get("x") is not None else ""
            dec = a.get("decision")
            rule = f" [{dec.upper()} by {a['rule']}]" if dec and a.get("rule") and a["rule"] != "action_mode" else ""
            parts.append(f"{a['kind']}{where}{flag}{rule}")
        answer = (rec.get("approval") or {}).get("answer")
        tail = f"  -> asked: {answer}" if answer else ""
        if rec.get("outcome") == "held":
            tail += "  -> held"
        return f"{ts} actions " + " | ".join(parts) + tail
    if k == "key":
        return f"{ts} key     {rec.get('event')} {rec.get('new_kid') or rec.get('kid')}"
    return f"{ts} {k:<7} {rec.get('reason', rec.get('reasons', ''))}"


@app.command()
def receipts(
    what: str = typer.Argument("show", help="show | verify (check every record) | rotate (switch to a new key) | stats (counts)"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    path: Optional[Path] = typer.Option(None, help="audit.jsonl to read (default: from config)"),
    last: int = typer.Option(50, help="Show the last N receipts (0 = all)"),
    req: Optional[str] = typer.Option(None, help="Only receipts for this request id"),
    only: Optional[str] = typer.Option(
        None, help="Only these decisions, comma-separated: masked, clean, allow, flag, ask, block, refused"),
    as_json: bool = typer.Option(False, "--json", help="One JSON object per line"),
) -> None:
    """Show every masking and action decision, checked against the hash chain
    and its signatures; verify the whole log, rotate its key, or count."""
    from .receipts import format_receipt
    from .receipts import receipts as read_receipts

    if what not in ("show", "verify", "rotate", "stats"):
        raise typer.BadParameter(f"unknown: {what}; use show, verify, rotate or stats")
    p, keys = _log_and_keys(config, path)
    if what == "verify":
        _print_verify(verify(p, keys), p)
        return
    if what == "rotate":
        if path:
            raise typer.BadParameter("rotate works on the configured log only; drop --path")
        try:
            # Check first: a new key must not vouch for a log that was changed.
            res = verify(p, keys)
            if not res.ok:
                raise AuditError(f"not rotating, the log doesn't verify: {res.error}")
            old, new = AuditLog(p.parent, keys).rotate()
        except AuditError as e:
            typer.secho(str(e), fg="red")
            raise typer.Exit(1)
        typer.secho(f"Rotated {old} -> {new}. The old key stays in the Keychain to check older records.", fg="green")
        return
    if not p.exists():
        typer.echo(f"no log yet at {p}")
        return
    if what == "stats":
        from .receipts import stats

        s = stats(p)
        if as_json:
            typer.echo(json.dumps(s, ensure_ascii=False))
            return
        for k, v in s.items():
            if isinstance(v, dict):
                v = ", ".join(f"{name} {n}" for name, n in v.items()) or "none"
            typer.echo(f"{k.replace('_', ' '):<34} {'-' if v is None else v}")
        return
    res = verify(p, keys)
    items = list(read_receipts(p, keys))
    if req:
        items = [r for r in items if r.req == req]
    if only:
        wanted = {w.strip().lower() for w in only.split(",") if w.strip()}
        items = [r for r in items if r.decision in wanted]
    if last:
        items = items[-last:]
    if as_json:
        for r in items:
            typer.echo(json.dumps(r.as_dict(), ensure_ascii=False))
    else:
        if res.ok:
            typer.secho(f"{_checked(res).capitalize()}: {res.count} records ({p})", fg="green")
        else:
            typer.secho(f"Log BROKEN after {res.count} good records: {res.error}. "
                        "Receipts from that point on are marked UNVERIFIED.", fg="red")
        for r in items:
            typer.echo(format_receipt(r))
        if not items:
            typer.echo("no receipts match")
    if not res.ok:
        raise typer.Exit(1)


@app.command()
def check(config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to blindfold.yaml")) -> None:
    """Check blindfold.yaml and show the policy it adds up to, presets included."""
    from .approve import approver_for
    from .rules import rule_dict

    try:
        policy = load_policy(config)
    except (ValueError, FileNotFoundError) as e:
        typer.secho(f"blindfold.yaml has a problem: {e}", fg="red")
        raise typer.Exit(1)
    typer.echo(f"Policy version {policy.version}, fingerprint {policy.fingerprint()[:16]}")
    typer.echo(f"Presets: {', '.join(policy.presets) or 'none'}")
    typer.echo(f"Blocked apps: {', '.join(policy.blocked_apps) or 'none'}")
    typer.echo(f"Detectors: {', '.join(policy.detectors) or 'none'}")
    typer.echo(f"Regions: {', '.join(r.name for r in policy.regions) or 'none'}")
    typer.echo(f"Risky actions no rule decides: {policy.action_mode}")
    typer.echo(f"Text that reads like orders to the agent: {policy.on_injection}")
    if policy.always_allow:
        typer.echo("Never asks again about: " + "; ".join(f"{a.rule} in {a.app}" for a in policy.always_allow))
    typer.echo(f"Ask with: {approver_for(policy.ask_with).name} ({policy.ask_with}), "
               f"no answer in {policy.ask_timeout:.0f} s means no")
    typer.echo(f"Action rules, first match wins ({len(policy.action_rules)}):")
    for i, r in enumerate(policy.action_rules, 1):
        d = rule_dict(r)
        when = "; ".join(
            f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else str(v).lower()}"
            for k, v in d["when"].items()
        ) or "any action"
        typer.echo(f"  {i:>2}. {r.decision.upper():<5} {r.name}  [{when}]  from {r.source}")


@app.command()
def explain(
    action: list[str] = typer.Argument(..., help="click X Y | type TEXT | key COMBO"),
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to blindfold.yaml"),
    screenshot: Optional[Path] = typer.Option(
        None, "--screenshot", "-s", exists=True, dir_okay=False,
        help="Screenshot to read; X and Y are then its pixels, otherwise screen points"),
    in_app: Optional[str] = typer.Option(None, "--app", help="Pretend it lands in this app"),
    text: Optional[str] = typer.Option(None, "--text", help="Pretend this text is at the target"),
) -> None:
    """Dry run: which rule would decide this action, and why not the others.
    Asks nobody and logs nothing."""
    from .explain import explain as explain_action
    from .explain import parse_action

    try:
        policy = load_policy(config)
        lines = explain_action(policy, parse_action(action), screenshot=screenshot, app=in_app, text=text)
    except (ValueError, OSError) as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1)
    for line in lines:
        typer.echo(line)


@app.command()
def presets(name: Optional[str] = typer.Argument(None, help="Show one preset in full")) -> None:
    """List the ready-made presets, or show one."""
    from .config import PRESETS_DIR

    if name:
        try:
            load_preset(name)
        except ValueError as e:
            typer.secho(str(e), fg="red")
            raise typer.Exit(1)
        typer.echo((PRESETS_DIR / f"{name}.yaml").read_text(encoding="utf-8"))
        return
    for n in preset_names():
        typer.echo(f"{n:<18} {load_preset(n).get('description', '')}")
    typer.echo("\nUse them in blindfold.yaml:  presets: [password-managers, messaging]")


@app.command()
def replay(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    out: Path = typer.Option(Path("blindfold-replay.html"), help="HTML file to write"),
    last: int = typer.Option(200, help="How many frames to include"),
) -> None:
    """Write an HTML flipbook of what the model saw, with its actions."""
    policy = load_policy(config)
    p, keys = _log_and_keys(config, None)
    recs = list(read_records(p)) if p.exists() else []
    actions = {r["req"]: r["actions"] for r in recs if r["kind"] == "actions"}
    frames = [r for r in recs if r["kind"] == "frame" and not r.get("cached")][-last:]
    res = verify(p, keys)
    rows = []
    for r in frames:
        frames_dir = policy.log_dir / "frames"
        full = r.get("full")
        src = frames_dir / full if full and (frames_dir / full).exists() else frames_dir / r["thumb"]
        img = src.resolve().as_uri()
        acts = actions.get(r["req"], [])
        act_html = "".join(
            f"<li class='{'risky' if a['risky'] or a.get('decision') in ('ask', 'block') else ''}'>"
            f"{html.escape(a['kind'])}"
            f"{html.escape(' — ' + '; '.join(a['reasons'])) if a['risky'] else ''}"
            f"{html.escape(' — ' + a['decision'] + ' (' + a['rule'] + ')') if a.get('rule') else ''}</li>"
            for a in acts
        )
        labels = ", ".join(sorted({m["label"] for m in r["masks"]})) or "nothing masked"
        when = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(
            f"<section><a href='{img}'><img src='{img}'></a><div><b>{when}</b><br>{html.escape(labels)}"
            f"<br><small>sha256 {r['out_sha256'][:16]}…</small><ul>{act_html}</ul></div></section>"
        )
    chain = f"{_checked(res)} ({res.count} records)" if res.ok else f"log BROKEN: {html.escape(res.error or '')}"
    out.write_text(
        "<!doctype html><meta charset=utf-8><title>Blindfold replay</title><style>"
        "body{font:14px system-ui;margin:24px;background:#111;color:#eee}"
        "section{display:flex;gap:16px;margin:12px 0;padding:12px;background:#1c1c1c;border-radius:8px}"
        "img{max-width:min(100%,1280px);border:1px solid #333}section{flex-wrap:wrap}.risky{color:#ff7a7a}</style>"
        f"<h1>Blindfold replay</h1><p>{chain}. {len(frames)} frames, newest last.</p>" + "".join(rows),
        encoding="utf-8",
    )
    typer.echo(f"wrote {out} ({len(frames)} frames; {chain})")


@app.command()
def mask(
    image: Path = typer.Argument(..., help="Screenshot to clean"),
    out: Path = typer.Argument(..., help="Where to write the cleaned image"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
) -> None:
    """Clean one screenshot with the current policy and window positions."""
    from PIL import Image

    from .ocr import ocr_engine
    from .redact import Redactor
    from .windows import window_source

    policy = load_policy(config)
    result = Redactor(policy, ocr_engine(policy.ocr)).redact(Image.open(image), window_source(policy).snapshot())
    result.image.save(out)
    for m in result.masks:
        typer.echo(f"masked {m.label:<12} {m.box}")
    typer.echo(f"wrote {out} ({len(result.masks)} masks)")


@app.command()
def init(path: Path = typer.Argument(Path("blindfold.yaml"))) -> None:
    """Write a starter blindfold.yaml."""
    if path.exists():
        typer.echo(f"{path} already exists; not overwriting")
        raise typer.Exit(1)
    shutil.copy(EXAMPLE, path)
    typer.echo(f"wrote {path}")


if __name__ == "__main__":
    app()
