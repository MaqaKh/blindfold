"""blindfold run | log | replay | mask | init"""

from __future__ import annotations

import html
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer

from .audit import read_records, verify
from .config import load_policy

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
    application = create_app(policy)
    typer.echo(f"Blindfold on http://{policy.host}:{policy.port}  (log: {policy.log_dir / 'audit.jsonl'})")
    typer.echo(f"  OpenAI-compatible base URL: http://{policy.host}:{policy.port}/v1")
    typer.echo(f"  Anthropic base URL:         http://{policy.host}:{policy.port}/anthropic")
    typer.echo(f"  Blocked apps: {', '.join(policy.blocked_apps) or 'none'}")
    uvicorn.run(application, host=policy.host, port=policy.port, log_level="warning")


@app.command()
def log(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    verify_chain: bool = typer.Option(False, "--verify", help="Check the hash chain end to end"),
    tail: int = typer.Option(20, help="Show the last N records"),
    path: Optional[Path] = typer.Option(None, help="audit.jsonl to read (default: from config)"),
) -> None:
    """Show recent records, or verify the hash chain."""
    p = path or load_policy(config).log_dir / "audit.jsonl"
    if verify_chain:
        res = verify(p)
        if res.ok:
            typer.secho(f"OK: {res.count} records, hash chain intact ({p})", fg="green")
        else:
            typer.secho(f"BROKEN after {res.count} good records: {res.error}", fg="red")
            raise typer.Exit(1)
        return
    if not p.exists():
        typer.echo(f"no log yet at {p}")
        return
    for rec in list(read_records(p))[-tail:]:
        typer.echo(_summary(rec))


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
            parts.append(f"{a['kind']}{where}{flag}")
        return f"{ts} actions " + " | ".join(parts)
    return f"{ts} {k:<7} {rec.get('reason', rec.get('reasons', ''))}"


@app.command()
def replay(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    out: Path = typer.Option(Path("blindfold-replay.html"), help="HTML file to write"),
    last: int = typer.Option(200, help="How many frames to include"),
) -> None:
    """Write an HTML flipbook of what the model saw, with its actions."""
    policy = load_policy(config)
    p = policy.log_dir / "audit.jsonl"
    recs = list(read_records(p)) if p.exists() else []
    actions = {r["req"]: r["actions"] for r in recs if r["kind"] == "actions"}
    frames = [r for r in recs if r["kind"] == "frame" and not r.get("cached")][-last:]
    res = verify(p)
    rows = []
    for r in frames:
        frames_dir = policy.log_dir / "frames"
        full = r.get("full")
        src = frames_dir / full if full and (frames_dir / full).exists() else frames_dir / r["thumb"]
        img = src.resolve().as_uri()
        acts = actions.get(r["req"], [])
        act_html = "".join(
            f"<li class='{'risky' if a['risky'] else ''}'>{html.escape(a['kind'])}"
            f"{html.escape(' — ' + '; '.join(a['reasons'])) if a['risky'] else ''}</li>"
            for a in acts
        )
        labels = ", ".join(sorted({m["label"] for m in r["masks"]})) or "nothing masked"
        when = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(
            f"<section><a href='{img}'><img src='{img}'></a><div><b>{when}</b><br>{html.escape(labels)}"
            f"<br><small>sha256 {r['out_sha256'][:16]}…</small><ul>{act_html}</ul></div></section>"
        )
    chain = f"hash chain intact ({res.count} records)" if res.ok else f"hash chain BROKEN: {html.escape(res.error or '')}"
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
