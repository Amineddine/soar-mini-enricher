from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List

import uvicorn
from rich.console import Console
from rich.table import Table

from .app import create_app
from .engine import EnrichmentEngine, EngineConfig
from .models import AlertIn
from .rules import load_rules

console = Console()


def cmd_run(args: argparse.Namespace) -> int:
    app = create_app(rules_path=args.rules, min_confidence=args.min_confidence)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _read_jsonl(path: str) -> List[dict]:
    items = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            items.append(json.loads(line))
    return items


def cmd_test(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    engine = EnrichmentEngine(rules, EngineConfig(min_confidence=args.min_confidence))

    alerts = _read_jsonl(args.input)
    table = Table(title="SOAR Mini-Enricher Test")
    table.add_column("id")
    table.add_column("level")
    table.add_column("score", justify="right")
    table.add_column("techniques")
    table.add_column("confidence", justify="right")

    shown = 0
    for raw in alerts:
        alert = AlertIn(**raw)
        out = engine.enrich(alert.model_dump())
        techniques = ", ".join([m.technique_id for m in out.attack]) or "-"
        conf = ", ".join([str(m.confidence) for m in out.attack]) or "-"
        table.add_row(str(out.id or "-"), out.severity.level, str(out.severity.score), techniques, conf)
        shown += 1
        if args.limit and shown >= args.limit:
            break

    console.print(table)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="soar-enricher", description="SOAR Mini-Enricher API (FastAPI).")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="Run the API server.")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", default=8000, type=int)
    run.add_argument("--rules", default="rules/default_rules.yaml")
    run.add_argument("--min-confidence", default=0.6, type=float)
    run.set_defaults(func=cmd_run)

    test = sub.add_parser("test", help="Test enrichment on a JSONL file of alerts.")
    test.add_argument("--input", required=True, help="Path to JSONL file of alerts.")
    test.add_argument("--rules", default="rules/default_rules.yaml")
    test.add_argument("--min-confidence", default=0.6, type=float)
    test.add_argument("--limit", default=25, type=int)
    test.set_defaults(func=cmd_test)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
