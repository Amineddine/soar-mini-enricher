from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .engine import EnrichmentEngine, EngineConfig
from .models import AlertIn, EnrichmentOut
from .rules import load_rules


def create_app(*, rules_path: str, min_confidence: float = 0.6) -> FastAPI:
    rules = load_rules(rules_path)
    engine = EnrichmentEngine(rules, EngineConfig(min_confidence=min_confidence))

    app = FastAPI(
        title="SOAR Mini-Enricher API",
        version="0.1.0",
        description="Enrich alerts with MITRE ATT&CK mappings + severity scoring (heuristic rules).",
    )

    @app.get("/health")
    def health() -> dict:
        return {"ok": True, "rules_loaded": len(rules)}

    @app.post("/enrich", response_model=EnrichmentOut)
    def enrich(alert: AlertIn) -> EnrichmentOut:
        return engine.enrich(alert.model_dump())

    @app.post("/batch_enrich", response_model=List[EnrichmentOut])
    def batch_enrich(alerts: List[AlertIn]) -> List[EnrichmentOut]:
        return [engine.enrich(a.model_dump()) for a in alerts]

    return app
