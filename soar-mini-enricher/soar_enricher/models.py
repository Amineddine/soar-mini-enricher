from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AlertIn(BaseModel):
    id: Optional[str] = None
    timestamp: Optional[str] = None
    source: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    event_type: Optional[str] = None
    message: str = Field(..., min_length=1)
    fields: Dict[str, Any] = Field(default_factory=dict)


class AttackMatch(BaseModel):
    tactic: str
    technique_id: str
    technique: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    rule_id: str
    evidence: List[str] = Field(default_factory=list)


class Severity(BaseModel):
    score: int = Field(..., ge=0, le=100)
    level: str
    reasons: List[str] = Field(default_factory=list)


class EnrichmentOut(BaseModel):
    id: Optional[str] = None
    attack: List[AttackMatch] = Field(default_factory=list)
    severity: Severity
    recommendations: List[str] = Field(default_factory=list)
