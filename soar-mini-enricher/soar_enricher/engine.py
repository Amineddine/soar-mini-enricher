from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .models import AttackMatch, EnrichmentOut, Severity
from .recommendations import recommendations_for_tactic
from .rules import Rule, compute_severity, evaluate_rule
from .scoring import merge_scores, score_to_level


@dataclass
class EngineConfig:
    min_confidence: float = 0.6


class EnrichmentEngine:
    def __init__(self, rules: List[Rule], config: Optional[EngineConfig] = None) -> None:
        self.rules = rules
        self.config = config or EngineConfig()

    def enrich(self, alert: Dict[str, Any]) -> EnrichmentOut:
        attack_matches: List[AttackMatch] = []
        scores: List[int] = []
        reasons: List[str] = []
        recs: List[str] = []

        for rule in self.rules:
            matched, evidence, matched_count = evaluate_rule(alert, rule)
            if not matched:
                continue

            # Confidence grows slightly with number of satisfied conditions.
            conf = min(0.99, rule.base_confidence + 0.03 * max(0, matched_count - 1))
            if conf < self.config.min_confidence:
                continue

            score, sev_reasons = compute_severity(alert, rule)

            attack_matches.append(
                AttackMatch(
                    tactic=rule.tactic,
                    technique_id=rule.technique_id,
                    technique=rule.technique,
                    confidence=round(conf, 2),
                    rule_id=rule.rule_id,
                    evidence=evidence,
                )
            )
            scores.append(score)
            reasons.extend(sev_reasons)
            recs.extend(recommendations_for_tactic(rule.tactic))

        final_score = merge_scores(scores)
        level = score_to_level(final_score)

        # De-dupe recs preserving order
        seen = set()
        recs = [r for r in recs if not (r in seen or seen.add(r))]

        if not attack_matches:
            # Baseline fallback if nothing matches
            reasons = ["No rule matched; returning baseline severity"]
            recs = ["Gather more context (host/user/process/network) and retry enrichment with structured fields"]

        out = EnrichmentOut(
            id=alert.get("id"),
            attack=attack_matches,
            severity=Severity(score=int(final_score), level=level, reasons=reasons[:10]),
            recommendations=recs[:8],
        )
        return out
