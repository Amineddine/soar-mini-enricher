from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import re
import yaml


@dataclass
class Condition:
    field: str
    contains: Optional[str] = None
    regex: Optional[str] = None


@dataclass
class Rule:
    rule_id: str
    name: str
    any_conditions: List[Condition]
    all_conditions: List[Condition]
    tactic: str
    technique_id: str
    technique: str
    base_confidence: float
    base_score: int
    bumps: List[Tuple[Condition, int]]


def _parse_condition(obj: Dict[str, Any]) -> Condition:
    if not isinstance(obj, dict):
        raise ValueError("Condition must be a mapping")
    field = str(obj.get("field") or "message")
    contains = obj.get("contains")
    regex = obj.get("regex")
    if contains is None and regex is None:
        raise ValueError("Condition must have 'contains' or 'regex'")
    if contains is not None and regex is not None:
        raise ValueError("Condition cannot have both 'contains' and 'regex'")
    return Condition(field=field, contains=contains, regex=regex)


def _load_yaml(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_rules(path: str) -> List[Rule]:
    doc = _load_yaml(path)
    items = doc.get("rules", [])
    if not isinstance(items, list):
        raise ValueError("rules file must contain a top-level 'rules:' list")

    rules: List[Rule] = []
    for item in items:
        if not isinstance(item, dict):
            continue

        rule_id = str(item.get("id") or "").strip()
        name = str(item.get("name") or rule_id or "Unnamed Rule").strip()
        if not rule_id:
            raise ValueError(f"Rule '{name}' is missing required field: id")

        match = item.get("match") or {}
        any_conds = []
        all_conds = []
        if isinstance(match, dict):
            if isinstance(match.get("any"), list):
                any_conds = [_parse_condition(x) for x in match["any"]]
            if isinstance(match.get("all"), list):
                all_conds = [_parse_condition(x) for x in match["all"]]

        attack = item.get("attack") or {}
        tactic = str(attack.get("tactic") or "").strip()
        technique_id = str(attack.get("technique_id") or "").strip()
        technique = str(attack.get("technique") or "").strip()

        if not (tactic and technique_id and technique):
            raise ValueError(f"Rule '{rule_id}' is missing attack metadata (tactic/technique_id/technique).")

        base_conf = float(item.get("base_confidence") or 0.7)
        base_conf = max(0.0, min(base_conf, 0.99))

        sev = item.get("severity") or {}
        base_score = int(sev.get("base_score") or 50)
        base_score = max(0, min(base_score, 100))

        bumps: List[Tuple[Condition, int]] = []
        bump_items = sev.get("bumps") or []
        if isinstance(bump_items, list):
            for b in bump_items:
                if not isinstance(b, dict):
                    continue
                cond = _parse_condition(b.get("when") or {})
                add = int(b.get("add") or 0)
                bumps.append((cond, add))

        rules.append(
            Rule(
                rule_id=rule_id,
                name=name,
                any_conditions=any_conds,
                all_conditions=all_conds,
                tactic=tactic,
                technique_id=technique_id,
                technique=technique,
                base_confidence=base_conf,
                base_score=base_score,
                bumps=bumps,
            )
        )
    return rules


def _get_field(alert: Dict[str, Any], field: str) -> str:
    # Field can be top-level or nested under fields.
    val = alert.get(field)
    if val is None and isinstance(alert.get("fields"), dict):
        val = alert["fields"].get(field)
    return "" if val is None else str(val)


def _cond_matches(alert: Dict[str, Any], cond: Condition) -> Tuple[bool, str]:
    hay = _get_field(alert, cond.field)
    if not hay:
        return False, ""

    if cond.contains is not None:
        needle = str(cond.contains)
        ok = needle.lower() in hay.lower()
        ev = f"{cond.field} contains '{needle}'" if ok else ""
        return ok, ev

    if cond.regex is not None:
        pat = str(cond.regex)
        ok = re.search(pat, hay, re.IGNORECASE) is not None
        ev = f"{cond.field} matches /{pat}/" if ok else ""
        return ok, ev

    return False, ""


def evaluate_rule(alert: Dict[str, Any], rule: Rule) -> Tuple[bool, List[str], int]:
    evidence: List[str] = []
    matched_count = 0

    # all conditions: must all match
    for c in rule.all_conditions:
        ok, ev = _cond_matches(alert, c)
        if not ok:
            return False, [], 0
        if ev:
            evidence.append(ev)
            matched_count += 1

    # any conditions: at least one must match (if provided)
    if rule.any_conditions:
        any_ok = False
        for c in rule.any_conditions:
            ok, ev = _cond_matches(alert, c)
            if ok:
                any_ok = True
                if ev:
                    evidence.append(ev)
                    matched_count += 1
        if not any_ok:
            return False, [], 0

    return True, evidence, matched_count


def compute_severity(alert: Dict[str, Any], rule: Rule) -> Tuple[int, List[str]]:
    score = rule.base_score
    reasons = [f"Matched ATT&CK technique {rule.technique_id} ({rule.technique})"]

    # Bumps
    for cond, add in rule.bumps:
        ok, ev = _cond_matches(alert, cond)
        if ok:
            score += add
            if ev:
                reasons.append(f"Severity bump (+{add}): {ev}")

    score = max(0, min(score, 100))
    return score, reasons
