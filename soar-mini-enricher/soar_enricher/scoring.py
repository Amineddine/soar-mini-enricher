from __future__ import annotations

from typing import List, Tuple


def score_to_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def merge_scores(scores: List[int]) -> int:
    # Conservative: take max, but give a small boost if multiple rules fire.
    if not scores:
        return 0
    m = max(scores)
    if len(scores) >= 2:
        m = min(100, m + 5)
    if len(scores) >= 3:
        m = min(100, m + 5)
    return m
