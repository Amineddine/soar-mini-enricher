# Rule Format (SOAR Mini-Enricher)

Rules are stored in YAML.

## Top-level

```yaml
rules:
  - id: SR-SSH-FAIL
    name: SSH Auth Failures
    match:
      all:
        - field: message
          contains: "Failed password"
    attack:
      tactic: Credential Access
      technique_id: T1110
      technique: Brute Force
    base_confidence: 0.75
    severity:
      base_score: 55
      bumps:
        - when:
            field: message
            contains: "invalid user"
          add: 5
```

## Condition operators

Each condition supports exactly one operator:

- `contains`: substring match (case-insensitive)
- `regex`: python regex (case-insensitive)

Fields are read from:
- top-level alert keys (`message`, `host`, `source`, `event_type`, etc.)
- `fields` object for additional structured values

## Confidence

Output confidence = `base_confidence` + a small bump per matched condition (capped at 0.99).

## Severity

Severity score starts at `base_score`, plus any `bumps` that match.
The final score is clipped to `[0, 100]` and mapped to a level:

- `0-24` → low
- `25-49` → medium
- `50-74` → high
- `75-100` → critical
