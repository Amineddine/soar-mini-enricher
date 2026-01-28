![Python](https://img.shields.io/badge/python-3.10+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-ready-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

# SOAR Mini-Enricher API

**SOAR Mini-Enricher** is a small **FastAPI** microservice that enriches security alerts with:

- **MITRE ATT&CK mapping** (tactic + technique + confidence + evidence)
- **Severity scoring** (numeric score + level + reasons)
- **Recommended next actions** (SOC-friendly)

It’s designed as a portfolio-grade “SOAR enrichment” building block you could place in front of:
SIEM → SOAR → ticketing pipelines.

> Defensive blue-team tooling. It helps classify and enrich alerts; it does not generate offensive capabilities.

---

## Features

- ✅ FastAPI service: `POST /enrich` and `POST /batch_enrich`
- ✅ Explainable heuristic rule engine (YAML rules)
- ✅ MITRE ATT&CK mapping output with confidence + evidence
- ✅ Severity scoring with transparent reasons
- ✅ Easy rule authoring (`rules/default_rules.yaml`)
- ✅ Clean project packaging + CLI runner

---

## Quick Start

### Install

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

pip install -r requirements.txt
pip install -e .
```

### Run the API

```bash
soar-enricher run --host 127.0.0.1 --port 8000
```

Open interactive docs:
- http://127.0.0.1:8000/docs

### Enrich one alert (curl)

```bash
curl -X POST "http://127.0.0.1:8000/enrich" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "alert-001",
    "timestamp": "2026-01-28T10:00:00Z",
    "host": "dc-01",
    "source": "windows-security",
    "message": "EventID 4625: An account failed to log on. User=Administrator LogonType=3 IpAddress=10.0.0.5"
  }'
```

Example response (shortened):

```json
{
  "id": "alert-001",
  "attack": [
    {
      "tactic": "Credential Access",
      "technique_id": "T1110",
      "technique": "Brute Force",
      "confidence": 0.82,
      "rule_id": "SR-WIN-4625",
      "evidence": ["message contains '4625'", "message contains 'failed to log on'"]
    }
  ],
  "severity": {
    "score": 72,
    "level": "high",
    "reasons": [
      "Matched ATT&CK technique T1110 (Brute Force)",
      "Authentication failure pattern"
    ]
  },
  "recommendations": [
    "Check the source IP reputation and geo location",
    "Review account lockout policy and recent sign-in activity",
    "Search for additional failures across hosts/users (spray behavior)"
  ]
}
```

---

## Rule Engine

Rules live in `rules/default_rules.yaml`. Each rule contains:

- `match`: conditions using `contains` or `regex`
- `attack`: tactic + technique metadata
- `severity`: base score and optional score bumps

See `docs/RULES.md`.

---

## CLI

```bash
soar-enricher run --host 0.0.0.0 --port 8000 --rules rules/default_rules.yaml
soar-enricher test --input data/sample_alerts.jsonl --rules rules/default_rules.yaml --min-confidence 0.6
```

---

## Portfolio Blurb

Built **SOAR Mini-Enricher**, a FastAPI microservice that enriches security alerts with explainable MITRE ATT&CK mappings and severity scoring. Implements a YAML-driven rule engine, produces SOC-friendly evidence, and exposes batch APIs for SIEM/SOAR pipelines.

---

## License

MIT License. See `NOTICE` for MITRE ATT&CK trademark attribution.
