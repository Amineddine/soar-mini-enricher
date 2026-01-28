from __future__ import annotations

import json
from pathlib import Path

import requests


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    sample = root / "data" / "sample_alerts.jsonl"

    url = "http://127.0.0.1:8000/enrich"
    for line in sample.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)
        r = requests.post(url, json=payload, timeout=5)
        print(r.status_code, r.json())


if __name__ == "__main__":
    main()
