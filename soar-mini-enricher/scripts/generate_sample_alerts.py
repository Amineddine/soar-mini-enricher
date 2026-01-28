from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timezone, timedelta
from pathlib import Path


TEMPLATES = [
    ("linux-auth", "Failed password for invalid user admin from {ip} port {port} ssh2"),
    ("windows-security", "EventID 4625: An account failed to log on. User=Administrator LogonType=3 IpAddress={ip}"),
    ("powershell", "powershell.exe -NoP -W Hidden -EncodedCommand {blob}"),
    ("edr", "Suspicious string: mimikatz sekurlsa::logonpasswords accessing lsass.exe"),
    ("app", "User login succeeded for {user} from {ip}"),
    ("proxy", "GET /index.html 200 from {ip}"),
]


def rand_ip() -> str:
    return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--n", type=int, default=50)
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    with out.open("w", encoding="utf-8") as f:
        for i in range(args.n):
            src, tmpl = random.choice(TEMPLATES)
            msg = tmpl.format(
                ip=rand_ip(),
                port=random.choice([22, 2222, 22222]),
                user=random.choice(["alice", "bob", "admin", "service"]),
                blob="JABXAG..." + str(random.randint(1000,9999)),
            )
            event = {
                "id": f"demo-{i+1:03d}",
                "timestamp": (now - timedelta(minutes=i)).isoformat(),
                "host": random.choice(["web-01", "dc-01", "ws-11", "db-02"]),
                "source": src,
                "message": msg,
            }
            f.write(json.dumps(event) + "\n")

    print(f"Wrote {args.n} sample alerts to {out}")


if __name__ == "__main__":
    main()
