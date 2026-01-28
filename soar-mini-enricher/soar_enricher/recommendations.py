from __future__ import annotations

from typing import List


def recommendations_for_tactic(tactic: str) -> List[str]:
    t = tactic.strip().lower()

    if "credential" in t:
        return [
            "Check the source IP reputation and geo location",
            "Review account lockout policy and recent sign-in activity",
            "Search for additional failures across hosts/users (spray behavior)",
            "Consider resetting credentials for impacted accounts if warranted",
        ]
    if "defense" in t or "evasion" in t:
        return [
            "Collect process command line and parent process context",
            "Look for similar executions across endpoints",
            "Hunt for persistence mechanisms and suspicious scheduled tasks",
        ]
    if "execution" in t:
        return [
            "Validate whether the execution was expected for this host/user",
            "Check child processes and network connections spawned by the process",
            "Capture relevant artifacts (script files, command line, hashes)",
        ]
    if "lateral" in t:
        return [
            "Check for remote service creation and remote execution evidence",
            "Correlate with authentication events and new sessions",
            "Limit blast radius: isolate affected hosts if necessary",
        ]
    return [
        "Triage the alert with host/user context",
        "Correlate with nearby alerts and telemetry",
        "Escalate to incident response if confidence and impact are high",
    ]
