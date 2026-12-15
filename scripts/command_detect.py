
import json
import re
from pathlib import Path
from collections import defaultdict

log = Path.home() / "cowrie-ai-project/data/attack-data.json"

rules = [
    ("Download attempt", r"^\s*(wget|curl)\b", 4),
    ("Account discovery", r"^\s*(whoami|id)\b|^\s*cat\s+/etc/passwd\b", 2),
    ("System discovery", r"^\s*(uname|ps|ls|pwd)\b", 1)
]

sessions = defaultdict(list)

with log.open(encoding="utf-8") as file:
    for line in file:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if event.get("eventid") == "cowrie.command.input":
            session = event.get("session", "unknown")
            command = event.get("input", "")
            sessions[session].append(command)

print("=== COWRIE COMMAND DETECTION ===")

if not sessions:
    print("No command events found.")

for session, commands in sessions.items():
    score = 0
    findings = []

    for command in commands:
        for name, pattern, points in rules:
            if re.search(pattern, command, re.IGNORECASE):
                score += points
                findings.append((name, command))
                break

    if score >= 4:
        risk = "HIGH"
    elif score >= 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    print(f"\nSession: {session}")
    print(f"Commands recorded: {len(commands)}")
    print(f"Risk Score: {score}")
    print(f"Risk Level: {risk}")

    for name, command in findings:
        print(f"[{name}] {command}")
