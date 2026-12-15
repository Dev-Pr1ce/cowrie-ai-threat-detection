
import json
import csv
import re
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

BASE = Path.home() / "cowrie-ai-project"
LOG = BASE / "data/attack-data.json"
OUTPUT = BASE / "data/session_features.csv"

sessions = defaultdict(lambda: {
    "ip": "unknown",
    "times": [],
    "commands": [],
    "failed": 0,
    "success": 0
})

def parse_time(value):
    try:
        dt = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (AttributeError, ValueError):
        return None

# Read the saved Cowrie dataset
with LOG.open(encoding="utf-8") as file:
    for line in file:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if not isinstance(event, dict):
            continue

        sid = event.get("session")
        if not sid:
            continue

        s = sessions[sid]
        s["ip"] = event.get("src_ip") or s["ip"]

        timestamp = parse_time(event.get("timestamp"))
        if timestamp:
            s["times"].append(timestamp)

        kind = event.get("eventid")

        if kind == "cowrie.login.failed":
            s["failed"] += 1
        elif kind == "cowrie.login.success":
            s["success"] += 1
        elif kind == "cowrie.command.input":
            command = str(event.get("input") or "")
            s["commands"].append((timestamp, command))

fields = [
    "session", "source_ip", "failed_logins",
    "successful_logins", "command_count",
    "unique_commands", "duration_seconds",
    "avg_command_gap_seconds", "download_attempts"
]

rows = []

for sid, s in sessions.items():
    times = sorted(s["times"])
    duration = (
        (times[-1] - times[0]).total_seconds()
        if len(times) >= 2 else 0
    )

    commands = [c for _, c in s["commands"]]
    command_times = sorted(
        t for t, _ in s["commands"] if t
    )

    gaps = [
        (b - a).total_seconds()
        for a, b in zip(command_times, command_times[1:])
    ]

    downloads = sum(
        bool(re.match(r"^\s*(wget|curl)\b", c, re.I))
        for c in commands
    )

    rows.append({
        "session": sid,
        "source_ip": s["ip"],
        "failed_logins": s["failed"],
        "successful_logins": s["success"],
        "command_count": len(commands),
        "unique_commands": len(set(commands)),
        "duration_seconds": round(duration, 2),
        "avg_command_gap_seconds": round(
            sum(gaps) / len(gaps), 2
        ) if gaps else 0,
        "download_attempts": downloads
    })

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

numeric_fields = fields[2:]
patterns = {
    tuple(row[field] for field in numeric_fields)
    for row in rows
}

print("=== SESSION FEATURE EXTRACTION ===")
print("Total sessions:", len(rows))
print("Sessions with failed logins:",
      sum(r["failed_logins"] > 0 for r in rows))
print("Sessions with commands:",
      sum(r["command_count"] > 0 for r in rows))
print("Distinct numerical patterns:", len(patterns))
print("Features per session:", len(numeric_fields))
print("Saved to:", OUTPUT)
