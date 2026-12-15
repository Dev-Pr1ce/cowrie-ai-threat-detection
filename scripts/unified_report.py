
import json
import re
from pathlib import Path
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

BASE = Path.home() / "cowrie-ai-project"
LOG = BASE / "data/attack-data.json"
REPORTS = BASE / "reports"
REPORTS.mkdir(exist_ok=True)

# Load the saved Cowrie events
events = []
with LOG.open(encoding="utf-8") as file:
    for line in file:
        try:
            event = json.loads(line)
            if isinstance(event, dict):
                events.append(event)
        except json.JSONDecodeError:
            continue

counts = Counter(e.get("eventid") for e in events)
sessions = defaultdict(lambda: {
    "ip": "unknown",
    "failed_logins": 0,
    "successful_logins": 0,
    "commands": []
})
failures = defaultdict(list)

def parse_time(value):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (AttributeError, ValueError):
        return None

# Organize events by session and source IP
for event in events:
    kind = event.get("eventid")
    ip = event.get("src_ip") or "unknown"
    sid = event.get("session")

    if sid:
        session = sessions[sid]
        if ip != "unknown":
            session["ip"] = ip

        if kind == "cowrie.login.failed":
            session["failed_logins"] += 1
        elif kind == "cowrie.login.success":
            session["successful_logins"] += 1
        elif kind == "cowrie.command.input":
            session["commands"].append(
                str(event.get("input", ""))
            )

    if kind == "cowrie.login.failed" and ip != "unknown":
        dt = parse_time(event.get("timestamp"))
        if dt:
            failures[ip].append(dt)

# Detect repeated failed SSH logins
alerts = []
for ip, times in failures.items():
    window = deque()

    for dt in sorted(times):
        window.append(dt)
        while dt - window[0] > timedelta(minutes=5):
            window.popleft()

        if len(window) >= 5:
            alerts.append({
                "type": "Possible SSH Brute Force",
                "source_ip": ip,
                "failed_attempts": len(window),
                "window_minutes": 5,
                "risk": "HIGH"
            })
            break

# Classify commands and assign experimental scores
rules = [
    ("Download Attempt", r"^\s*(wget|curl)\b", 4),
    ("Account Discovery",
     r"^\s*(whoami|id)\b|^\s*cat\s+/etc/passwd\b", 2),
    ("System Discovery", r"^\s*(uname|ps|ls|pwd)\b", 1)
]

session_results = []

for sid, data in sessions.items():
    findings = []
    score = 0

    for command in data["commands"]:
        for name, pattern, points in rules:
            if re.search(pattern, command, re.IGNORECASE):
                findings.append({
                    "category": name,
                    "command": command,
                    "points": points
                })
                score += points
                break

    risk = "HIGH" if score >= 4 else (
        "MEDIUM" if score >= 2 else "LOW"
    )

    session_results.append({
        "session": sid,
        "source_ip": data["ip"],
        "failed_logins": data["failed_logins"],
        "successful_logins": data["successful_logins"],
        "command_count": len(data["commands"]),
        "command_risk_score": score,
        "command_risk_level": risk,
        "findings": findings
    })

# Create the combined report
report = {
    "summary": {
        "total_events": len(events),
        "total_sessions": len(sessions),
        "failed_logins": counts["cowrie.login.failed"],
        "successful_logins": counts["cowrie.login.success"],
        "commands": counts["cowrie.command.input"]
    },
    "brute_force_alerts": alerts,
    "sessions": session_results
}

output = REPORTS / "unified-report.json"
output.write_text(json.dumps(report, indent=2), encoding="utf-8")

print("=== UNIFIED COWRIE SECURITY REPORT ===")
for key, value in report["summary"].items():
    print(f"{key}: {value}")

print("\n=== BRUTE-FORCE ALERTS ===")
if not alerts:
    print("No thresholds reached")
for alert in alerts:
    print(alert)

print("\n=== SESSION ANALYSIS ===")
for session in session_results:
    print(f"\nSession: {session['session']}")
    print(f"Source IP: {session['source_ip']}")
    print(f"Failed logins: {session['failed_logins']}")
    print(f"Commands: {session['command_count']}")
    print(f"Risk: {session['command_risk_level']}")
    for finding in session["findings"]:
        print(f"  [{finding['category']}] {finding['command']}")

print(f"\nReport saved to: {output}")
