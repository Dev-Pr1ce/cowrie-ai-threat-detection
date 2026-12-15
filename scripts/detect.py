import json
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

log = Path.home() / "cowrie-ai-project/data/attack-data.json"
failures = defaultdict(list)

with log.open() as file:
    for line in file:
        try:
            e = json.loads(line)
            if e.get("eventid") == "cowrie.login.failed":
                ip = e["src_ip"]
                time = datetime.fromisoformat(
                    e["timestamp"].replace("Z", "+00:00")
                )
                failures[ip].append(time)
        except (json.JSONDecodeError, KeyError, ValueError):
            continue

print("=== BRUTE-FORCE DETECTION ===")

for ip, times in failures.items():
    recent = deque()
    alerted = False

    for time in sorted(times):
        recent.append(time)
        while time - recent[0] > timedelta(minutes=5):
            recent.popleft()

        if len(recent) >= 5:
            print(f"ALERT: Possible brute force from {ip}")
            print(f"{len(recent)} failures within 5 minutes")
            alerted = True
            break

    if not alerted:
        print(f"{ip}: No brute-force threshold reached")

if not failures:
    print("No failed-login events found")