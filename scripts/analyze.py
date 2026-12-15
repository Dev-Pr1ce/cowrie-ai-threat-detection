import json
from pathlib import Path
from collections import Counter

# Read our saved copy, not the live Cowrie log
log_file = Path.home() / "cowrie-ai-project/data/attack-data.json"

events = []
invalid_lines = 0

with log_file.open(encoding="utf-8") as file:
    for line in file:
        try:
            event = json.loads(line)
            if isinstance(event, dict):
                events.append(event)
            else:
                invalid_lines += 1
        except json.JSONDecodeError:
            invalid_lines += 1

# Count different events
event_counts = Counter(
    event.get("eventid", "unknown") for event in events
)

sessions = {
    event["session"]
    for event in events
    if event.get("session")
}

failed = event_counts["cowrie.login.failed"]
successful = event_counts["cowrie.login.success"]
commands = event_counts["cowrie.command.input"]

print("=== COWRIE ACTIVITY REPORT ===")
print("Total events:", len(events))
print("Unique sessions:", len(sessions))
print("Failed logins:", failed)
print("Successful logins:", successful)
print("Commands recorded:", commands)
print("Invalid log lines:", invalid_lines)

print("\n=== EVENT TYPES ===")
for event_type, count in event_counts.most_common():
    print(f"{event_type}: {count}")

print("\n=== SOURCE IP ADDRESSES ===")
ip_counts = Counter(
    event["src_ip"]
    for event in events
    if event.get("eventid") == "cowrie.session.connect"
    and event.get("src_ip")
)
for ip, count in ip_counts.most_common():
    print(f"{ip}: {count} connections")

print("\n=== RECENT COMMANDS ===")
command_events = [
    event for event in events
    if event.get("eventid") == "cowrie.command.input"
]

for event in command_events[-10:]:
    print(event.get("timestamp"), "-", event.get("input"))
