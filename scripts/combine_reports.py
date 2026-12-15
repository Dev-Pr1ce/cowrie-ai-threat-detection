
import csv
import json
from pathlib import Path
from collections import Counter

BASE = Path.home() / "cowrie-ai-project"
REPORTS = BASE / "reports"

unified_file = REPORTS / "unified-report.json"
ml_file = REPORTS / "ml-expanded-results.csv"
output_file = REPORTS / "combined-analysis.json"

# Load the rule-based detection report.
with open(unified_file) as f:
    unified = json.load(f)

# Load the machine-learning results by SSH session ID.
ml_results = {}

with open(ml_file, newline="") as f:
    reader = csv.DictReader(f)

    for row in reader:
        session_id = row["session"]

        if session_id in ml_results:
            raise ValueError(f"Duplicate ML session: {session_id}")

        ml_results[session_id] = row

# Make sure both reports contain matching sessions.
sessions = unified["sessions"]
unified_ids = [s["session"] for s in sessions]

if len(unified_ids) != len(set(unified_ids)):
    raise ValueError("Duplicate sessions in unified report")

if set(unified_ids) != set(ml_results):
    raise ValueError("Session IDs do not match between reports")

# Combine existing findings with machine-learning results.
combined_sessions = []

for session in sessions:
    session_id = session["session"]
    ml = ml_results[session_id]

    if session["source_ip"] != ml["source_ip"]:
        raise ValueError(f"Source IP mismatch: {session_id}")

    combined = dict(session)

    combined["machine_learning"] = {
        "kmeans_cluster": int(ml["cluster"]),
        "anomaly_label": ml["anomaly_label"],
        "anomaly_score": float(ml["anomaly_score"])
    }

    combined_sessions.append(combined)

# Preserve source-IP-level brute-force alerts separately.
result = {
    "summary": unified["summary"],
    "brute_force_alerts": unified.get("brute_force_alerts", []),
    "sessions": combined_sessions
}

with open(output_file, "w") as f:
    json.dump(result, f, indent=4)

clusters = Counter(
    s["machine_learning"]["kmeans_cluster"]
    for s in combined_sessions
)

anomalies = sum(
    s["machine_learning"]["anomaly_label"] == "ANOMALY"
    for s in combined_sessions
)

print("Combined report created successfully!")
print("Sessions combined:", len(combined_sessions))
print("K-means clusters:", dict(clusters))
print("Isolation Forest anomalies:", anomalies)
print("Report saved to:", output_file)
