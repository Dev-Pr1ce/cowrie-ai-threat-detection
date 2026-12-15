# Methodology and limitations

## Methods

**Event capture:** An isolated Kali/Ubuntu VMware network. Cowrie recorded login attempts, session metadata, and entered commands. Experimenters controlled the SSH activity; this was not an exposed production honeypot.

**Python rule-based detection:** Count events and use a rolling 5-minute window for 5 failed logins from a single IP. Categorize command strings with simple regular expressions and assign *experimental* risk scores, not validated severity labels.

**Machine learning:** Initial 7-feature session extractor expanded to 13 numerical features for the final experiment, including counts of account, network, file, system, and process discovery-related commands. StandardScaler, K-means with 2 clusters, and Isolation Forest were used through scikit-learn. The final run reported clusters of 13/9 and anomalies/inliers of 8/14.

**AI reporting:** A local Qwen3 0.6B model served through Ollama received summaries of rule and ML findings. MITRE ATT&CK mappings were later constrained to a short explicit lookup table rather than asking the model to invent technique identifiers. Even with more constrained inputs, the LLM sometimes generated unsupported interpretations.

## Dataset expansion and evidence chronology

The first `analyze.py`/`detect.py` screenshot (04) records **94 Cowrie events, 12 SSH sessions, and 16 commands** during an **initial test run**. Later screenshots (05 and 06) show the **22-session, 13-feature** experiment; the final summary (08) records **235 events, 22 sessions, and 61 commands**. These are distinct phases, not divergent readings from one dataset.

Screenshot 07 shows a local LLM describing a session as **normal** despite a HIGH experimental command-risk rating and an Isolation Forest anomaly label. This is an unsupported model interpretation, not proof that the session was safe or malicious.

Screenshot 08 explicitly states that detection accuracy, false-positive rate, and reporting latency **were not measured**. This qualification remains part of the reported findings.

## Limitations and future improvements

- Small dataset (22 simulated SSH sessions); no independent ground-truth labels for testing accuracy.
- All sessions were simulated; results do not establish production detection performance.
- Rule-based severity scores are heuristic. Anomaly labels signal unusual numeric patterns, not successful compromise.
- Batch log processing, not a live alerting system.
- No measured precision, recall, false-positive rate, processing latency, or benefit attributable separately to added features vs. ML algorithm choice.
- The original final 13-feature and ML baseline source files were not recovered for publication. The saved 7-feature script is present.
- The original LLM scripts demonstrate both iterative improvement and important factual limitations. Human verification remains essential.

Future improvements would include preserving a fully version-controlled experiment, releasing a reviewed synthetic dataset, adding ground-truth labels, evaluating against a test set, and separating model outputs from validated evidence in the report format.
