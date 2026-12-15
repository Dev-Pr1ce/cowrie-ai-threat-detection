AI-Assisted Threat Detection and Analysis Using a Cowrie Honeypot
Cybersecurity research project | Stevenson University Student Expo · Fall 2026  
Team: Price Kokeh and Erick Long
A controlled-lab project exploring how Python detection rules, unsupervised machine learning, and a local large language model (LLM) can support analysis of SSH honeypot activity.
The central question was not just whether we could automatically identify patterns in security logs, but how useful and reliable the resulting analysis would be to a human analyst.
Lab architecture
```mermaid
flowchart LR
    A["Kali Linux<br/>Simulated SSH activity"] --> B["Ubuntu Server<br/>Cowrie honeypot"]
    B --> C["Saved JSON event logs"]
    C --> D["Python rules<br/>Login and command analysis"]
    C --> E["Session features<br/>K-means + Isolation Forest"]
    D --> F["Combined findings"]
    E --> F
    F --> G["Local Qwen3 0.6B<br/>Ollama"]
    G --> H["Report reviewed by analyst"]
```
Both VMs were on an isolated VMware host-only network. We generated SSH authentication attempts and command activity from Kali, collected the Cowrie events on Ubuntu, and analyzed saved logs in batches, rather than monitoring a live production environment.
What we did
Set up an Ubuntu Cowrie SSH honeypot and generated controlled SSH sessions from Kali.
Created and tested Python scripts to summarize events, check for 5 failed logins from one IP within 5 minutes, classify recorded commands, and calculate experimental risk scores.
Started with 7 numerical features describing each SSH session, then expanded the final experiment to 13 features to capture more types of command behavior.
Used scikit-learn's K-means to group sessions by similarity and Isolation Forest to flag statistically unusual sessions. These are existing ML algorithms, not models implemented from scratch.
Combined rule-based and ML results by session ID, and tested Qwen3 0.6B locally through Ollama to produce analyst-friendly explanations.
Iterated through three saved LLM reporting scripts and documented unsupported interpretations despite evidence-grounded prompts.
Experiment progression and recorded results
The screenshots show two different stages of the same simulated Cowrie lab, not conflicting measurements. The initial analysis and brute-force test were performed before the dataset and feature set were expanded.
Stage	Evidence	Cowrie events	SSH sessions	Command events
Initial dataset / earlier test run	Screenshot 04: `analyze.py` output and `detect.py` alert	94	12	16
Expanded dataset / final experiment	Screenshots 05, 06, and 08	235	22	61
Screenshot 05 confirms 22 sessions and 13 features per session, while Screenshot 06 captures the corresponding ML execution; Screenshot 08 is the source for the complete final event and command counts. We initially extracted 7 features per session and later expanded to 13. The saved `extract_features.py` in this repository is still the earlier 7-feature source; the exact final version was not included in the laptop archive.
Final expanded-run summary
These numbers are from the original controlled experiment and its terminal summary, not a rerun of this GitHub archive.
Measure	Recorded result
Cowrie events	235
SSH sessions	22
Failed / successful login events	12 / 13
Recorded commands	61
Possible brute-force alerts	1
Experimental HIGH / MEDIUM / LOW session risk	6 / 4 / 12
K-means group sizes	13 / 9
Isolation Forest anomalies / inliers	8 / 14
![Original terminal summary of the expanded experiment](screenshots/08-final-detection-results.png)
The Isolation Forest findings are statistical anomalies, not confirmed attacks. We did not formally measure detection accuracy, precision, recall, false-positive rate, or reporting latency. Although adding sessions and numerical features gave us richer observations, we did not independently establish how much they improved detection quality.
Evidence from the lab
A selection of the original project screenshots documents the environment,
attacker simulation, rule-based detection, feature engineering, ML execution,
LLM experiment, and final observations. See the
full 8-image evidence guide for descriptions and
original filenames.
1. Cowrie SSH honeypot running on Ubuntu — Lab instance listening on
its decoy SSH port.
![Cowrie service running on the Ubuntu lab VM](screenshots/01-cowrie-service-verification.png)
2. Recorded Cowrie command events — JSON log events underlying
our Python analysis; authentication/password entries are omitted from
this cropped view.
![Cowrie SSH command events](screenshots/03-cowrie-command-event-log.png)
3. Expanded feature extraction — Original terminal output confirms
22 SSH sessions and 13 features per session in the final lab run. The
laptop archive retains only the earlier 7-feature source script.
![13-feature extraction output](screenshots/05-expanded-13-feature-extraction.png)
4. Original machine-learning output — K-means grouped the sessions
13 / 9, and Isolation Forest marked 8 statistical anomalies. These
are descriptive results, not verified attack classification accuracy.
![K-means and Isolation Forest run in Ubuntu](screenshots/06-kmeans-isolation-forest-results.png)
5. LLM reporting limitation — The local Qwen3 explanation called a
session 'normal' despite also receiving a high experimental risk score
and an Isolation Forest anomaly flag. This illustrates why human review
was a central outcome of the experiment.
![LLM reporting experiment with conflicting interpretation](screenshots/07-llm-incident-report-limitations.png)
6. Early rule-based test (initial dataset) — Screenshot 04 captures `analyze.py` showing 94 events, 12 sessions, and 16 commands, followed by `detect.py` triggering the possible brute-force alert. These figures are from an earlier stage and should not be compared as if they were simultaneous with the 235-event expanded run.
![Initial Cowrie analysis and brute-force detection](screenshots/04-brute-force-detection.png)
Other evidence includes Kali SSH reconnaissance and the expanded final results summary.
Code in this repository
Script	Role
`analyze.py`	Count and summarize Cowrie JSON events
`detect.py`	Check the SSH login-failure threshold
`command_detect.py`	Classify commands and calculate experimental risk scores
`unified_report.py`	Aggregate session findings and rule-based results
`extract_features.py`	Extract the original saved 7-feature session representation
`combine_reports.py`	Merge rule and ML results using session IDs
`generate_incident.py`	First local-LLM reporting experiment
`generate_incident_v2.py`	Introduce predefined candidate MITRE ATT&CK mappings and tighter prompting
`generate_incident_v3.py`	Retrieve raw recorded commands to ground the LLM report
Source completeness: These are the nine saved project scripts recovered from our laptop archive. The final 13-feature version of `extract_features.py` and the exact original `ml_baseline.py` used in the experiment were not present in that archive. Rather than substitute newly reconstructed code and imply it was what we ran, the source archive is published as-is. The 13-feature ML workflow and its results are documented by the original screenshots, including an actual `ml_baseline.py` execution in Ubuntu. See source notes.
Running the archived scripts
The code retains the original Ubuntu lab structure and expects newline-delimited Cowrie JSON events, not a JSON array:
```text
/home/cowrie/cowrie-ai-project/
├── scripts/
├── data/
│   └── attack-data.json          # supply your own reviewed Cowrie log
└── reports/
```
With Python 3 and the project directory under your current user's home folder, the standard-library analysis scripts can be run individually:
```bash
python3 scripts/analyze.py
python3 scripts/detect.py
python3 scripts/command_detect.py
python3 scripts/unified_report.py
python3 scripts/extract_features.py
```
The other scripts expect ML result CSVs or a local Ollama API and were written for the original lab's report format. In particular, `generate_incident_v2.py` and `generate_incident_v3.py` refer to a specific experimental session ID, and the saved `generate_incident_v3.py` version does not tolerate malformed JSON log lines. This repo is a research archive, not a one-command reproducible or production-ready pipeline.
The original dataset, generated reports, virtual machines, and model files are not included. SSH logs can contain usernames, passwords attempted by clients, and other data that should be reviewed before publishing.
Main takeaway
Rules and ML can help organize and prioritize honeypot evidence, but an LLM explanation is not automatically a reliable security conclusion. This project reinforced the need to validate interpretations against the actual events and understand what statistical models do — and do not — establish.
The project was developed and debugged with AI assistance; the team configured the lab, conducted the simulations, ran the experiments, and evaluated the outputs. Original saved code and later reconstructions are not presented as interchangeable.
