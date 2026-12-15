# Selected screenshots from the original Cowrie lab

The screenshots below are **original project evidence from the November 2026
controlled-lab experiments**. Eight were selected from the 27 images in the
student's screenshot archive or previously prepared readable crops of those same
original screenshots. They are not outputs of a new test of this GitHub package.

| Image | What it shows | Screenshot source |
| --- | --- | --- |
| `01-cowrie-service-verification.png` | Ubuntu Cowrie running and listening on decoy SSH port 2222 | `Cowrie service verification.png` |
| `02-kali-ssh-reconnaissance.png` | Kali SSH interaction and recorded shell-discovery commands | `06-post-login-reconnaissance.png` |
| `03-cowrie-command-event-log.png` | Raw Cowrie JSON `command.input` events | Cropped from the original Cowrie JSON event screenshot to focus on command records and omit raw login attempts |
| `04-brute-force-detection.png` | **Initial dataset / earlier test run:** `analyze.py` reports **94 events, 12 sessions, 16 commands**, followed by `detect.py` triggering a possible brute-force alert | `10-brute-force-detection.png` |
| `05-expanded-13-feature-extraction.png` | **Expanded dataset:** the executed 13-feature extractor: 22 sessions, 13 features per session | Lower portion of `16-expanded-feature-extraction.png`; upper raw login-event lines cropped out |
| `06-kmeans-isolation-forest-results.png` | **Expanded dataset:** actual scikit-learn output: 22 sessions, cluster counts 13/9, eight anomalies | `18-expanded-ml-results.png` |
| `07-llm-incident-report-limitations.png` | Experimental Qwen3 report calls a session 'normal' despite HIGH experimental risk and an Isolation Forest anomaly flag; **evidence of an unreliable interpretation**, not validated benign activity | `23-evidence-grounded-llm-report.png` |
| `08-final-detection-results.png` | **Expanded dataset / final run:** 235 events, 22 sessions, 61 commands; explicitly notes that detection accuracy, false-positive rate, and latency were **not measured** | Lower summary portion of `24-final-detection-results.png` |

**Notes:** Some cropped images omit portions of a console screenshot for readability or
because raw Cowrie authentication events showed simulated password entries. Cropping
is not intended to modify or invent results. Internal RFC1918 VM IP addresses and
sandbox session IDs may still be visible. No external production credentials were
identified in the selected images, but prospective publishers should still review
public screenshots themselves.

The 13-feature extractor and `ml_baseline.py` clearly **ran in Ubuntu in the
original lab**. The screenshots do not contain the full source code of those
scripts; that final source is still absent from the saved laptop code archive.

## Why the event counts differ

Screenshot 04 is **earlier in the project** than Screenshots 05, 06, and 08. It shows a 94-event, 12-session, 16-command snapshot during the initial rule-based testing. The later screenshots document the expanded 22-session run, with a 13-feature extractor and ML analysis; Screenshot 08 records 235 total events and 61 commands. **Do not describe the earlier snapshot as the final result.**

The unmeasured accuracy, false-positive-rate, and reporting-latency note in Screenshot 08 is intentional. Screenshot 07 is deliberately included to show a limitation in LLM-generated security interpretations, not a successful classification.
