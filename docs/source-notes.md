# Source notes and verification

This repository is an archive of the team's **saved** Python project scripts from the Fall 2026 research work.

## What was preserved

- The nine Python scripts in `scripts/` came from the laptop archive `scripts.zip`.
- One packaging correction was made: the saved `analyze.py` began with `cat > analyze.py <<'PY'` and ended with `PY`. Those two **shell heredoc wrapper lines** were removed so GitHub users see a valid Python script. The Python implementation between them was otherwise left unchanged.
- The other eight saved scripts have not been rewritten or upgraded for this GitHub edition.

## Known gaps

- The archived `extract_features.py` is the **7-feature** version. The original study subsequently used **13 features**, but that final code was not in the uploaded saved-files archive.
- A `ml_baseline.py` copied into the saved-files ZIP was explicitly labeled in its docstring as a **later reconstruction**; it is excluded from this public research archive. The exact file run in the original ML experiment was not recovered.
- The original 22-session raw data and session-level ML CSV were not included, so we cannot reproduce the original final cluster and anomaly counts from these files alone.
- The original `generate_incident_v3.py` may fail on corrupt JSON lines. The historical results capture and discussion of this limitation are retained; the archived source was not silently rewritten.

## Review and checks

- Python syntax checked for all nine scripts after removal of the shell wrapper.
- Ran six saved analysis/reporting scripts (`analyze.py`, `detect.py`, `command_detect.py`, `unified_report.py`, `extract_features.py`, and `combine_reports.py`) successfully against an isolated **synthetic** Cowrie log. The smoke test included an intentionally malformed JSON line, a 5-failure login sequence, and a matching mock ML-results CSV for report merging. This verifies basic execution, **not** original experiment reproduction or ML detection quality.
- The three LLM report-generation scripts were **not** run against a live Ollama model during this packaging review.
- Reviewed the nine original saved scripts for obvious hardcoded secret credentials; no obvious API keys or passwords were found.
- The project counts in the README come from the original lab terminal output, not a new run of reconstructed code.
- This repo is for demonstrating original student work and analysis, not asserting that every historical result is reproducible from the published subset.

## Additional surviving experiment evidence

The original screenshot archive confirms that `scripts/extract_features.py` was executed with 13 features per session and `scripts/ml_baseline.py` was executed with the 22-session data. These screenshots corroborate execution; they do not reconstruct the missing final source or original dataset. The selected files are cataloged in [`screenshots/README.md`](../screenshots/README.md).
