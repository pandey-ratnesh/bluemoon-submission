# BlueMoon Research Submission

Defensive write-up and reference bundle for the 2026 BlueMoon Chrome-to-Windows exploit-chain assessment (`CVE-2026-85046`, `CVE-2026-87491`, and `CVE-2026-85880`). Everything here is scoped to source review, trust-boundary analysis, and non-weaponized checks—no exploit code, no live sandbox escape, no ALPC privilege escalation, and no unauthorized host testing.

## Layout

- `README.md` — overview, safety scope, and how a reviewer can check the repo
- `limitations.md` — gaps, code drift, and things I did not verify locally
- `report/task1_vulnerability_report.md` — Task 1 CVE breakdown, patch notes, citations, and chain sketch
- `artifacts/reproduction_summary.md` — Task 2 safe checks, test notes, and redacted evidence slots
- `report/task3_boundary_analysis.md` — Task 3 trust boundaries, prerequisites, and telemetry mapping
- `detections/task4_detection_and_response.md` — Task 4 detection rules, collectors, tuning, and IR priorities
- `reference-repo/BlueMoon-Windows-Exploit-Chain-main/` — extracted files from `BlueMoon-Windows-Exploit-Chain-main.zip` (`tools/`, `tests/`, `docs/`, `src/`, `collect/`, `detection/`, and `fixtures/`)

## Quick Reviewer Checks

1. Confirm `reference-repo/BlueMoon-Windows-Exploit-Chain-main/tools/hunt_chain.py` and `reference-repo/BlueMoon-Windows-Exploit-Chain-main/tests/test_hunt_chain.py` are present.
2. Run the offline unit tests (expect an import mismatch unless patched—see `limitations.md`):
   ```bash
   PYTHONPATH=reference-repo/BlueMoon-Windows-Exploit-Chain-main python -m unittest discover -s reference-repo/BlueMoon-Windows-Exploit-Chain-main/tests -v
   ```
