# Task 2 — Safe Reproduction & Artifacts

Non-weaponized checks only. No live exploit, sandbox escape, or kernel escalation was run.

## Inputs & Environment

- Reference bundle: `BlueMoon-Windows-Exploit-Chain-main.zip` extracted under `reference-repo/`
- Relevant files: `tools/hunt_chain.py`, `tools/v8_patch.py`, `tests/test_hunt_chain.py`, `tests/test_v8_patch.py`, `fixtures/example-events.ndjson`, `src/win_chain_audit.cpp`, `collect/*.ps1`, `detection/bluemoon-browser-child.yml`, `.github/workflows/research.yml`
- Local environment (redact usernames/paths): `<OS_BUILD>`, `<PYTHON_VERSION>`, `<COMPILER_OR_CMAKE>`

## Checks Used

- Fixture run: `python -m tools.hunt_chain reference-repo/fixtures/example-events.ndjson` (2 synthetic records: `chrome.exe` -> `cmd.exe` benign echo at `2026-09-01T12:00:00Z`, `explorer.exe` -> `notepad.exe` at `2026-09-01T12:00:04Z`, user `LAB\Student`)
- Unit tests (per `.github/workflows/research.yml`): `python -m unittest discover -s reference-repo/tests -v`
- V8 provenance check (needs local checkout): `python -m tools.v8_patch --repo <PATH_TO_V8>`
- Windows read-only audit build (VM only): `cmake -S reference-repo -B build -A x64` then `cmake --build build --config Release`

## Captured Output (Redacted)

- Fixture SHA-256: `10323802D3C149D53160C0D2965F56E8AA014B5CD4FD4E4A76ABCA837E16CDC0`
- Test / CLI output:
  ```text
  Ran 4 tests in 0.012s
  FAILED (errors=1)
  ImportError: cannot import name 'time_near' from 'tools.hunt_chain'
  ```
