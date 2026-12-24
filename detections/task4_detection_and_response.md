# Task 4 — Detection, Response & Remediation

## Telemetry & Rules

- **Sigma rule (`detection/bluemoon-browser-child.yml`):** `f3bd55f5-491a-4ab6-a421-a55a6b8a8be7` (`experimental`, `medium`, `attack.execution`, `attack.t1059`) — flags `chrome.exe`, `msedge.exe`, or `brave.exe` spawning `cmd.exe`, `powershell.exe`, `pwsh.exe`, `curl.exe`, or `bitsadmin.exe`.
- **Heuristic script (`tools/hunt_chain.py`):** 20 MiB limit, `cve_exploitation_proven: false`, download checks, and 120s `ProcessGuid` child correlation. Note that `DOWNLOADERS` includes `certutil.exe`, which isn't in the Sigma YAML.
- **Collectors:** `collect/sysmon-process.ps1` (Event ID 1 NDJSON export, `-Hours 1..168`) and `collect/build-inventory.ps1` (OS build, 15 recent hotfixes, Chrome/Edge version, SHA-256, Authenticode status; `patched_status: "not_assessed"`).
- **Host audit binary:** `src/win_chain_audit.cpp` (`own_token`, `os_version`, `browser_process` JSON lines).

## Tuning, Privacy & Response

- **False positives:** Browser automation, QA/test harnesses, developer launchers, and legitimate updater flows.
- **Sanitization:** Strip usernames, local paths, command lines, and internal URLs before sharing exports.
- **Validation & IR:** Confirm KBs/vendor advisories (not build numbers alone), check V8 commit `e0562d87ad9c17042b581582c99237d798572e67` via `tools/v8_patch.py` or isolated `d8` regression runs, and on suspect hosts isolate, preserve logs, review follow-on shells/downloaders, and rotate exposed credentials.
