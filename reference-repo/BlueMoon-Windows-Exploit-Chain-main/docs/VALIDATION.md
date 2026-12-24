# Research validation and evidence collection

The project intentionally separates **verified public disclosures**, **local observations**, and **unverified assumptions**.

## A. Confirm real Windows observations

On a disposable patched Windows VM, in a Visual Studio Developer PowerShell:

~~~powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\win_chain_audit.exe
~~~

Output is newline-delimited JSON: current **program's own** integrity level, token elevation, AppContainer status, enabled SeDebugPrivilege, real OS build, Chromium-family process IDs and parent process IDs. These APIs do not inspect another process's token or modify security state.

Record the exact Windows release and latest cumulative update. **An OS build number alone does not determine whether CVE-2026-85880 is patched.** Do not classify vulnerable status based only on whether build 19045 or 22000 appears.

## B. Collect process creation evidence

~~~powershell
.\collect\sysmon-process.ps1 -Hours 24 -OutputPath .\sysmon.ndjson
python -m tools.hunt_chain .\sysmon.ndjson --output findings.json
~~~

Requires preinstalled Sysmon and appropriate log read permissions. The collector reads Event ID 1. Audit findings manually against EDR/browser activity. The output can contain private usernames, command lines and internal URLs: sanitize.

## C. Verify the source

~~~powershell
python -m tools.v8_patch --repo C:\src\v8
~~~

Metadata is pulled from a real local Git object corresponding to V8 commit e0562d87. The script checks only expected commit provenance and patch file names.

## D. Report results without overclaiming

Suggested analyst record:

| Evidence | Required |
| --- | --- |
| Target | OS build, update KB, Chrome version, architecture, timestamp |
| Source | Vendor and original research link, commit SHA |
| Native output | Redacted JSONL with SHA256 of executable and source commit |
| Sysmon | Original EventRecordIDs/ProcessGuids and non-sensitive context |
| Debugger | Exact WinDbg version, loaded modules/symbols, sanitized stack traces |
| Inference | Explicit assumptions and alternative explanations |
| Outcome | Finding supported / inconclusive / rejected |

## Known limitations

- No original browser exploit delivery or historical kernel exploitation is reproduced.
- No claim of new CVE or novel attack chain.
- No independent process injection or elevation result.
- Windows native compilation requires Windows; Python unit tests can run offline.
- A successful Sysmon correlation does **not** prove BlueMoon or any specific CVE.
