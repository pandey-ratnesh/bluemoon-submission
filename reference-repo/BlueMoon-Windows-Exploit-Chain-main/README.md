# BlueMoon — Chrome → Windows Exploit Chain Research

**Independent Windows internals and exploit-chain research, based on the observed 2026 BlueMoon campaign.**

![Windows](https://img.shields.io/badge/target-Windows%20x64-13263c) ![C++17](https://img.shields.io/badge/language-C%2B%2B17-blue) ![Python](https://img.shields.io/badge/analysis-Python-306998) ![Research](https://img.shields.io/badge/status-source--verified%20research-orange)

## Summary

Between August 28 and September 2026, incident responders observed BlueMoon combining **three previously exploitable flaws across two products**:

| Stage | CVE | Observed boundary | Evidence |
| --- | --- | --- | --- |
| 01 | CVE-2026-85046 | Chrome V8 type confusion → V8 memory capability | Proofpoint / Volexity |
| 02 | CVE-2026-87491 | Separate WebAssembly/V8 sandbox escape | Proofpoint / Volexity |
| 03 | CVE-2026-85880 | Windows kernel ALPC/WNF privilege escalation | Proofpoint / Volexity |

The observed chain ultimately permitted execution in a more privileged browser context. This is a **publicly documented historical exploit chain**, not a combination or vulnerability discovered by this project.

**Scope:** Original, source-backed research utilities for real Windows process/token state, offline analysis of genuine Sysmon event streams, and provenance verification of the V8 upstream patch. This repository does **not** include the weaponized landing page, in-memory shellcode, ALPC kernel exploit, reflective loaders, browser process injector, or a complete browser-to-SYSTEM PoC. The absence of those components is intentional, not a hidden feature.

## Architecture — observed behavior and research instrumentation

~~~text
Observed attacker chain (reported by Proofpoint/Volexity)
[Web page]
    ↓ CVE-2026-85046: V8 type confusion
[V8 memory boundary]
    ↓ CVE-2026-87491: V8 sandbox escape
[Renderer native execution]
    ↓ CVE-2026-85880: kernel local privilege escalation
[Privileged browser context / follow-on execution]

Tools in THIS repository (non-exploiting)
    ├── Windows C++ process + token inspection  ──> OS/build/IL/AppContainer evidence
    ├── Windows Sysmon Event ID 1 export          ──> real process ancestry
    ├── Offline Python correlation                ──> analyst-reviewable alerts
    └── V8 patch provenance                       ──> source commit / files / diff
~~~

## Quick start

### Native Windows inspection (Visual Studio Developer PowerShell)

~~~powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\win_chain_audit.exe
~~~

This read-only tool uses Windows APIs to report the OS build, its own token integrity level, elevated/AppContainer status, SeDebugPrivilege **state**, and Chromium-family process lineage. It never adjusts privileges or injects code. Requires Windows x64 and MSVC/CMake; not validated on all Windows versions.

For additional **real binary provenance** (browser executable versions, SHA-256, Authenticode signature, installed Windows hotfix IDs), run:

~~~powershell
.\collect\build-inventory.ps1 -OutputPath .\build-inventory.json
~~~

Do not assume OS build alone proves an update is missing; compare with the vendor's affected release and security update documentation.

### Behavioral evidence (real Sysmon Event 1)

~~~powershell
.\collect\sysmon-process.ps1 -Hours 24 -OutputPath .\sysmon.ndjson
python -m tools.hunt_chain .\sysmon.ndjson --output findings.json
~~~

The exporter reads an existing Sysmon configuration: it does not install Sysmon or alter audit policy. Review privacy-sensitive process command lines before sharing. The analysis is heuristic, not CVE attribution.

### Verify the published V8 patch in a local V8 checkout

~~~powershell
python -m tools.v8_patch --repo C:\src\v8
~~~

Checks for upstream commit e0562d87ad9c17042b581582c99237d798572e67 and reports its actual changed source files and commit metadata. It does not build or run a vulnerable browser.

### Offline tests (no Windows required)

~~~sh
python -m unittest discover -s tests -v
python -m tools.hunt_chain fixtures/example-events.ndjson
~~~

The fixture uses synthetic process records strictly for deterministic unit tests. It is **not** exploitation evidence.

## Evidence rules

- Source-backed finding: supply vendor or original-researcher link.
- Independently observed result: supply real OS build, program version, hash, timestamp, anonymized evidence and actual command output.
- Unverified hypothesis: label it clearly and never upgrade it to “exploit confirmed”.
- A successful detection heuristic is not proof of exploiting any of the three CVEs.

## Technical research notes

- [Attack-chain boundaries and original evidence](docs/CHAIN.md)
- [Verified V8 patch analysis](docs/V8_PATCH.md)
- [Official V8 regression-test methodology](docs/REGRESSION.md)
- [Windows & telemetry validation method](docs/VALIDATION.md)
- [Publication and attribution policy](SECURITY.md)

## Primary sources

- [Proofpoint — Once in a BlueMoon (September 9, 2026)](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit)
- [Volexity — Mind the (Patch) Gap (September 9, 2026)](https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/)
- [Actual upstream V8 commit](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67)
- [Microsoft CVE-2026-85880](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880)

**Research date:** October 13, 2026. Copyright in linked third-party research remains with its owners. No exploit code is represented as independently discovered.
