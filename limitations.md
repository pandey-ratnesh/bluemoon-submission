# Limitations & Open Gaps

- **No end-to-end reproduction:** I did not reproduce a weaponized page, V8 sandbox escape, ALPC/WNF kernel escalation, injection, or full chain execution.
- **Public-source reliance:** CVE details, targeting notes, and attribution context come from public reporting and upstream V8 git metadata, not independent 0-day discovery.
- **Test vs. tool drift:** `reference-repo/tests/test_hunt_chain.py` imports `time_near` from `tools.hunt_chain`, while `reference-repo/tools/hunt_chain.py` defines `near`. That mismatch needs to be noted (or fixed) before treating unit tests as passing.
- **OS build ≠ patch state:** Build ranges mentioned in reporting (`17763`, `19041–19045`, `20348`, `22000`) are targeting notes, not a complete Microsoft advisory matrix. Both `src/win_chain_audit.cpp` (`"patch_status":"not_determined"`) and `collect/build-inventory.ps1` (`"patched_status":"not_assessed"`) stay conservative on patch status.
- **Heuristics aren't proof:** Matches from `BLUEMOON-LIKE-BROWSER-EXECUTION` or Sigma rule `f3bd55f5-491a-4ab6-a421-a55a6b8a8be7` only flag suspicious lineage for analyst review.
- **Missing live captures:** Local `win_chain_audit.exe` output, live Sysmon exports, and `v8_patch.py` output against a real V8 checkout aren't included unless added after sanitization.
