# Task 3 — Security Boundaries & Chain Analysis

- **V8 / renderer heap (`CVE-2026-85046`):** Isolates JS/Wasm state inside the renderer. Type confusion in `Array.prototype.sort` alone stays inside V8 memory unless paired with another primitive.
- **Wasm & renderer sandbox (`CVE-2026-87491`):** Distinct boundary from JIT optimization bugs; Wasm metadata corruption does not automatically yield OS/kernel privileges.
- **Browser broker & Site Isolation:** Separates origins and limits direct renderer access to host resources.
- **Windows token, integrity & ALPC/WNF (`CVE-2026-85880`):** Enforces mandatory integrity levels, AppContainer limits, and kernel IPC checks. `win_chain_audit.cpp` only queries its own token (`TOKEN_QUERY`), `RtlGetVersion`, and `CreateToolhelp32Snapshot`, so it cannot verify cross-boundary LPE.
- **Targeting caveat:** Reported OS builds (`17763`, `19041–19045`, `20348`, `22000`) reflect targeting notes, not patch status.
- **Telemetry & unknowns:** Event ID 1 and inventory scripts capture lineage and binary metadata, while exact chaining reliability and failure modes remain inferred.
