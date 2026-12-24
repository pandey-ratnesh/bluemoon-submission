# BlueMoon: verified exploit-chain boundaries

## The actual campaign

Proofpoint identified BlueMoon during August–September 2026 campaigns and reported its use by multiple espionage-aligned actors. Volexity independently observed the multi-stage Chrome/Windows chain starting September 1, 2026. The original authors of the exploits are not established by this project.

## Stage 1: V8 JIT optimization, CVE-2026-85046

The flaw concerns optimization of Array.prototype.sort on feedback with mixed element kinds. V8 optimization assumptions about the receiver's representation became unsound when a comparator changed array contents. The observed consequence was a memory access capability *inside* V8 isolation, not automatically control of the Windows kernel.

A public fixing commit exists: https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67. See V8_PATCH.md for actual changed files.

## Stage 2: V8 sandbox boundary, CVE-2026-87491

Incident responders separately describe a WebAssembly metadata corruption stage and native execution within the renderer process. That is a separate trust boundary from the preceding memory primitive. Details in primary sources are research observations, not a claim of original reproduction here.

## Stage 3: Windows kernel, CVE-2026-85880

Proofpoint describes the ALPC/WNF-based local privilege escalation. Volexity identifies Windows kernel code involving RtlpCreateServerAcl. A vulnerable renderer alone cannot simply act as a normal elevated process; this stage helps defeat operating-system restrictions.

### Observed exploit kit OS build-selection logic

| OS build | OS family noted by incident responders |
| --- | --- |
| 17763 | Windows 10 1809 / Server 2019 |
| 19041–19045 | Windows 10 2004–22H2 |
| 20348 | Windows Server 2022 |
| 22000 | Windows 11 21H2 |

**These build numbers describe the exploit kit's own targeting, NOT Microsoft's complete affected-products list.** Build identification alone never proves a machine lacks the September 2026 security updates.

## Follow-on activity

The original kit used privileged process access to transition to a more privileged browser process and run actor-selected follow-on commands. Real post-compromise artifacts vary by campaign, and parent/child process relationships alone do not prove a CVE was exploited.

## Sources

- Proofpoint: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
- Volexity: https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
- Microsoft: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880

## Independent verification status

| Claim | Status |
| --- | --- |
| Three CVEs observed together in attacks | Source-verified |
| V8 upstream commit identified | Git object verifiable |
| Read-only Windows observer outputs genuine API data | Implementation present; Windows integration build pending |
| Sysmon correlation tested on synthetic fixture | Unit-testable |
| Full attack chain reproduced from vulnerable builds | **Not done** |
