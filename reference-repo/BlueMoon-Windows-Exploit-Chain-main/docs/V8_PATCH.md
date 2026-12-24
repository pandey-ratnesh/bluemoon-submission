# V8 root-cause research — verified upstream source

This is the actual V8 source fix identified in the incident reporting for CVE-2026-85046:

**Commit:** [e0562d87ad9c17042b581582c99237d798572e67](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67)

**Commit title:** [compiler] Don't inline Array.prototype.sort on mixed elements kinds

## Code paths changed in the real commit

| File | Relevance |
| --- | --- |
| src/compiler/js-call-reducer.cc | TurboFan reduction of JS builtin calls |
| src/maglev/maglev-graph-builder.cc | Maglev graph construction / optimization behavior |
| test/mjsunit/regress/regress-crbug-542403045.js | Upstream regression coverage |

The original change explains that the union of polymorphic elements kinds may not correspond to any single receiver. This was acceptable for *read-only iterating built-ins*, but sort snapshots elements, calls user-controlled compare logic, then copies elements back using the union's specialization. If the live array changes kinds during the comparator, that specialization assumption is unsafe.

That is a specific, code-level account of the vulnerable optimization. **It does not reconstruct the later sandbox-escape or kernel stages.**

## Reproducing the verification process

Using your own local V8 repository checkout with the historical commit available:

~~~sh
python -m tools.v8_patch --repo /path/to/v8 --output v8-patch-evidence.json
~~~

This retrieves metadata from the local Git object database, checks the commit ID, and validates the three expected paths. It **does not execute any exploit code or attempt arbitrary memory access**.

For independent review, inspect the actual patch and its provided regression test using a Git viewer or these read-only local commands:

~~~sh
git -C /path/to/v8 show --stat e0562d87ad9c17042b581582c99237d798572e67
git -C /path/to/v8 show --format=fuller -- src/compiler/js-call-reducer.cc
~~~

For the second command, explicitly select the commit if your HEAD is not pinned to that historical revision. Avoid claiming that simply inspecting HEAD reproduces the CVE.

## Why this matters for exploit-chain analysis

BlueMoon's first stage and second stage crossed **different** boundaries. A regression test or source diff for the first stage, even if its assumptions are clear, does not show whether the separate WebAssembly sandbox weakness can be reached or whether a specific kernel build is affected.

Independent exploit success would require actual evidence from the affected binaries, not the simple presence of a CVE in a changelog.

## Primary references

- Proofpoint (September 9, 2026): https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
- Volexity (September 9, 2026): https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
- V8 upstream fix: https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
