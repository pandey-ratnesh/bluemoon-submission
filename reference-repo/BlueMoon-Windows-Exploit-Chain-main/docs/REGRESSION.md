# Stage 1 — vendor regression, not a weaponized exploit

This is how to study a **real** code-level condition connected to CVE-2026-85046, instead of simulating an imaginary memory bug.

## Original upstream regression source

- [Official V8 regression test](https://github.com/v8/v8/blob/e0562d87ad9c17042b581582c99237d798572e67/test/mjsunit/regress/regress-crbug-542403045.js)
- [Actual V8 fix](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67)

The upstream test uses V8-specific native syntax to exercise optimized Array.prototype.sort with mixed array elements representations. It checks an invariant: **an array that claims to contain only small integers must not contain a heap object**.

This repo **links to** the authentic upstream test rather than copying and rebranding the V8 team's work.

## Test approach

1. Read the original V8 regression and compiler changes at the pinned commit.
2. In a disposable, offline research VM, use a checked-out official V8 source tree, a debug build of d8 and the V8 mjsunit test runner.
3. Run the official regression against a build that contains the fix, capturing exact compiler revision and test results.
4. If testing historical source, record the precise revision; *test availability and failure* can vary when applying a newer test to an older tree.
5. Report the difference as an **invariant/regression observation**, not as evidence of renderer RCE, V8 sandbox escape or Windows kernel escalation.

Consult the [V8 project documentation](https://v8.dev/docs) for build and test instructions matching the checkout's revision; do not assume current build commands are valid for every old release.

## What would count as a credible result?

An independently reproducible result should supply:

- V8 commit hash, compiler/build configuration, and platform
- An unmodified official regression test reference
- Sanitizer or debugger observations, if the failure is visible
- Before/after behavior with exact source revisions
- A statement of what **has not** been reproduced (WebAssembly escape, kernel LPE and process injection)

A silent process exit, test failure or crashed renderer is not, on its own, proof of full exploitability.
