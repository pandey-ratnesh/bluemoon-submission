"""Read-only provenance verification for the actual V8 upstream fixing commit.

Run against your own local git checkout of v8/v8. Does not download, build,
execute or exploit any vulnerable browser.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

FIX_COMMIT = "e0562d87ad9c17042b581582c99237d798572e67"
EXPECTED_FILES = {
    "src/compiler/js-call-reducer.cc",
    "src/maglev/maglev-graph-builder.cc",
    "test/mjsunit/regress/regress-crbug-542403045.js",
}
SOURCE = "https://github.com/v8/v8/commit/" + FIX_COMMIT


def git_show(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True,
        timeout=15, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or "Git command failed")
    return completed.stdout.strip()


def inspect_patch(repo: str | Path) -> dict:
    checkout = Path(repo).resolve()
    if not checkout.is_dir():
        raise ValueError("A local V8 directory is required")
    observed = git_show(checkout, "rev-parse", "--verify", FIX_COMMIT + "^{commit}")
    files = [x for x in git_show(checkout, "diff-tree", "--no-commit-id",
                                 "--name-only", "-r", FIX_COMMIT).splitlines() if x]
    meta = git_show(checkout, "show", "-s",
                    "--format=%H%n%s%n%aI%n%cI", FIX_COMMIT).splitlines()
    return {
        "upstream_commit": observed,
        "subject": meta[1],
        "authored": meta[2],
        "committed": meta[3],
        "files_changed": files,
        "expected_source_and_regression_files_present": EXPECTED_FILES.issubset(files),
        "source": SOURCE,
        "research_only": True,
        "full_exploit_reproduction": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="Path to a local v8/v8 git checkout")
    parser.add_argument("--output", help="Write JSON to this path")
    args = parser.parse_args()
    try:
        result = inspect_patch(args.repo)
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Patch provenance verification failed: {exc}\n")
    body = json.dumps(result, indent=2) + "\n"
    print(body, end="")
    if args.output:
        Path(args.output).write_text(body, encoding="utf-8")
    return 0 if result["expected_source_and_regression_files_present"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
