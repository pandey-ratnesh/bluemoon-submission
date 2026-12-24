"""Offline analysis of real Sysmon Event ID 1 process creation data.

This is a broad behavioral heuristic, not an exploit, malware emulator or
proof that any BlueMoon CVE was used.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

MAX_BYTES = 20 * 1024 * 1024
BROWSERS = {"chrome.exe", "msedge.exe", "brave.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}
DOWNLOADERS = {"curl.exe", "bitsadmin.exe", "certutil.exe", "powershell.exe", "pwsh.exe"}


def basename(path: str) -> str:
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower()


def normalize(row: dict) -> dict:
    if not isinstance(row, dict):
        raise ValueError("Event must be a JSON object")
    fields = ("timestamp_utc", "image", "parent_image", "command_line",
              "process_guid", "parent_process_guid", "user")
    return {k: str(row.get(k, "")) for k in fields}


def load_events(path: str) -> list[dict]:
    file = Path(path)
    if file.stat().st_size > MAX_BYTES:
        raise ValueError("Evidence exceeds 20 MiB; split the log first")
    raw = file.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("Expected array of records")
    else:
        data = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return [normalize(row) for row in data]


def utc_timestamp(record: dict) -> datetime | None:
    raw = record["timestamp_utc"]
    try:
        d = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
    except ValueError:
        return None


def near(parent: dict, child: dict, max_seconds: int = 120) -> bool:
    a, b = utc_timestamp(parent), utc_timestamp(child)
    return a is not None and b is not None and 0 <= (b-a).total_seconds() <= max_seconds


def looks_like_download(image: str, command: str) -> bool:
    lower = command.lower()
    if basename(image) == "curl.exe":
        return "http://" in lower or "https://" in lower
    return any(s in lower for s in ("curl ", "curl.exe", "invoke-webrequest",
                                    "start-bitstransfer", "downloadfile("))


def hunt(events: list[dict]) -> list[dict]:
    alerts = []
    for row in events:
        if basename(row["parent_image"]) not in BROWSERS:
            continue
        if basename(row["image"]) not in SHELLS | DOWNLOADERS:
            continue
        reasons = ["Browser image is the parent of a command or download utility"]
        evidence = [row["process_guid"] or row["timestamp_utc"]]
        if looks_like_download(row["image"], row["command_line"]):
            reasons.append("Process command line references network retrieval")
        if row["process_guid"]:
            for child in events:
                if (child["parent_process_guid"] and
                        child["parent_process_guid"].lower() == row["process_guid"].lower() and
                        near(row, child) and basename(child["image"]) in DOWNLOADERS and
                        looks_like_download(child["image"], child["command_line"])):
                    reasons.append("Related downloader descendant found via Sysmon ProcessGuid")
                    evidence.append(child["process_guid"] or child["timestamp_utc"])
        alerts.append({
            "rule": "BLUEMOON-LIKE-BROWSER-EXECUTION",
            "classification": "heuristic_requires_review",
            "cve_exploitation_proven": False,
            "timestamp_utc": row["timestamp_utc"],
            "parent_image": row["parent_image"],
            "image": row["image"],
            "command_line": row["command_line"],
            "reasons": sorted(set(reasons)),
            "evidence_ids": evidence
        })
    return alerts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("evidence", help="JSON or NDJSON exported by collect/sysmon-process.ps1")
    ap.add_argument("--output", help="Optional report JSON")
    opts = ap.parse_args()
    try:
        events = load_events(opts.evidence)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        ap.error(str(exc))
    report = {"schema": "bluemoon-research-hunt-v1", "events_analyzed": len(events),
              "alerts": hunt(events),
              "interpretation": "Heuristic process correlation, not proof of CVE exploitation"}
    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    print(output, end="")
    if opts.output:
        Path(opts.output).write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
