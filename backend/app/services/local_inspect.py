"""Optional, user-triggered, read-only local workstation inspection.

Uses least privilege via psutil / standard library.
Never collects passwords, keystrokes, private messages, browser credentials,
private document contents, or screenshots. No hidden continuous monitoring.
"""
from __future__ import annotations

import os
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

try:
    import psutil  # type: ignore
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def inspect_local_snapshot(include_processes: bool = True, include_startup: bool = True) -> Dict[str, Any]:
    os_name = platform.system()
    result: Dict[str, Any] = {
        "platform": f"{os_name} {platform.release()}",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "collection_mode": "LIVE",
        "privacy_notice": (
            "Read-only snapshot triggered manually. Only process names, PIDs, executable paths (where permitted), "
            "and user-level startup entry filenames are inspected. No passwords, keystrokes, or document contents are read."
        ),
        "processes": [],
        "startup_entries": [],
        "status": "OK",
    }

    if include_processes:
        if not PSUTIL_AVAILABLE:
            result["processes_status"] = "UNSUPPORTED ON THIS PLATFORM (psutil not installed)"
        else:
            procs: List[Dict[str, Any]] = []
            for p in psutil.process_iter(attrs=["pid", "name", "exe", "username"]):
                try:
                    info = p.info
                    procs.append({
                        "pid": info.get("pid"),
                        "name": info.get("name") or "unknown",
                        "exe": info.get("exe") or "Restricted / Unavailable",
                    })
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                    continue
                if len(procs) >= 60:
                    break
            result["processes"] = procs
            result["processes_status"] = f"COLLECTED ({len(procs)} processes, capped at 60)"

    if include_startup:
        entries: List[Dict[str, str]] = []
        home = Path.home()
        candidate_dirs: List[Path] = []
        if os_name == "Windows":
            appdata = os.environ.get("APPDATA")
            if appdata:
                candidate_dirs.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        elif os_name == "Darwin":
            candidate_dirs.append(home / "Library" / "LaunchAgents")
        else:
            candidate_dirs.append(home / ".config" / "autostart")

        found_any_dir = False
        for d in candidate_dirs:
            if d.exists() and d.is_dir():
                found_any_dir = True
                try:
                    for item in sorted(d.iterdir()):
                        if len(entries) >= 40:
                            break
                        entries.append({
                            "name": item.name,
                            "location": str(d),
                            "type": "Directory" if item.is_dir() else "Startup Entry",
                        })
                except PermissionError:
                    result["startup_status"] = "PERMISSION DENIED"
        if not found_any_dir:
            result["startup_status"] = "UNSUPPORTED ON THIS PLATFORM or user startup folder not present"
        elif "startup_status" not in result:
            result["startup_status"] = f"COLLECTED ({len(entries)} entries)"
        result["startup_entries"] = entries

    return result
