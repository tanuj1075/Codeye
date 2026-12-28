"""Safe read-only software inspection engine for CODEEYE.

Never executes uploaded files, scripts, or installers.
"""
from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import UPLOADS_DIR, settings

# Magic header signatures mapped to (format_label, is_executable, expected_extensions)
MAGIC_SIGNATURES: List[Tuple[bytes, str, bool, List[str]]] = [
    (b"MZ", "Windows PE Executable (MZ)", True, [".exe", ".dll", ".sys", ".scr", ".msi"]),
    (b"\x7fELF", "Linux/Unix ELF Binary", True, [".elf", ".so", ".bin", ""]),
    (b"\xfe\xed\xfa\xce", "macOS Mach-O 32-bit", True, [".dylib", ".bundle", ".o", ""]),
    (b"\xfe\xed\xfa\xcf", "macOS Mach-O 64-bit", True, [".dylib", ".bundle", ".o", ""]),
    (b"\xcf\xfa\xed\xfe", "macOS Mach-O 64-bit (LE)", True, [".dylib", ".bundle", ".o", ""]),
    (b"\xca\xfe\xba\xbe", "Mach-O Fat Binary / Java Class", True, [".class", ".dylib", ""]),
    (b"xar!", "macOS Installer Package (XAR)", False, [".pkg", ".xar"]),
    (b"PK\x03\x04", "ZIP / Archive / JAR / APK", False, [".zip", ".jar", ".apk", ".docx", ".xlsx", ".whl"]),
    (b"\x1f\x8b", "GZIP Compressed Archive", False, [".gz", ".tgz"]),
    (b"!<arch>", "Unix Archive / DEB Package", False, [".deb", ".a", ".lib"]),
    (b"\xed\xab\xee\xdb", "RPM Package", False, [".rpm"]),
    (b"%PDF", "PDF Document", False, [".pdf"]),
    (b"<?xml", "XML / Property List", False, [".xml", ".plist", ".svg", ".config"]),
    (b"bplist", "Apple Binary Property List", False, [".plist"]),
    (b"#!", "Script with Shebang Header", True, [".sh", ".py", ".pl", ".rb", ".zsh", ".bash", ""]),
    (b"\x89PNG", "PNG Image", False, [".png"]),
    (b"\xff\xd8\xff", "JPEG Image", False, [".jpg", ".jpeg"]),
]

SUSPICIOUS_STATIC_PATTERNS: List[Tuple[str, str, str]] = [
    (r"LaunchAgents|LaunchDaemons|RunAtLoad", "persistence", "References macOS LaunchAgent/LaunchDaemon persistence keys"),
    (r"CurrentVersion\\\\Run|CurrentVersion/Run|HKEY_LOCAL_MACHINE.*Run", "persistence", "References Windows Run registry persistence path"),
    (r"schtasks|crontab|systemd|systemctl\s+enable", "persistence", "Contains scheduled task or service registration references"),
    (r"/bin/sh\s+-c|cmd\.exe\s+/c|powershell.*-enc", "process", "Contains shell execution or encoded command invocation pattern"),
    (r"KeepAlive\s*=\s*true|<key>KeepAlive</key>", "persistence", "Requests automatic process restart (KeepAlive)"),
    (r"curl\s+|wget\s+|Invoke-WebRequest|urllib\.request", "network", "Contains outbound HTTP fetch utility or library reference"),
    (r"https?://\d{1,3}(?:\.\d{1,3}){3}", "network", "Contains hardcoded IPv4 URL endpoint"),
    (r"poll_interval\s*=|beacon|heartbeat", "config", "References polling or telemetry beacon configuration"),
    (r"chmod\s+\+x|SetFileAttributes", "file_integrity", "References executable permission modification"),
]


def sanitize_filename(raw_name: str) -> str:
    """Prevent path traversal and produce a safe basename."""
    base = Path(raw_name.replace("\\", "/")).name
    base = re.sub(r"[^A-Za-z0-9._\- ]", "_", base).strip(" .")
    if not base:
        base = "unnamed_artifact"
    return base[:180]


def sanitize_rel_path(raw_path: str) -> str:
    """Normalize a relative display path safely without escaping root."""
    normalized = raw_path.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p and p not in (".", "..")]
    if not parts:
        return "unnamed_artifact"
    return "/".join(parts)[:480]


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def detect_magic(header: bytes, extension: str) -> Tuple[str, str, bool, bool]:
    """Return (header_hex, format_label, is_executable, mime_mismatch)."""
    ext = extension.lower()
    hex_sig = header[:8].hex().upper() if header else ""

    for magic, label, is_exec, valid_exts in MAGIC_SIGNATURES:
        if header.startswith(magic):
            mismatch = bool(ext and valid_exts and ext not in valid_exts)
            return hex_sig, label, is_exec, mismatch

    # Fallback text check
    try:
        if header:
            header[:256].decode("utf-8")
            if ext in (".exe", ".dll", ".bin", ".elf", ".so", ".dylib"):
                return hex_sig, "Plaintext UTF-8 (Binary Extension Mismatch)", False, True
            return hex_sig, "UTF-8 Text / Configuration", False, False
    except UnicodeDecodeError:
        pass

    return hex_sig, "Unknown Binary / Data", ext in (".exe", ".dll", ".bin", ".sys"), False


def extract_static_indicators(data: bytes) -> List[Dict[str, str]]:
    """Run safe, read-only regex pattern checks against capped printable text."""
    # Cap scanned slice for performance on student laptops
    sample = data[: min(len(data), 512 * 1024)]
    text = sample.decode("latin-1", errors="ignore")
    found: List[Dict[str, str]] = []
    seen = set()
    for pattern, category, description in SUSPICIOUS_STATIC_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m and (category, description) not in seen:
            seen.add((category, description))
            snippet = m.group(0)[:80]
            found.append({
                "category": category,
                "description": description,
                "match": snippet,
                "severity": "HIGH" if category in ("persistence", "process") else "MEDIUM",
            })
    return found


def classify_category(rel_path: str, is_executable: bool, indicators: List[Dict[str, str]]) -> str:
    lower = rel_path.lower()
    if any(k in lower for k in ("launchagents", "launchdaemons", "startup", "autorun", "systemd", ".plist", "cron")):
        return "persistence"
    if any(k in lower for k in (".conf", ".ini", ".yaml", ".yml", ".json", ".toml", ".cfg")):
        return "config"
    if any(i["category"] == "persistence" for i in indicators):
        return "persistence"
    if any(i["category"] == "network" for i in indicators):
        return "network"
    if is_executable or lower.endswith((".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".pkg")):
        return "file_integrity"
    return "file_integrity"


def inspect_uploaded_bytes(
    filename: str,
    rel_path: Optional[str],
    data: bytes,
    save_to_disk: bool = True,
    inspection_source: str = "upload",
    collection_mode: str = "IMPORTED",
    last_modified_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds maximum allowed upload size ({settings.MAX_UPLOAD_SIZE_MB} MB).")

    safe_name = sanitize_filename(filename)
    safe_rel = sanitize_rel_path(rel_path or safe_name)
    ext = Path(safe_name).suffix.lower()
    guessed_mime, _ = mimetypes.guess_type(safe_name)
    mime_type = guessed_mime or "application/octet-stream"

    sha256_hash = compute_sha256_bytes(data)
    header_sig, exe_format, is_exec, mime_mismatch = detect_magic(data[:512], ext)
    indicators = extract_static_indicators(data)
    category = classify_category(safe_rel, is_exec, indicators)

    stored_path: Optional[str] = None
    if save_to_disk:
        UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        safe_storage_name = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:10]}_{safe_name}"
        dest = (UPLOADS_DIR / safe_storage_name).resolve()
        if not str(dest).startswith(str(UPLOADS_DIR.resolve())):
            raise ValueError("Invalid storage destination detected (path traversal blocked).")
        dest.write_bytes(data)
        try:
            os.chmod(dest, 0o444)  # Mark read-only to preserve original evidence
        except OSError:
            pass
        stored_path = str(dest)

    # Honest digital signature status — CODEEYE does not fabricate OS code-sign checks
    signature_status = "VERIFICATION UNAVAILABLE"

    return {
        "filename": safe_name,
        "rel_path": safe_rel,
        "extension": ext,
        "size_bytes": len(data),
        "mime_type": mime_type,
        "mime_mismatch": mime_mismatch,
        "sha256": sha256_hash,
        "header_signature": header_sig,
        "executable_format": exe_format,
        "is_executable": is_exec,
        "signature_status": signature_status,
        "category": category,
        "static_indicators": indicators,
        "stored_path": stored_path,
        "inspection_source": inspection_source,
        "collection_mode": collection_mode,
        "last_modified_at": last_modified_at,
        "inspected_at": datetime.now(timezone.utc),
    }


def compare_file_sets(
    baseline_files: List[Dict[str, Any]],
    observed_files: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Compare baseline vs observed file records and return structured diff rows."""
    base_map = {f["rel_path"]: f for f in baseline_files}
    obs_map = {f["rel_path"]: f for f in observed_files}
    all_paths = sorted(set(base_map.keys()) | set(obs_map.keys()))

    diffs: List[Dict[str, Any]] = []
    for path in all_paths:
        b = base_map.get(path)
        o = obs_map.get(path)
        if b is None and o is not None:
            sev = "HIGH" if o.get("category") == "persistence" or o.get("is_executable") else "MEDIUM"
            diffs.append({
                "dimension": o.get("category", "file_integrity"),
                "change_type": "ADDED",
                "item_path": path,
                "item_type": o.get("executable_format", "File"),
                "baseline_value": None,
                "observed_value": f"{o.get('size_bytes', 0)} bytes · {o.get('executable_format', 'File')}",
                "baseline_hash": None,
                "observed_hash": o.get("sha256"),
                "description": f"File added in observed version ({o.get('filename')}); absent in baseline.",
                "severity": sev,
                "metadata_json": {"indicators": o.get("static_indicators", []), "mime_mismatch": o.get("mime_mismatch", False)},
            })
        elif b is not None and o is None:
            diffs.append({
                "dimension": b.get("category", "file_integrity"),
                "change_type": "REMOVED",
                "item_path": path,
                "item_type": b.get("executable_format", "File"),
                "baseline_value": f"{b.get('size_bytes', 0)} bytes · {b.get('executable_format', 'File')}",
                "observed_value": None,
                "baseline_hash": b.get("sha256"),
                "observed_hash": None,
                "description": f"File present in baseline ({b.get('filename')}) was removed in observed version.",
                "severity": "MEDIUM",
                "metadata_json": {},
            })
        elif b is not None and o is not None:
            if b.get("sha256") != o.get("sha256"):
                sev = "HIGH" if o.get("category") in ("persistence", "file_integrity") and o.get("is_executable") else "MEDIUM"
                diffs.append({
                    "dimension": o.get("category", "file_integrity"),
                    "change_type": "MODIFIED",
                    "item_path": path,
                    "item_type": o.get("executable_format", "File"),
                    "baseline_value": f"{b.get('size_bytes', 0)} bytes · {b.get('sha256', '')[:12]}...",
                    "observed_value": f"{o.get('size_bytes', 0)} bytes · {o.get('sha256', '')[:12]}...",
                    "baseline_hash": b.get("sha256"),
                    "observed_hash": o.get("sha256"),
                    "description": f"SHA-256 content hash changed ({b.get('size_bytes', 0)} -> {o.get('size_bytes', 0)} bytes).",
                    "severity": sev,
                    "metadata_json": {"indicators": o.get("static_indicators", []), "mime_mismatch": o.get("mime_mismatch", False)},
                })
            else:
                diffs.append({
                    "dimension": o.get("category", "file_integrity"),
                    "change_type": "UNCHANGED",
                    "item_path": path,
                    "item_type": o.get("executable_format", "File"),
                    "baseline_value": f"{b.get('size_bytes', 0)} bytes · Verified",
                    "observed_value": f"{o.get('size_bytes', 0)} bytes · Identical",
                    "baseline_hash": b.get("sha256"),
                    "observed_hash": o.get("sha256"),
                    "description": "File hash and metadata match baseline identically.",
                    "severity": "INFO",
                    "metadata_json": {},
                })
    return diffs
