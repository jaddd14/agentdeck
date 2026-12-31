"""Live system telemetry, processes, listening ports, systemd units, and journald logs."""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,128}$")


def _run_safe(argv: list[str], *, timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _read_meminfo() -> dict[str, int]:
    info: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            parts = line.split(":")
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            val_parts = parts[1].strip().split()
            if val_parts and val_parts[0].isdigit():
                # Values in /proc/meminfo are in KiB
                info[key] = int(val_parts[0]) * 1024
    except OSError:
        pass
    return info


def _read_uptime_seconds() -> float | None:
    try:
        raw = Path("/proc/uptime").read_text(encoding="utf-8").strip().split()
        if raw:
            return float(raw[0])
    except (OSError, ValueError):
        pass
    return None


def get_system_overview(
    *,
    session_user: str | None = None,
    session_uid: int | None = None,
) -> dict[str, Any]:
    """Return host, CPU, memory, swap, disk, load average, and uptime metrics."""
    mem = _read_meminfo()
    mem_total = mem.get("MemTotal", 0)
    mem_avail = mem.get("MemAvailable", mem.get("MemFree", 0))
    mem_used = max(0, mem_total - mem_avail)
    swap_total = mem.get("SwapTotal", 0)
    swap_free = mem.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)

    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0

    disk = shutil.disk_usage("/")
    uname = platform.uname()
    display_user = session_user or os.environ.get("USER") or str(os.getuid())
    display_uid = session_uid if session_uid is not None else os.getuid()

    return {
        "hostname": socket.gethostname(),
        "os": f"{uname.system} {uname.release}",
        "arch": uname.machine,
        "python": platform.python_version(),
        "user": display_user,
        "uid": display_uid,
        "daemon_uid": os.getuid(),
        "cpu_count": os.cpu_count() or 1,
        "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "uptime_seconds": _read_uptime_seconds(),
        "memory": {
            "total_bytes": mem_total,
            "used_bytes": mem_used,
            "available_bytes": mem_avail,
            "used_percent": round((mem_used / mem_total) * 100, 1) if mem_total else 0.0,
        },
        "swap": {
            "total_bytes": swap_total,
            "used_bytes": swap_used,
            "used_percent": round((swap_used / swap_total) * 100, 1) if swap_total else 0.0,
        },
        "disk_root": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "used_percent": round((disk.used / disk.total) * 100, 1) if disk.total else 0.0,
        },
    }


def list_processes(limit: int = 50) -> dict[str, Any]:
    """List top processes sorted by CPU usage."""
    cap = max(1, min(limit, 200))
    rc, out, err = _run_safe(
        ["ps", "-eo", "pid,user,pcpu,pmem,stat,etime,comm,args", "--sort=-pcpu"]
    )
    if rc != 0:
        return {"available": False, "error": err.strip() or "ps unavailable", "processes": []}

    rows: list[dict[str, Any]] = []
    for line in out.splitlines()[1 : cap + 1]:
        parts = line.strip().split(None, 7)
        if len(parts) < 7:
            continue
        rows.append(
            {
                "pid": parts[0],
                "user": parts[1],
                "cpu": parts[2],
                "mem": parts[3],
                "stat": parts[4],
                "etime": parts[5],
                "comm": parts[6],
                "args": parts[7] if len(parts) > 7 else parts[6],
            }
        )
    return {"available": True, "count": len(rows), "processes": rows}


def list_listening_ports() -> dict[str, Any]:
    """List listening TCP/UDP sockets using ss."""
    if not shutil.which("ss"):
        return {"available": False, "error": "ss not installed", "ports": []}
    rc, out, err = _run_safe(["ss", "-tulnp"])
    if rc != 0:
        rc, out, err = _run_safe(["ss", "-tuln"])
    if rc != 0:
        return {"available": False, "error": err.strip() or "ss failed", "ports": []}

    ports: list[dict[str, Any]] = []
    for line in out.splitlines()[1:]:
        parts = line.split(None, 6)
        if len(parts) < 5:
            continue
        ports.append(
            {
                "proto": parts[0],
                "state": parts[1],
                "local": parts[4],
                "peer": parts[5] if len(parts) > 5 else "",
                "process": parts[6] if len(parts) > 6 else "",
            }
        )
    return {"available": True, "count": len(ports), "ports": ports}


def list_systemd_services(filter_text: str = "", limit: int = 100) -> dict[str, Any]:
    """List systemd services if systemd is available."""
    if not shutil.which("systemctl"):
        return {"available": False, "error": "systemctl not installed", "services": []}
    rc, out, err = _run_safe(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
        ]
    )
    if rc != 0:
        return {
            "available": False,
            "error": err.strip() or "systemd not active in this environment",
            "services": [],
        }

    needle = filter_text.strip().lower()
    cap = max(1, min(limit, 300))
    services: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        unit = parts[0]
        if needle and needle not in unit.lower() and needle not in (parts[4].lower() if len(parts) > 4 else ""):
            continue
        services.append(
            {
                "unit": unit,
                "load": parts[1],
                "active": parts[2],
                "sub": parts[3],
                "description": parts[4] if len(parts) > 4 else "",
            }
        )
        if len(services) >= cap:
            break
    return {"available": True, "count": len(services), "services": services}


def read_journal(unit: str = "", lines: int = 100) -> dict[str, Any]:
    """Read recent journald logs, optionally filtered by a validated systemd unit name."""
    if not shutil.which("journalctl"):
        return {"available": False, "error": "journalctl not installed", "content": ""}
    cap = max(10, min(lines, 500))
    argv = ["journalctl", "-n", str(cap), "--no-pager", "-o", "short-iso"]
    unit_clean = unit.strip()
    if unit_clean:
        if not UNIT_NAME_RE.match(unit_clean):
            return {"available": False, "error": "Invalid systemd unit name", "content": ""}
        argv.extend(["-u", unit_clean])

    rc, out, err = _run_safe(argv, timeout=6.0)
    if rc != 0:
        return {
            "available": False,
            "error": err.strip() or "journalctl unavailable",
            "content": "",
        }
    return {"available": True, "unit": unit_clean or None, "lines": cap, "content": out}
