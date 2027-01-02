#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# _disk_writers.py - WHO writes to the disks (shared module, apps/), for host-perf-audit.py --disk-writers:
#   * the bytes written per process, read from /proc/PID/io (write_bytes: what the process sent to the block layer),
#     counted between two reads, so the report is the writes of a chosen window and not since boot;
#   * grouped by process name and by guest (LXC container, VM, or host), the guest read from /proc/PID/cgroup.
# The report text itself is in host-perf-audit.py (disk_writers_report), where the translations are.
# Read only: no file is written, no process is touched. Without root, /proc/PID/io is readable only for one's own processes.

import os
import re

CGROUP_LXC_RE = re.compile(r"/lxc(?:\.payload)?[./](\d+)(?:/|$)")
CGROUP_VM_RE = re.compile(r"/qemu\.slice/(\d+)\.scope")
WRITE_RE = re.compile(r"^write_bytes: (\d+)", re.M)


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def guest_from_cgroup(text):
    """"lxc 105", "vm 430" or "host" from the text of /proc/PID/cgroup."""
    m = CGROUP_LXC_RE.search(text or "")
    if m:
        return f"lxc {m.group(1)}"
    m = CGROUP_VM_RE.search(text or "")
    if m:
        return f"vm {m.group(1)}"
    return "host"


def read_proc_writes(proc="/proc"):
    """{pid: (comm, write_bytes, guest)} for every process whose I/O counters can be read. A process that ends during the read is skipped."""
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return {}
    found = {}
    for pid in pids:
        io = _read(os.path.join(proc, pid, "io"))
        if io is None:
            continue
        m = WRITE_RE.search(io)
        if m is None:
            continue
        comm = (_read(os.path.join(proc, pid, "comm")) or "?").strip()
        guest = guest_from_cgroup(_read(os.path.join(proc, pid, "cgroup")))
        found[pid] = (comm, int(m.group(1)), guest)
    return found


def writers_delta(before, after):
    """Bytes written between two reads: [(bytes, pid, comm, guest)], the biggest first.
    A process that was not there at the first read counts from zero. A pid reused by another program (other name) also counts from zero."""
    rows = []
    for pid, (comm, written_after, guest) in after.items():
        start = before.get(pid)
        base = start[1] if start is not None and start[0] == comm else 0
        delta = written_after - base
        if delta > 0:
            rows.append((delta, pid, comm, guest))
    rows.sort(key=lambda r: (-r[0], r[1]))
    return rows


def sum_by(rows, index):
    """Bytes summed by name (index 2) or by guest (index 3), the biggest first."""
    totals = {}
    for row in rows:
        totals[row[index]] = totals.get(row[index], 0) + row[0]
    return sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))


def human_bytes(value):
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{value} B"
