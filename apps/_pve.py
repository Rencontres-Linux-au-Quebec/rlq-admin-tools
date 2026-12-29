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
# apps/_pve.py - shared helpers for the programs that run ON THE PROXMOX VE HOST (pve-config-sync.py, pve-watch.py):
#   * the guests (LXC containers and VMs) read from /etc/pve, their state (pct list, qm list);
#   * a shell script run INSIDE a guest: pct exec for a container, the QEMU guest agent (qm guest exec) for a VM, with data on its input;
#   * a text file read from or written into a guest (written beside, then moved: never a half-written file; the old one kept as old-cfg/FILE.bak-DATE).
# No output of its own: the programs display what these functions return.
import glob
import json
import os
import re
import shutil
import subprocess

__version__ = "1.3.20261228.231628"

PVE_DIR = os.environ.get("PVE_TOOLS_PVE_DIR", "/etc/pve")         # the variable: tests only
VM_STDIN_MAX = 960 * 1024        # bytes per "qm guest exec --pass-stdin" (the agent takes at most 1 MiB of input)
VERBOSE = False


def run(cmd, timeout=60, data=None):
    """(exit code, output) of a command, stdout and stderr together; (None, "") when the command is absent or does not finish in time.
    data: bytes or text given on its standard input (closed otherwise)."""
    if not shutil.which(cmd[0]):
        return None, ""
    if VERBOSE:
        print("+ " + " ".join(cmd), flush=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    try:
        r = subprocess.run(cmd, input=data if data is not None else None, stdin=None if data is not None else subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return None, ""


def guests():
    """{vmid: {"kind": "lxc" | "vm", "name", "conf", "template", "onboot", "agent", "ostype"}} read from /etc/pve (empty elsewhere). Snapshot sections are left out."""
    res = {}
    for kind, folder, key in (("lxc", "lxc", "hostname"), ("vm", "qemu-server", "name")):
        for path in glob.glob(os.path.join(PVE_DIR, folder, "*.conf")):
            vmid = os.path.basename(path)[:-5]
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read().split("\n[", 1)[0]
            except OSError:
                continue
            value = lambda k: (re.search(rf"^{k}:\s*(.+)$", text, re.M) or [None, ""])[1].strip()
            res[vmid] = {"kind": kind, "name": value(key) or "?", "conf": text, "template": value("template") == "1",
                         "onboot": value("onboot") == "1", "agent": bool(re.match(r"(?:enabled=)?1\b", value("agent"))), "ostype": value("ostype")}
    return res


def statuses():
    """{vmid: "running" | "stopped" | ...} from « pct list » and « qm list » (empty when Proxmox is absent)."""
    res = {}
    for cmd, col in ((["pct", "list"], 1), (["qm", "list"], 2)):
        code, out = run(cmd, timeout=60)
        if code != 0:
            continue
        for line in out.splitlines()[1:]:
            c = line.split()
            if len(c) > col and c[0].isdigit():
                res[c[0]] = c[col].lower()
    return res


def zfs_cache(proc="/proc"):
    """Bytes of the ZFS cache (ARC) that the host gives back when a program needs memory: its size above its minimum. Linux counts it as used. 0 without ZFS."""
    try:
        with open(os.path.join(proc, "spl/kstat/zfs/arcstats"), encoding="ascii", errors="replace") as f:
            v = {c[0]: int(c[2]) for c in (line.split() for line in f) if len(c) == 3 and c[0] in ("size", "c_min") and c[2].isdigit()}
        return max(0, v["size"] - v.get("c_min", 0))
    except (OSError, KeyError):
        return 0


def sort_ids(ids):
    return sorted(ids, key=lambda v: int(v) if str(v).isdigit() else 0)


def select(spec, exclude, info, state):
    """[(vmid, problem or "")] of the guests chosen by spec: "all" (every guest, templates left out) or "101,105 433"; exclude: same form.
    The problem says why a guest cannot be reached: not running, template, QEMU guest agent not enabled."""
    excluded = {v for v in re.split(r"[\s,;]+", exclude or "") if v}
    wanted = sort_ids(v for v in info if not info[v]["template"]) if (spec or "all").strip().lower() in ("all", "tous") \
        else [v for v in re.split(r"[\s,;]+", spec.strip()) if v]
    res = []
    for vmid in wanted:
        if vmid in excluded:
            continue
        g = info.get(vmid)
        if g is None:
            res.append((vmid, "no such container or VM"))
        elif g["template"]:
            res.append((vmid, "template"))
        elif state.get(vmid) != "running":
            res.append((vmid, "not running" + (f" ({state[vmid]})" if state.get(vmid) else "")))
        elif g["kind"] == "vm" and not g["agent"]:
            res.append((vmid, "QEMU guest agent not enabled (qm set ID --agent enabled=1, qemu-guest-agent in the VM, then stop and start it)"))
        elif g["kind"] == "vm" and g["ostype"].startswith("w"):
            res.append((vmid, "Windows VM (no /etc/default)"))
        else:
            res.append((vmid, ""))
    return res


def exec_in(vmid, kind, script, timeout=120, data=None):
    """(exit code, output) of a shell script run INSIDE a guest as root: pct exec for a container, qm guest exec for a VM (output decoded from
    its JSON answer). data: bytes given on the input of the script (a VM takes at most VM_STDIN_MAX). Code None: the guest did not answer."""
    script = f'export NO_COLOR=1 TERM=dumb HOME="${{HOME:-/root}}" LC_ALL=C; {script}'
    if kind == "lxc":
        return run(["pct", "exec", str(vmid), "--", "sh", "-c", script], timeout=timeout + 30, data=data)
    if data is not None and len(data) > VM_STDIN_MAX:
        return None, f"too large for the QEMU guest agent ({len(data)} bytes, {VM_STDIN_MAX} at most)"
    cmd = ["qm", "guest", "exec", str(vmid), "--timeout", str(timeout)] + (["--pass-stdin", "1"] if data is not None else []) + ["--", "sh", "-c", script]
    code, out = run(cmd, timeout=timeout + 30, data=data)
    try:
        answer = json.loads(out)
    except ValueError:
        return code if code != 0 else None, out
    text = repair_utf8((answer.get("out-data") or "") + (answer.get("err-data") or ""))
    if answer.get("exited") in (0, False):
        return None, text + "\n(still running when the agent stopped waiting)"
    return answer.get("exitcode", code), text


def repair_utf8(text):
    """qm guest exec returns the output of the VM with its UTF-8 bytes read as Latin-1 (« RÃ©cidivistes »): read them again as UTF-8.
    Text that is not in that state (plain ASCII, real Latin-1 accents) is returned unchanged."""
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def read_file(vmid, kind, path):
    """(state, text, mode): state "missing", "found" or "error" (text: the reason); mode: octal text such as "644"."""
    q = shell_quote(path)
    code, out = exec_in(vmid, kind, f"if [ -f {q} ]; then echo @@FOUND; stat -c %a {q}; echo @@TEXT; cat {q}; else echo @@MISSING; fi", 60)
    if code is None or "@@" not in out:
        return "error", (out or "no answer").strip()[-300:], ""
    if "@@MISSING" in out.split("@@TEXT", 1)[0]:
        return "missing", "", ""
    head, _sep, text = out.partition("@@TEXT\n")
    mode = head.replace("@@FOUND", "").strip().splitlines()
    return "found", text, (mode[0].strip() if mode else "")


def write_file(vmid, kind, path, text, mode="644", stamp=None):
    """Writes text to path in the guest: a temporary file in the same folder, its mode, owner root, the old file kept in the
    folder old-cfg beside it (mode 700) as NAME.bak-STAMP, with the copies NAME.bak-* left beside it by the previous versions (1.3), then moved into place (never half-written). Returns (ok, backup path or "", message)."""
    q = shell_quote(path)
    folder = shell_quote(os.path.dirname(path) or "/")
    stamp = stamp or "now"
    old_folder = os.path.join(os.path.dirname(path) or "/", "old-cfg")
    backup = os.path.join(old_folder, f"{os.path.basename(path)}.bak-{stamp}")
    old = shell_quote(old_folder)
    script = (f'set -e; mkdir -p {folder}; T=$(mktemp {q}.sync.XXXXXX); cat > "$T"; chmod {int(mode, 8):o} "$T"; chown root:root "$T" 2>/dev/null || true; '
              f'B=""; if [ -f {q} ]; then [ -d {old} ] || mkdir -m 700 {old}; cp -p {q} {shell_quote(backup)}; B={shell_quote(backup)}; '
              f'for O in {q}.bak-[0-9]*; do if [ -f "$O" ]; then mv -n "$O" {old}/; fi; done; fi; mv -f "$T" {q}; echo "@@WRITTEN $B"')
    code, out = exec_in(vmid, kind, script, 60, data=text.encode("utf-8"))
    m = re.search(r"^@@WRITTEN ?(.*)$", out or "", re.M)
    if code != 0 or not m:
        return False, "", (out or "no answer").strip()[-300:]
    return True, m.group(1).strip(), ""


def shell_quote(text):
    return "'" + str(text).replace("'", "'\\''") + "'"


SYSTEMD_DIR = os.environ.get("PVE_TOOLS_SYSTEMD_DIR", "/etc/systemd/system")      # the variable: tests only (no systemctl then)


def install_timer(unit, description, command, calendar, generator, success=""):
    """Writes UNIT.service (oneshot, low priority) and UNIT.timer (OnCalendar=calendar), then enables the timer. Returns (ok, message).
    success: exit codes, besides 0, that say "it ran and found something": systemd does not mark the service as failed for them."""
    head = f"# Generated by {generator} --install-timer - do not edit by hand.\n"
    service = (head + f"[Unit]\nDescription={description}\n\n[Service]\nType=oneshot\nExecStart={command}\nNice=10\nIOSchedulingClass=idle\n"
               + (f"# These exit codes mean: problems found, the program itself worked.\nSuccessExitStatus={success}\n" if success else ""))
    timer = (head + f"[Unit]\nDescription=Runs {unit}.service ({calendar})\n\n[Timer]\nOnCalendar={calendar}\nPersistent=true\nRandomizedDelaySec=120\n\n"
             "[Install]\nWantedBy=timers.target\n")
    try:
        os.makedirs(SYSTEMD_DIR, exist_ok=True)
        for ext, text in (("service", service), ("timer", timer)):
            with open(os.path.join(SYSTEMD_DIR, f"{unit}.{ext}"), "w", encoding="utf-8") as f:
                f.write(text)
    except OSError as problem:
        return False, str(problem)
    if "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", f"{unit}.timer"]):
            code, out = run(cmd, timeout=60)
            if code != 0:
                return False, f"{' '.join(cmd)}: {out.strip()[:200]}"
    return True, os.path.join(SYSTEMD_DIR, f"{unit}.timer")


def uninstall_timer(unit):
    if "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        run(["systemctl", "disable", "--now", f"{unit}.timer"], timeout=60)
    for ext in ("timer", "service"):
        try:
            os.remove(os.path.join(SYSTEMD_DIR, f"{unit}.{ext}"))
        except FileNotFoundError:
            pass
    if "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        run(["systemctl", "daemon-reload"], timeout=60)


def pvesh_json(path, *args, timeout=60):
    """The JSON answer of « pvesh get PATH » (None when pvesh is absent or fails)."""
    code, out = run(["pvesh", "get", path, "--output-format", "json", *args], timeout=timeout)
    if code != 0:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None
