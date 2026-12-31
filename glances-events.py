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
# glances-events.py - HISTORY OF THE EVENTS OF GLANCES (processor, disk waits, memory, swap, load) kept on disk, and its report.
#   * Glances keeps its events in the memory of ONE session, ten at most: they are lost when it is closed, and its server (glances -s, the service of
#     Debian) measures only while a client asks. So nothing can be asked in the morning about the night.
#   * --record (the service of --install-service) leaves one Glances without a screen open and writes each event to /var/lib/glances-events. The thresholds
#     are those of the configuration of Glances (glances.conf): the same events as on its screen.
#   * Without an option: report of the last day: totals per type, busiest hours, main processes, then the events. collect-daily-to-send.sh takes it every day.
#   * On a Proxmox host, each event also has the containers and VMs that were the most active meanwhile (kvm alone does not say which VM), and the busiest
#     disk. Every hour: how long the tasks waited for the disks, the processor and the memory (PSI of the kernel): what limits the server, all day long.
#   * On a terminal, colors say where to look: red first, yellow to watch, gray for the minor events (short, and low maximum), whatever Glances calls CRITICAL.
#   * The periods without a recording are always given: "no event" is never said of a period that was not measured.
# Configuration (common rule): /etc/default/glances-events.conf THEN ~/.glances-events.conf (the last one wins; keys DAYS, INTERVAL, KEEP_DAYS, LANGUAGE,
# THEME, VERBOSE); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   glances-events.py --install-service    record from now on, and at each start of the server (root)
#   glances-events.py                      report of the last day
#   glances-events.py --days 7             report of the last 7 days
#   glances-events.py --json               the same data for another program
#   --keep-days, --lang, --verbose, --report-err, --version, --changelog
import argparse
import ast
import glob
import importlib.util
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

__version__ = "1.4.20261230.220434"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("GLANCES_EVENTS_STATE_DIR", "/var/lib/glances-events")           # the variables: tests only
SYSTEMD_DIR = os.environ.get("GLANCES_EVENTS_SYSTEMD_DIR", "/etc/systemd/system")
UNIT = "glances-events.service"
PLUGINS = "alert,core,cpu,fs,load,mem,memswap,processcount,processlist"                     # only what makes events and names their processes
SHORTEST = 6               # seconds: Glances drops a shorter event
SETTLE = 30                # seconds after its end before an event is written: Glances opens it again when the same trouble comes back at once
HEARTBEAT = 60             # seconds between two writes of current.json
STALE = 240                # seconds: older, the recording is stopped
MAX_LISTED = 100
PVE_DIR = os.environ.get("PVE_TOOLS_PVE_DIR", "/etc/pve")
KINDS = ("io", "cpu", "memory")                                                           # the resources of the PSI of the kernel
LIMITS = {"io": (5.0, 15.0), "cpu": (10.0, 25.0), "memory": (2.0, 10.0)}          # % of the time: to watch, too much (same values as host-perf-audit.py)
# what deserves a look in the report: (to watch, too much). WARNING and CRITICAL of Glances are not enough: with 48 processors, CRITICAL starts at 2.1 % of disk waits
LONG = (600, 1800)                                                                        # seconds: duration of one event
BUSY = (70.0, 90.0)                                                                       # % of the time: a disk
SHARE = (10.0, 30.0)                                                                      # % of the recorded time: total of a type
HIGH = {"CPU_IOWAIT": (10.0, 20.0), "CPU": (80.0, 95.0), "MEMSWAP": (50.0, 80.0), "MEM": (80.0, 90.0)}          # % (maximum of an event); another type: not judged
LEVEL_CODES = ("", "1;33", "1;31")                                                        # nothing special, to watch, too much
VERBOSE = False


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "GLANCES_EVENTS_LANG", ())
    except Exception:
        return None


I18N = _start()
if I18N:
    print, input = I18N.print, I18N.input          # noqa: A001 - every displayed text goes through the translator


def _load_color():
    """Common option --color (apps/_color.py): when the colors are written; None when the module is missing (script copied alone)."""
    try:
        spec = importlib.util.spec_from_file_location("_color", os.path.join(SCRIPT_DIR, "apps", "_color.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


COLOR_MODULE = _load_color()


def colors_wanted(stream=None):
    """--color, NO_COLOR, COLOR of the configuration, then the terminal (rules in apps/_color.py)."""
    stream = stream or sys.stdout
    if COLOR_MODULE is not None:
        return COLOR_MODULE.enabled("glances-events", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def load_module(name):
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SYSPERF = load_module("_sysperf")
REQUIS = load_module("_requis")


def install_command(package):
    """Command of this distribution that installs a package (apps/_requis.py), or its name when it is not known."""
    return (REQUIS.commande(package) if REQUIS else "") or package


TR = I18N.tr if I18N else (lambda text: text)
SCHEMA_CONFIG = {"DAYS": ("days", int), "INTERVAL": ("interval", int), "KEEP_DAYS": ("keep_days", int), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


def level(value, limits):
    """0: nothing special, 1: to watch, 2: too much."""
    return 0 if limits is None else (value >= limits[0]) + (value >= limits[1])


def marked(text, rank, otherwise=""):
    """The text in the color of its level; the padding stays in the text, so that the columns do not move."""
    code = LEVEL_CODES[rank] or otherwise
    return color(code, text) if code else str(text)


def high_limits(kind):
    """Limits of the maximum of a type: CPU_IOWAIT before CPU, MEMSWAP before MEM. None: a type whose unit is not a percentage (LOAD)."""
    return next((v for k, v in HIGH.items() if kind == k or (kind.startswith(k + "_") and k != "CPU_IOWAIT")), None)


def event_levels(e):
    """(level of the event, of its duration, of its maximum). A long event of WARNING is to watch, never too much: only CRITICAL or its maximum can say so."""
    duration, high = level(e["end"] - e["begin"], LONG), level(e["max"], high_limits(e["type"]))
    if e["state"] != "CRITICAL":
        duration = min(duration, 1)
    return max(duration, high), duration, high


def clean(text, width=60):
    """One line without control characters: the name of a process is chosen by its owner, a guest included."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(text)).strip()[:width]


def out(text=""):
    sys.stdout.write(text + "\n")


# ---------------------------------------------------------------------------------------------------------------- what Glances says
def parse_line(line):
    """The events of a line of « glances --stdout-json alert »: alert: b'[...]' (Glances 4 prints the bytes as Python shows them) or alert: [...].
    None: another line."""
    if not line.startswith("alert: "):
        return None
    text = line[7:].strip()
    try:
        if text[:2] in ("b'", 'b"'):
            text = ast.literal_eval(text).decode("utf-8", "replace")
        data = json.loads(text)
    except (ValueError, SyntaxError):
        return None
    return [e for e in (event_of(x) for x in data) if e] if isinstance(data, list) else None


def kept(raw):
    """An event of the files of this program: event_of() and what the machine did meanwhile."""
    e = event_of(raw)
    if e:
        guests = [g for g in raw.get("guests") or [] if isinstance(g, dict) and {"id", "name", "kind", "value", "unit"} <= set(g) and isinstance(g["value"], (int, float))]
        e.update({k: v for k, v in (("guests", guests), ("disk", raw.get("disk")), ("disk_busy", raw.get("disk_busy")), ("waited", raw.get("waited"))) if v not in (None, [])})
    return e


def event_of(raw):
    """An event of Glances reduced to what is kept; None when a field is missing or is not a number. end: 0 while it lasts."""
    try:
        return {"type": clean(raw["type"], 40), "state": clean(raw["state"], 12), "begin": int(raw["begin"]), "end": max(0, int(raw.get("end") or 0)),
                "min": round(float(raw["min"]), 1), "avg": round(float(raw["avg"]), 1), "max": round(float(raw["max"]), 1),
                "top": [clean(p) for p in (raw.get("top") or [])[:3]]}
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError):
        return None


# ---------------------------------------------------------------------------------------------------------------- the files
def write_atomic(path, data):
    temporary = path + ".new"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(temporary, path)


def read_current():
    """current.json, written every minute by the recording: {} when absent or unreadable."""
    try:
        with open(os.path.join(STATE_DIR, "current.json"), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) and isinstance(data.get("time"), (int, float)) else {}
    except (OSError, ValueError):
        return {}


def month_files():
    try:
        return sorted(n for n in os.listdir(STATE_DIR) if re.fullmatch(r"events-\d{4}-\d\d\.jsonl", n))
    except OSError:
        return []


def read_records(since):
    """(events, starts, hours) written since then. A line cut by a power failure is skipped; an event written twice (opened again) counts once, the last one."""
    events, starts, hours = {}, [], []
    first = time.strftime("events-%Y-%m.jsonl", time.localtime(since))
    for name in month_files():
        if name < first:
            continue
        with open(os.path.join(STATE_DIR, name), encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    if r["kind"] == "start":
                        starts.append((float(r["after"]) if r.get("after") else None, float(r["time"])))
                    elif r["kind"] == "event" and r["end"] > since:
                        events[(r["type"], r["begin"])] = r
                    elif r["kind"] == "hour" and r["begin"] + 3600 > since and r["seconds"] > 0 and isinstance(r["waited"], dict) and isinstance(r["disks"], dict):
                        hours.append(r)
                except (ValueError, KeyError, TypeError):
                    continue
    return list(events.values()), starts, hours


def purge(keep_days, now):
    """Removes the months that ended more than KEEP_DAYS ago (last write of the file)."""
    for name in month_files():
        path = os.path.join(STATE_DIR, name)
        try:
            if now - os.path.getmtime(path) > keep_days * 86400:
                os.unlink(path)
        except OSError:
            pass


# ---------------------------------------------------------------------------------------------------------------- what the machine does meanwhile
def guest_names():
    """{number: (LXC or VM, name)} from /etc/pve; {} elsewhere."""
    res = {}
    for kind, folder, key in (("LXC", "lxc", "hostname"), ("VM", "qemu-server", "name")):
        for path in glob.glob(os.path.join(PVE_DIR, folder, "*.conf")):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    m = re.search(rf"^{key}:\s*(\S+)", f.read().split("\n[", 1)[0], re.M)
            except OSError:
                continue
            res[os.path.basename(path)[:-5]] = (kind, clean(m.group(1), 40) if m else "?")
    return res


def guest_counters():
    """{number: {"cpu": seconds, "memory": bytes, "io": bytes}} of the running guests (cgroup v2). Disks: the counters of the ZFS datasets of the guest,
    which its cgroup does not see, and those of the cgroup for the other storages."""
    root, res = SYSPERF._p("/sys/fs/cgroup"), {}
    def read(path):
        try:
            with open(path, encoding="ascii", errors="replace") as f:
                return f.read()
        except OSError:
            return ""
    for path in glob.glob(os.path.join(root, "lxc", "*")) + glob.glob(os.path.join(root, "qemu.slice", "*.scope")):
        number = re.sub(r"\.scope$", "", os.path.basename(path))
        if number.isdigit():
            cpu, memory = re.search(r"usage_usec (\d+)", read(path + "/cpu.stat")), read(path + "/memory.current").strip()
            res[number] = {"cpu": int(cpu.group(1)) / 1e6 if cpu else 0, "memory": int(memory) if memory.isdigit() else 0,
                           "io": sum(int(v) for v in re.findall(r"\b[rw]bytes=(\d+)", read(path + "/io.stat")))}
    if res:
        for path in glob.glob(SYSPERF._p("/proc/spl/kstat/zfs/*/objset-0x*")):
            text = read(path)
            m = re.search(r"^dataset_name\s+\d+\s+\S*?(?:vm|subvol|base)-(\d+)-disk", text, re.M)
            if m and m.group(1) in res:
                res[m.group(1)]["io"] += sum(int(v) for v in re.findall(r"^(?:nread|nwritten)\s+\d+\s+(\d+)", text, re.M))
    return res


class Machine:
    """The machine between two measures of Glances: guests, disks, waiting time. Small files of /proc and /sys only."""
    def __init__(self):
        self.last = self.guests = None
        self.names, self.asked = {}, 0.0

    def measure(self):
        """{"seconds", "psi": {io, cpu, memory: %}, "disks": {name: % busy}, "guests": {number: {cpu: cores, memory: bytes, io: bytes per second}}} since the last
        call; None the first time, or after a pause (clock, suspended machine)."""
        if SYSPERF is None:
            return None
        now, guests = SYSPERF.snapshot(cgroup=False, net=False, arc=False), guest_counters()
        last, before, self.last, self.guests = self.last, self.guests, now, guests
        if last is None or not 0.5 <= now["t"] - last["t"] <= STALE:
            return None
        rates = SYSPERF.rates(last, now)
        active = {}
        for number, c in guests.items():
            b = before.get(number)
            if b:
                active[number] = {"cpu": max(0.0, c["cpu"] - b["cpu"]) / rates["dt"], "io": max(0, c["io"] - b["io"]) / rates["dt"], "memory": c["memory"]}
        # zdN, dm-N and mdN are made of the real disks: counted once
        return {"seconds": rates["dt"], "psi": {k: v.get("some", 0.0) for k, v in rates["psi"].items()}, "guests": active,
                "disks": {d: v["util"] for d, v in rates["disks"].items() if not re.match(r"(zd|dm-|md)\d", d)}}

    def name(self, number):
        if number not in self.names and time.time() - self.asked > 60:
            self.names, self.asked = guest_names(), time.time()
        return self.names.get(number, ("?", "?"))


class Meanwhile:
    """What the machine did during one event."""
    def __init__(self):
        self.seconds, self.wait, self.disks, self.guests = 0.0, 0.0, {}, {}

    def add(self, m, resource):
        self.seconds += m["seconds"]
        self.wait += m["psi"].get(resource, 0.0) * m["seconds"]
        for d, v in m["disks"].items():
            self.disks[d] = self.disks.get(d, 0.0) + v * m["seconds"]
        for g, v in m["guests"].items():
            self.guests[g] = self.guests.get(g, 0.0) + v[resource] * m["seconds"]

    def result(self, resource, machine):
        """Fields of the event. Guests: two at most, when they count: 1 MB/s, a tenth of a processor, 1 GB."""
        if self.seconds <= 0:
            return {}
        scale, unit, least = {"io": (1e6, "MB/s", 1.0), "cpu": (1.0, "cores", 0.1), "memory": (1e9, "GB", 1.0)}[resource]
        ranked = sorted(((v / self.seconds / scale, g) for g, v in self.guests.items()), reverse=True)[:2]
        res = {"guests": [dict(zip(("kind", "name"), machine.name(g)), id=g, value=round(v, 1), unit=unit) for v, g in ranked if v >= least], "waited": round(self.wait / self.seconds, 1)}
        if resource == "io" and self.disks:
            disk = max(self.disks, key=lambda d: self.disks[d])
            res.update(disk=disk, disk_busy=round(self.disks[disk] / self.seconds, 1))
        return res


def resource_of(kind):
    """io, cpu or memory: the resource that an event of Glances is about."""
    return "io" if kind.startswith(("CPU_IOWAIT", "FS", "DISKIO")) else "memory" if kind.startswith("MEM") else "cpu"


class Recorder:
    """Follows the list that Glances shows, and writes each event once it is over. The list holds ten events: a long one can leave it while it lasts."""
    def __init__(self, now):
        self.started, self.open, self.done, self.machine, self.meanwhile, self.hour = now, {}, {}, Machine(), {}, None
        previous = read_current()
        for e in previous.get("open") or []:                  # power failure or kill: what was going on is not lost
            if isinstance(e, dict) and kept(e):
                self.write(dict(kept(e), end=int(e.get("end") or previous["time"]), cut=True), now)
        if isinstance(previous.get("hour"), dict):
            self.append(dict(previous["hour"], kind="hour"), now)
        self.append({"kind": "start", "time": int(now), "after": int(previous["time"]) if previous else None}, now)
        self.save(now)

    @staticmethod
    def append(record, now):
        with open(os.path.join(STATE_DIR, time.strftime("events-%Y-%m.jsonl", time.localtime(now))), "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def complete(self, event):
        m = self.meanwhile.get((event["type"], event["begin"]))
        return dict(event, **m.result(resource_of(event["type"]), self.machine)) if m else dict(event)

    def write(self, event, now):
        if event["end"] - event["begin"] >= SHORTEST:
            self.append(dict(kind="event", **self.complete(event)), now)

    def save(self, now):
        write_atomic(os.path.join(STATE_DIR, "current.json"), {"time": int(now), "started": int(self.started), "open": [self.complete(e) for e in self.open.values()],
                                                               "hour": self.hour_record()})

    def hour_record(self):
        """Waiting time and disks of the hour that goes on: means in %; None without a measure."""
        h = self.hour
        if not h or h["seconds"] < 1:
            return None
        return {"begin": h["begin"], "seconds": round(h["seconds"]), "waited": {k: round(v / h["seconds"], 2) for k, v in h["psi"].items()},
                "disks": {d: round(v / h["seconds"], 1) for d, v in h["disks"].items()}}

    def close_hour(self, now):
        record = self.hour_record()
        if record:
            self.append(dict(record, kind="hour"), now)
        self.hour = None

    def measure(self, events, now):
        """Adds what the machine did since the last measure to the hour, and to the events that go on."""
        m = self.machine.measure()
        if m is None:
            return
        begin = int(now) - int(now) % 3600
        if self.hour and self.hour["begin"] != begin:
            self.close_hour(now)
        self.hour = self.hour or {"begin": begin, "seconds": 0.0, "psi": {}, "disks": {}}
        self.hour["seconds"] += m["seconds"]
        for part, values in (("psi", m["psi"]), ("disks", m["disks"])):
            for k, v in values.items():
                self.hour[part][k] = self.hour[part].get(k, 0.0) + v * m["seconds"]
        for e in events:
            if not e["end"]:
                self.meanwhile.setdefault((e["type"], e["begin"]), Meanwhile()).add(m, resource_of(e["type"]))

    def update(self, events, now):
        seen = set()
        for e in events:
            key = (e["type"], e["begin"])
            seen.add(key)
            if self.done.get(key) == e["end"] and e["end"]:
                continue
            if e["end"] and now - e["end"] >= SETTLE:
                self.write(e, now)
                self.done[key] = e["end"]
                self.open.pop(key, None)
            else:
                self.open[key] = dict(e, seen=int(now))
        for key in [k for k in self.open if k not in seen]:
            e = self.open.pop(key)
            last = e.pop("seen")
            self.write(e if e["end"] else dict(e, end=last, cut=True), now)
        self.done = {k: v for k, v in self.done.items() if k in seen}
        self.meanwhile = {k: v for k, v in self.meanwhile.items() if k in seen}

    def finish(self, now):
        for e in self.open.values():
            e.pop("seen", None)
            self.write(e if e["end"] else dict(e, end=int(now), cut=True), now)
        self.open = {}
        self.close_hour(now)
        self.save(now)


def record(args):
    program = shutil.which("glances")
    if not program:
        eprint("ERROR: glances is not installed: " + install_command("glances"))
        return 2
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    command = [program, "--stdout-json", "alert", "-t", str(args.interval), "--disable-check-update", "--disable-plugin", "all", "--enable-plugin", PLUGINS]
    if VERBOSE:
        eprint("+ " + " ".join(command))
    def stop(*_unused):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    recorder, lines = Recorder(time.time()), queue.Queue()
    purge(args.keep_days, time.time())
    # its own log goes to the folder of this program (glances/glances.log, 1 MB, 3 kept)
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, errors="replace", env=dict(os.environ, XDG_CACHE_HOME=STATE_DIR))
    def read():
        for line in child.stdout:
            lines.put(line)
        lines.put(None)
    threading.Thread(target=read, daemon=True).start()
    if SYSPERF is None:
        eprint(TR("WARNING: apps/_sysperf.py is missing: events without their guests, and no waiting time"))
    print(TR("Recording of the events of Glances every {n} seconds in {folder}").format(n=args.interval, folder=STATE_DIR), flush=True)
    saved, day, silence = time.time(), time.localtime().tm_yday, max(120, 10 * args.interval)
    try:
        while True:
            try:
                line = lines.get(timeout=silence)
            except queue.Empty:
                eprint(TR("ERROR: Glances gave nothing for {n} seconds").format(n=silence))
                return 1
            if line is None:
                eprint(TR("ERROR: Glances stopped (code {code}); its log: {path}").format(code=child.wait(), path=os.path.join(STATE_DIR, "glances", "glances.log")))
                return 1
            events, now, before = parse_line(line), time.time(), set(recorder.open)
            if events is None:
                continue
            recorder.measure(events, now)
            recorder.update(events, now)
            if now - saved >= HEARTBEAT or set(recorder.open) != before:
                recorder.save(now)
                saved = now
            if time.localtime(now).tm_yday != day:
                day = time.localtime(now).tm_yday
                purge(args.keep_days, now)
    finally:
        recorder.finish(time.time())
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()


# ---------------------------------------------------------------------------------------------------------------- the report
def merged(events):
    """An event that left the list while it lasted comes back as a new one: the two parts are one event."""
    res, last = [], {}
    for e in sorted(events, key=lambda x: x["begin"]):
        p = last.get(e["type"])
        if p and p.get("cut") and e["begin"] - p["end"] <= SETTLE:
            a, b = max(1, p["end"] - p["begin"]), max(1, e["end"] - e["begin"])
            if b > a:
                p.update({k: e[k] for k in ("guests", "disk", "disk_busy", "waited") if k in e})
            p.update(avg=round((p["avg"] * a + e["avg"] * b) / (a + b), 1), min=min(p["min"], e["min"]), max=max(p["max"], e["max"]), end=max(p["end"], e["end"]),
                     cut=e.get("cut", False), ongoing=e.get("ongoing", False), top=e["top"] or p["top"], state="CRITICAL" if "CRITICAL" in (p["state"], e["state"]) else e["state"])
            continue
        e = dict(e)
        res.append(e)
        last[e["type"]] = e
    return res


def gaps_of(starts, current, since, now):
    """Periods [(begin, end)] of the report that were not recorded."""
    gaps = [(a if a else since, b) for a, b in starts if a is None or b - a > STALE]
    if not current:
        return [(since, now)]
    if now - current["time"] > STALE:
        gaps.append((current["time"], now))
    if not starts and current.get("started", 0) > since:
        gaps.append((since, current["started"]))
    return sorted((max(a, since), min(b, now)) for a, b in gaps if min(b, now) > max(a, since))


def gather(days, now):
    since = now - days * 86400
    current = read_current()
    events, starts, hours = read_records(since)
    if isinstance(current.get("hour"), dict):
        hours.append(current["hour"])
    known = {(e["type"], e["begin"]) for e in events}
    running = bool(current) and now - current["time"] <= STALE
    for raw in current.get("open") or []:
        e = kept(raw) if isinstance(raw, dict) else None
        if e and (e["type"], e["begin"]) not in known:
            events.append(dict(e, end=e["end"] or int(now if running else current["time"]), ongoing=running and not e["end"]))
    gaps = gaps_of(starts, current, since, now)
    missing = sum(b - a for a, b in gaps)
    return {"host": socket.gethostname().split(".")[0], "since": int(since), "until": int(now), "running": running, "installed": os.path.exists(os.path.join(SYSTEMD_DIR, UNIT)),
            "recorded_percent": max(0.0, round(100 * (1 - missing / (now - since)), 1)), "gaps": [[int(a), int(b)] for a, b in gaps], "processors": os.cpu_count() or 1,
            "events": [e for e in merged(events) if e["end"] > since], "hours": hours_of(hours)}


def hours_of(records):
    """One record per hour (two when the service was started again meanwhile: weighted mean), oldest first."""
    res = {}
    for r in records:
        h = res.setdefault(r["begin"], {"begin": r["begin"], "seconds": 0, "waited": {}, "disks": {}})
        total = h["seconds"] + r["seconds"]
        for part in ("waited", "disks"):
            h[part] = {k: round((h[part].get(k, 0) * h["seconds"] + r[part].get(k, 0) * r["seconds"]) / total, 2) for k in set(h[part]) | set(r[part])}
        h["seconds"] = total
    return [res[k] for k in sorted(res)]


def bottleneck(hours):
    """[(resource, mean %, worst hour %, its beginning)] and, for the disks, [(disk, mean %, worst %, its beginning)]: the largest first. An hour of less than 5 minutes
    says too little to be the worst one."""
    total = sum(h["seconds"] for h in hours)
    def table(part, names):
        rows = []
        for n in names:
            worst = max((h for h in hours if h["seconds"] >= 300), key=lambda h: h[part].get(n, 0), default=hours[-1])
            rows.append((n, sum(h[part].get(n, 0) * h["seconds"] for h in hours) / total, worst[part].get(n, 0), worst["begin"]))
        return sorted(rows, key=lambda x: -x[1])
    return table("waited", [k for k in KINDS if any(k in h["waited"] for h in hours)]), table("disks", sorted({d for h in hours for d in h["disks"]}))


def summary(events, since):
    """Per type: figures of the period, longest total first."""
    res = {}
    for e in events:
        r = res.setdefault(e["type"], {"type": e["type"], "critical": 0, "n": 0, "total": 0, "longest": 0, "max": 0.0, "sum": 0.0, "top": {}, "hours": {}, "guests": {}})
        begin = max(e["begin"], since)
        length = max(1, e["end"] - begin)
        r["n"] += 1
        r["critical"] += e["state"] == "CRITICAL"
        r["total"] += length
        r["longest"] = max(r["longest"], length)
        r["max"] = max(r["max"], e["max"])
        r["sum"] += e["avg"] * length
        for p in dict.fromkeys(re.sub(r"[-_/:]\d+(:\d+)?$", "", p) or p for p in e["top"]):  # zvol_tq-0 and zvol_tq-3 are the same worker
            r["top"][p] = r["top"].get(p, 0) + length
        for g in e.get("guests", [])[:1]:
            name = f"{g['kind']} {g['id']} {g['name']}"
            r["guests"][name] = r["guests"].get(name, 0) + length
        at = begin
        while at < e["end"]:
            step = min(e["end"], at - at % 3600 + 3600)
            hour = time.localtime(at).tm_hour
            r["hours"][hour] = r["hours"].get(hour, 0) + step - at
            at = step
    return sorted(res.values(), key=lambda r: -r["total"])


def length(seconds):
    s = int(seconds)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"


def moment(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def report_bottleneck(hours):
    waits, disks = bottleneck(hours)
    if not waits:
        return
    names = {"io": TR("disks"), "cpu": TR("processor"), "memory": TR("memory")}
    hour = lambda t: time.strftime("%Y-%m-%d %Hh", time.localtime(t))
    out("\n" + color("1", TR("What limits the server: part of the time when tasks waited")))
    width = max(len(names[k]) for k, *_rest in waits)
    for k, mean, worst, begin in waits:
        ranks = level(mean, LIMITS[k]), level(worst, LIMITS[k])
        out("  " + marked(f"{names[k]:<{width}}", max(ranks)) + "  " + TR("{mean} % on average, {worst} % in the worst hour ({hour})").format(
            mean=marked(f"{mean:5.1f}", ranks[0], "32"), worst=marked(f"{worst:5.1f}", ranks[1], "32"), hour=marked(hour(begin), ranks[1])))
    if disks:
        out("  " + TR("busiest disks: {list}").format(list=", ".join(
            TR("{disk} {mean} % ({worst} % on {hour})").format(disk=d, mean=marked(f"{m:.0f}", level(m, BUSY)), worst=marked(f"{w:.0f}", level(w, BUSY)), hour=hour(b)) for d, m, w, b in disks[:3])))
    k, mean, worst, begin = max(waits, key=lambda x: x[1] / LIMITS[x[0]][1])
    rank = max(level(mean, LIMITS[k]), min(1, level(worst, LIMITS[k])))
    if mean >= LIMITS[k][0]:
        text = TR("Main limit of the period: {name}.").format(name=names[k])
    elif worst >= LIMITS[k][1]:
        text = TR("Limit at peak hours only: {name}.").format(name=names[k])
    else:
        text = TR("No resource limited the server during the period.")
    out("  " + marked(text, rank, "1;32") + ("" if mean < LIMITS[k][0] and worst < LIMITS[k][1] else " " + TR("The cause and the settings: host-perf-audit.py --duration 1h, at that hour.")))


def guests_text(e, important=False):
    """The most active guest first: in bold when the event deserves a look."""
    amounts = {"MB/s": TR("{n} MB/s"), "GB": TR("{n} GB"), "cores": TR("{n} cores")}        # with the number: the translator leaves a text of two letters as it is
    names = [f"{g['kind']} {clean(g['id'], 12)} {clean(g['name'], 40)} ({amounts.get(g['unit'], '{n}').format(n=format(g['value'], 'g'))})" for g in e.get("guests", [])]
    return ", ".join([color("1", n) if important and i == 0 else n for i, n in enumerate(names)])


def report(data):
    out(color("1", TR("EVENTS OF GLANCES on {host}, from {a} to {b}").format(host=data["host"], a=moment(data["since"]), b=moment(data["until"]))))
    if not data["running"]:
        text = TR("the recording is stopped: systemctl status glances-events") if data["installed"] else TR("no recording yet: sudo glances-events.py --install-service")
        out(color("33", "[ATTN] " + text))
    if COLOR:
        out(TR("Colors: {red}, {yellow}, {gray}").format(red=marked(TR("look here first"), 2), yellow=marked(TR("to watch"), 1), gray=color("2", TR("minor"))))
    percent = data["recorded_percent"]
    out(TR("Recorded: {n} % of the period").format(n=marked(f"{percent:g}", 0 if percent >= 95 else 1, "32")))
    for a, b in data["gaps"][-10:]:
        out("  " + TR("not recorded: {a} to {b} ({t})").format(a=moment(a), b=moment(b), t=length(b - a)))
    if data["hours"]:
        report_bottleneck(data["hours"])
    events = data["events"]
    if not events:
        if data["recorded_percent"] > 0:
            out(color("32", TR("No event during the recorded period.")))
        return
    out("\n" + color("1", TR("Per type, longest first")))
    titles = [TR(t) for t in ("TYPE", "EVENTS", "CRITICAL", "TOTAL TIME", "LONGEST", "MEAN", "MAX")] + [TR("MAIN PROCESSES")]
    rows = []
    for r in summary(events, data["since"]):
        top = [p for p, _n in sorted(r["top"].items(), key=lambda x: -x[1])[:4]]
        rows.append(([r["type"], str(r["n"]), str(r["critical"]), length(r["total"]), length(r["longest"]), f"{r['sum'] / r['total']:.1f}", f"{r['max']:.1f}", ", ".join(top) or "-"], r))
    widths = [max(len(titles[i]), *(len(c[i]) for c, _r in rows)) for i in range(7)]
    recorded = max(1.0, (data["until"] - data["since"]) * data["recorded_percent"] / 100)
    def line(c, ranks=(0,) * 8):
        cells = [c[0].ljust(widths[0])] + [c[i].rjust(widths[i]) for i in range(1, 7)] + [c[7]]
        return "  ".join(marked(text, rank) for text, rank in zip(cells, ranks))
    def ranks_of(r):
        total, longest = level(100 * r["total"] / recorded, SHARE), level(r["longest"], LONG)
        if not r["critical"]:                                                             # WARNING only: to watch at most
            total, longest = min(total, 1), min(longest, 1)
        high = level(r["max"], high_limits(r["type"]))
        return max(total, longest, high), 0, 0, total, longest, 0, high, 0
    out("  " + color("1;36", line(titles)))
    for c, r in rows:
        out("  " + line(c, ranks_of(r)))
        first = lambda i, text: color("1", text) if i == 0 else text                      # the busiest one
        hours = sorted(r["hours"].items(), key=lambda x: -x[1])[:4]
        out("      " + TR("busiest hours: {list}").format(list=", ".join(first(i, f"{h:02d}h ({length(t)})") for i, (h, t) in enumerate(hours))))
        if r["guests"]:
            top = sorted(r["guests"].items(), key=lambda x: -x[1])[:3]
            out("      " + TR("most active guest: {list}").format(list=", ".join(first(i, f"{clean(g)} ({length(t)})") for i, (g, t) in enumerate(top))))
    if any(e["type"] == "CPU_IOWAIT" for e in events):
        out("  " + color("2", TR("CPU_IOWAIT: unless glances.conf says otherwise, CRITICAL starts at {n} % here: one processor out of {c} waiting for the disks. "
                      "The total time and the maximum say more than the word CRITICAL.").format(n=f"{100 / data['processors']:.1f}", c=data["processors"])))
    out("\n" + color("1", TR("Events, newest first")))
    for e in sorted(events, key=lambda x: -x["begin"])[:MAX_LISTED]:
        rank, duration, high = event_levels(e)
        time_text = f"{TR('ongoing') if e.get('ongoing') else length(e['end'] - e['begin']):>9}"
        # a minor event: gray as a whole, so without a color inside
        inside = marked if rank else (lambda text, _rank: text)
        text = (f"{inside(moment(e['begin']), rank)}  {inside(time_text, duration)}  {inside(e['state'].ljust(8), rank)}  {e['type']:<{widths[0]}}  min {e['min']:.1f}  "
                + TR("mean") + f" {e['avg']:.1f}  " + inside(f"max {e['max']:.1f}", high) + f"  {', '.join(e['top'])}".rstrip())
        out("  " + (text if rank else color("2", text)))
        more = guests_text(e, rank > 0)
        if e.get("disk"):
            more += ("; " if more else "") + TR("disk {disk} busy {n} %").format(disk=clean(e["disk"], 20), n=inside(f"{e['disk_busy']:.0f}", level(e["disk_busy"], BUSY)))
        if more:
            more = TR("meanwhile: {text}").format(text=more)
            out(" " * 23 + (more if rank else color("2", more)))
    if len(events) > MAX_LISTED:
        out("  " + TR("... and {n} more (--json: every event)").format(n=len(events) - MAX_LISTED))


# ---------------------------------------------------------------------------------------------------------------- the service
def unit_text(config=None):
    """Root: the disk counters of the processes of the others (the names given with CPU_IOWAIT) are readable by root only."""
    command = f"{sys.executable} {os.path.realpath(__file__)} --record" + (f' -c "{os.path.abspath(config)}"' if config else "")
    return f"""[Unit]
Description=History of the events of Glances (glances-events.py)
After=local-fs.target

[Service]
ExecStart={command}
Restart=always
RestartSec=60
Nice=10
IOSchedulingClass=idle
StateDirectory=glances-events
StateDirectoryMode=0750
MemoryMax=512M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
"""


def service(remove, config=None):
    if os.geteuid() != 0 and "GLANCES_EVENTS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --install-service and --uninstall-service need root.")
        return 2
    def systemctl(*arguments):
        if VERBOSE:
            eprint("+ systemctl " + " ".join(arguments))
        try:
            r = subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as problem:
            eprint(f"  systemctl {' '.join(arguments)}: {problem}")
            return False
        if r.returncode:
            eprint(f"  systemctl {' '.join(arguments)}: {(r.stderr or r.stdout).strip()}")
        return r.returncode == 0
    path = os.path.join(SYSTEMD_DIR, UNIT)
    if remove:
        if os.path.exists(path):
            systemctl("disable", "--now", UNIT)
            os.unlink(path)
            systemctl("daemon-reload")
        print(TR("Service removed: {unit}. The history stays in {folder}").format(unit=UNIT, folder=STATE_DIR))
        return 0
    if not shutil.which("glances"):
        eprint("ERROR: glances is not installed: " + install_command("glances"))
        return 2
    with open(path, "w", encoding="utf-8") as f:
        f.write(unit_text(config))
    os.chmod(path, 0o644)
    if not (systemctl("daemon-reload") and systemctl("enable", UNIT) and systemctl("restart", UNIT)):
        eprint(TR("ERROR: service written but not started: systemctl status {unit}").format(unit=UNIT))
        return 1
    print(TR("Service installed and started: {unit}. Report: glances-events.py").format(unit=UNIT))
    return 0


# ---------------------------------------------------------------------------------------------------------------- changelog, entry point
def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    section, inside = [], False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip() == key
            if inside:
                section.append(line)
        elif inside:
            section.append(line)
    return "\n".join(section) + "\n" if section else f"No changelog entry for {key} in {path}\n"


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        text = changelog_section(CHANGELOG_FILE, "glances-events.py")
    except OSError:
        print(f"Changelog not found: {CHANGELOG_FILE}", file=sys.stderr)
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL order (long name, without dashes)."""
    @staticmethod
    def _key(action):
        names = action.option_strings or [action.dest]
        return names[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions if groups else sorted(actions, key=self._key), groups, prefix)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Fallback parser (apps/_i18n.py missing): options in alphabetical order, English messages."""
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", SortedHelp)
        super().__init__(*args, **kwargs)



def apply_common_options(args, program, trace=False):
    """Common options --theme (apps/_theme.py) and, with trace, -v/--verbose (apps/_verbose.py). A missing module changes nothing."""
    import importlib.util

    def shared(name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, "apps", name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    try:
        shared("_theme").install(getattr(args, "theme", None), program, getattr(args, "config", None))
    except (OSError, ImportError):
        pass
    if trace and getattr(args, "verbose", False):
        try:
            shared("_verbose").enable()
        except (OSError, ImportError):
            pass


# Entries of --menu (apps/_menu.py): options to run again, label, label (translated by lang/PROGRAM.fr.po), confirmation
MENU_ENTRIES = [
    ([], 'Report of the last day', 'Report of the last day', False),
    (['--days', '7'], 'Report of the last 7 days', 'Report of the last 7 days', False),
    (['--install-service'], 'Record the events from now on (service)', 'Record the events from now on (service)', True),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Keeps on disk the history of the events of Glances (processor, disk waits, memory, swap, load), which Glances itself forgets when it is closed, "
                    "and gives its report: totals per type, busiest hours, main processes, events.")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/glances-events.conf, then the personal file .glances-events.conf; "
                             "keys COLOR, DAYS, INTERVAL, KEEP_DAYS, LANGUAGE, THEME, VERBOSE)")
    parser.add_argument("--days", type=int, default=1, metavar="N", help="Period of the report in days, 1 to 366 (default: 1); key DAYS")
    parser.add_argument("--install-service", action="store_true", help="Install and start the service that records the events (--record), at each start of the server too (root)")
    parser.add_argument("--interval", type=int, default=5, metavar="SECONDS", help="Seconds between two measures of --record (2 to 60, default: 5); key INTERVAL")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON with every event (for another program), then exit")
    parser.add_argument("--keep-days", type=int, default=183, metavar="N", help="Days of history kept by --record (31 to 3660, default: 183); key KEEP_DAYS")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--record", action="store_true", help="Record the events until it is stopped (what the service runs)")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--uninstall-service", action="store_true", help="Stop and remove the service; the history is kept (root)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run")
    parser.add_argument("--version", action="version", version=f"glances-events.py version {__version__}")
    if "--version" not in sys.argv[1:] and "--json" not in sys.argv[1:]:
        print(f"glances-events.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "glances-events")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "glances-events", sys.argv[1:]),
                   nom=f"glances-events.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        if not args.json:
            I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    VERBOSE = args.verbose
    for name, value, low, high in (("--days", args.days, 1, 366), ("--interval", args.interval, 2, 60), ("--keep-days", args.keep_days, 31, 3660)):
        if not low <= value <= high:
            eprint(TR("ERROR: {name} is between {low} and {high}").format(name=name, low=low, high=high))
            return 2
    if args.uninstall_service:
        return service(True)
    if args.install_service or args.record:
        requis = os.path.join(SCRIPT_DIR, "apps", "_requis.py")            # missing software: one question (root, terminal), else one line a day
        if os.path.isfile(requis):
            subprocess.run([sys.executable, requis, "--program", "glances-events.py", "--lang", I18N.langue if I18N else "en", "glances:glances:source of the events"], check=False)
        return service(False, args.config) if args.install_service else record(args)
    try:
        data = gather(args.days, time.time())
    except PermissionError as problem:
        eprint(TR("ERROR: history unreadable, root is needed: {path}").format(path=problem.filename))
        return 2
    if args.json:
        out(json.dumps(dict(data, version=__version__), indent=1, ensure_ascii=False))
    else:
        report(data)
    return 0 if data["running"] else 1


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        print("\nInterrupted (Ctrl-C).", file=sys.stderr)
        return 130


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        try:
            spec = importlib.util.spec_from_file_location("_rapport", os.path.join(SCRIPT_DIR, "apps", "_rapport.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            print(f"--report-err unavailable ({e}), normal run.", file=sys.stderr)
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
