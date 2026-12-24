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
# apps/_journal_summary.py - one page that sums up the systemd journal of THIS machine, run by the snapshot of collect-all-advise.sh (log-summary.txt).
#   * The messages of the last days (warnings of every service, and the others that speak of an error) are grouped: numbers, addresses and names replaced.
#   * Each group is compared with the 7 days before, read from the journal itself: NEW messages first, then those that rise, then the most frequent.
#   * Kernel problems (memory, disks), services in failure, and services that wrote every day and write no more.
# Read-only. No raw line: only the grouped text, without address, e-mail, or value of a password. Exit code: 0, or 1 when the journal is unreadable.
import argparse
import collections
import re
import subprocess
import sys
import time

__version__ = "1.0.20261224.155744"

BEFORE_DAYS = 7
MAX_LINES = 4000000          # lines read per priority range: beyond, the summary says that it is partial
MAX_GROUPS = 50000
WIDTH = 170
LINE_RE = re.compile(r"^(\d{9,11})\.\d+ \S+ ([^\s:\[]+)(?:\[\d+\])?: (.*)$")
TROUBLE_RE = re.compile(r"\b(?:errors?|fail(?:ed|ure|s)?|critical|fatal|panic|segfault|denied|refused|timed out|timeout|unable|cannot|could not|traceback|exception|"
                        r"corrupt\w*|out of memory|killed process|emergency)\b", re.I)
KERNEL_RE = re.compile(r"out of memory|oom-kill|killed process|I/O error|EXT4-fs error|XFS .*error|BTRFS.*error|segfault|hung task|blocked for more than|machine check|"
                       r"hardware error|soft lockup|call trace|critical (?:medium|target) error|failed command|link is down", re.I)
SECRET_RE = re.compile(r"((?:password|passwd|passphrase|secret|token|api[_-]?key|authorization)\w*[\"']?\s*[=:]\s*)(?:bearer\s+|basic\s+)?[^\s,;]+", re.I)
RULES = (                    # order matters: the most precise first
    (SECRET_RE, r"\1****"),
    (re.compile(r"(://)[^/\s:@]+:[^/\s@]+@"), r"\1****@"),
    (re.compile(r"[\w.+=-]+@(?![\w.:-]*\.(?:service|socket|timer|mount|slice|scope|target)\b)[\w-]+(?:\.[\w-]+)*"), "EMAIL"),
    (re.compile(r"\b(invalid user|illegal user|authenticating user|failed password for|accepted \w+ for|user=|ruser=|for user|login failed for \S+ login:)\s*(?!invalid user\b)[^\s,;]+", re.I), r"\1 USER"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "UUID"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "IP"),
    (re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}(?![\w:])", re.I), "IP"),
    (re.compile(r"\b(?:0x)?(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b", re.I), "HEX"),
    (re.compile(r"\?[^\s\"']+"), "?..."),
    (re.compile(r"\d+(?:[.,:]\d+)*"), "N"),
    (re.compile(r"\s+"), " "),
)


ODOO_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ \d+ ")      # date and process of a line of Odoo: already in the journal
NOTHING_RE = re.compile(r"\b(?:0|no) (?:errors?|failed|failures?|refused|denied)\b", re.I)      # "3 succeeded, 0 failed" is not a problem


def grouped(text):
    """The text of a message without what changes from one line to the next."""
    text = re.sub(r"\x1b\[[0-9;]*m|[\x00-\x08\x0b-\x1f\x7f]", "", text[:1000])
    for pattern, value in RULES:
        text = pattern.sub(value, text)
    text = text.strip()
    return text if len(text) <= WIDTH else text[:WIDTH - 3] + "..."


def journal(since, priorities):
    """Lines of journalctl, one priority range. The logs of a service in its own namespace (LogNamespace=, used for Odoo) are read too when journalctl can."""
    cmd = ["journalctl", "--no-pager", "-q", "-o", "short-unix", "--since", f"@{int(since)}", "-p", priorities]
    quiet = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if subprocess.run(["journalctl", "--namespace=*", "-q", "-n", "1"], stdout=subprocess.DEVNULL, **quiet).returncode == 0:
        cmd.insert(1, "--namespace=*")
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", **quiet) as p:
        yield from p.stdout
    if p.returncode:
        raise OSError(f"journalctl ended with code {p.returncode}")


class Summary:
    def __init__(self, days, now):
        self.now, self.start, self.before = now, now - days * 86400, now - (days + BEFORE_DAYS) * 86400
        self.days = days
        self.recent = {}                                    # (program, text): [count, first, last, serious]
        self.old = collections.Counter()
        self.writers = collections.defaultdict(set)         # program: days (0 = now) when it wrote
        self.lines, self.first, self.partial = 0, None, False

    def add(self, line, serious):
        m = LINE_RE.match(line)
        if not m:                                           # following line of a message
            return
        when, program, text = int(m.group(1)), re.sub(r"\d{2,}", "N", m.group(2)), ODOO_RE.sub("", m.group(3))
        if when > self.now + 60:
            return
        self.lines += 1
        self.first = when if self.first is None else min(self.first, when)
        self.writers[program].add(0 if when >= self.start else 1 + int((self.start - when) // 86400))
        if program == "sudo":                               # never the arguments of a command: they may hold a password
            text = "" if "(command continued)" in text else re.sub(r"(COMMAND=\S+).*", r"\1", text)
        if not text or (not serious and not TROUBLE_RE.search(NOTHING_RE.sub("", text))):
            return
        key = (program, grouped(text))
        if when < self.start:
            if key in self.old or len(self.old) < MAX_GROUPS:
                self.old[key] += 1
            else:
                self.partial = True
            return
        g = self.recent.get(key)
        if g:
            g[0] += 1
            g[1], g[2] = min(g[1], when), max(g[2], when)
        elif len(self.recent) < MAX_GROUPS:
            self.recent[key] = [1, when, when, serious]
        else:
            self.partial = True

    def read(self):
        for priorities, serious in (("emerg..warning", True), ("notice..debug", False)):
            for n, line in enumerate(journal(self.before, priorities)):
                if n >= MAX_LINES:
                    self.partial = True
                    break
                self.add(line, serious)

    # --- the page
    def row(self, key, note=""):
        n, first, last, serious = self.recent[key]
        span = time.strftime("%m-%d %H:%M", time.localtime(first)) + (time.strftime(" to %m-%d %H:%M", time.localtime(last)) if n > 1 else "")
        return f"  {n:>7}  {span:<26} {'!' if serious else ' '} {key[0]}: {key[1]}{note}"

    def section(self, title, keys, limit, notes=None):
        rows = [f"== {title}: {len(keys)}"] + [self.row(k, (notes or {}).get(k, "")) for k in keys[:limit]]
        if len(keys) > limit:
            rows.append(f"  ... and {len(keys) - limit} more")
        return rows + [""]

    def page(self):
        history = max(0.0, (self.start - self.first) / 86400) if self.first is not None else 0.0
        history = min(BEFORE_DAYS, history)
        order = sorted(self.recent, key=lambda k: (not self.recent[k][3], -self.recent[k][0], k))
        out = [f"# journal summary {__version__}: last {self.days} day(s) until {time.strftime('%Y-%m-%d %H:%M', time.localtime(self.now))}, "
               f"compared with the {history:.1f} days before; {self.lines} lines read" + (" (PARTIAL: too many lines)" if self.partial else ""),
               "# count, first to last time, ! = warning or worse, program: grouped message (N number, IP address, USER account)", ""]
        shown = set()
        kernel = [k for k in order if k[0] == "kernel" and KERNEL_RE.search(k[1])]
        out += self.section("kernel: memory, disks, crashes", kernel, 20)
        failed = [k for k in order if k[0] == "systemd" and re.search(r"Failed with result|Failed to start", k[1])]
        out += self.section("services in failure (systemd)", failed, 25)
        shown.update(kernel, failed)
        if history >= 1:
            new = [k for k in order if k not in self.old and k not in kernel]
            out += self.section(f"new messages (never seen in the {history:.0f} days before)", new, 40)
            shown.update(new)
            notes = {}
            for k in order:
                usual = self.old[k] / history * self.days
                if k in self.old and self.recent[k][0] >= 20 and self.recent[k][0] >= 3 * usual:
                    notes[k] = f"  (usual: {usual:.1f})"
            out += self.section("messages three times more frequent than usual", sorted(notes, key=lambda k: -self.recent[k][0]), 20, notes)
            shown.update(notes)
            silent = sorted(p for p, d in self.writers.items() if 0 not in d and history >= 5 and len(d) >= int(history))
            out += [f"== silent: wrote every day before, nothing now: {len(silent)}"] + [f"  {p}" for p in silent[:30]] + [""]
        else:
            out += ["== no comparison: the journal of this machine starts less than a day before the period", ""]
        rest = sorted((k for k in order if k not in shown), key=lambda k: -self.recent[k][0])
        out += self.section("other messages, the most frequent", rest, 20)
        return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description="One page that sums up the systemd journal of this machine (read-only).")
    parser.add_argument("--days", type=int, default=1, metavar="N", help="period summed up, 1 to 31 days (default: 1); compared with the 7 days before")
    parser.add_argument("--version", action="version", version=f"_journal_summary.py {__version__}")
    args = parser.parse_args()
    summary = Summary(min(31, max(1, args.days)), time.time())
    try:
        summary.read()
    except OSError as problem:
        print(f"journal not read: {problem}", file=sys.stderr)
        return 1
    print(summary.page())
    return 0


if __name__ == "__main__":
    sys.exit(main())
