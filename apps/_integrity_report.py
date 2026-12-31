#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _integrity_report.py - what is new in the daily report of AIDE, and which changes a package update explains (used by system-hardening.sh).
#
"""Reads the last report of AIDE, the one before it and the logs of dpkg, and changes nothing. Fedora and RHEL: the RPM database instead of dpkg (--rpm).

AIDE compares with a baseline: a report repeats every day all that changed since then (53,000 lines on yuno, 2026-12-23). This module keeps what
is new since the previous check and sorts the system files:
  - explained by a package: the file belongs to a package updated in the period, and its content is the one of this package (MD5 sum of dpkg);
  - not verifiable: removed or regenerated during an update (initrd, caches, compiled Python files);
  - to check: everything else.

The first line of the report is for programs: "# check=... previous=... baseline=... new=N to_check=N packages=N"."""
import argparse
import glob
import gzip
import hashlib
import os
import re
import subprocess
import sys
import time

__version__ = "1.1.20261230.225859"

SYSTEM = re.compile(r"^/(etc|usr|bin|sbin|boot|lib|lib64|root)(/|$)")
ENTRY = re.compile(r"^([fdlpsbcDF?!])([^:/]*): (/.*)$")
BLOCK = re.compile(r"^[A-Z][A-Za-z ]*: (/.*)$")
SECTIONS = {"Added entries:": "added", "Removed entries:": "removed", "Changed entries:": "changed"}
# Written by the scripts of the packages: no sum to compare with
REGENERATED = re.compile(r"^/boot/(initrd\.img-|initramfs-|grub/|grub2/|loader/)|^/etc/pki/ca-trust/extracted/|^/etc/selinux/[^/]+/(contexts|policy)/|^(/usr)?/lib/modules/[^/]+/modules\.|/__pycache__(/|$)|\.pyc$|^/etc/ld\.so\.cache$"
                         r"|^/usr/share/(mime/|info/dir|applications/mimeinfo\.cache|icons/.*/icon-theme\.cache|glib-2\.0/schemas/gschemas\.compiled)"
                         r"|^/usr/lib/locale/locale-archive$|/(gconv-modules|loaders|giomodule)\.cache$")
UPDATES = ("install", "upgrade", "remove", "purge")


def read_text(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        return f.read()


class Check:
    """One report of AIDE: start (local time, text), finished, entries {path: (kind, flags)}, details {path: text}."""

    def __init__(self, text):
        found = re.search(r"^Start timestamp: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", text, re.MULTILINE)
        self.start = found.group(1) if found else ""
        self.finished = bool(re.search(r"^End timestamp: ", text, re.MULTILINE))
        # until AIDE 0.16 (RHEL 9, Ubuntu 20.04) the letter C is the checksum; since 0.17 it is H, and C is the capabilities
        old = bool(re.search(r"^Start timestamp: .*\(AIDE 0\.1[0-6]\b", text, re.MULTILINE))
        self.entries, self.details = {}, {}
        kind, path, lines, detailed = None, None, [], False
        for line in text.splitlines():
            if detailed:
                found = BLOCK.match(line)
                if found:
                    path, lines = found.group(1), []
                    self.details[path] = lines
                elif not line.strip() or line.startswith("---"):
                    path = None
                elif path:
                    lines.append(line)
            elif line.strip() in SECTIONS:
                kind = SECTIONS[line.strip()]
            elif line.startswith("Detailed information"):
                detailed = True
            elif kind:
                found = ENTRY.match(line)
                if found:
                    flags = found.group(2).rstrip()
                    self.entries[found.group(3)] = (kind, found.group(1) + (flags.replace("C", "H") if old else flags))


def matters(kind, flags):
    """False when only dates, inode or number of blocks changed (a folder: also its size and number of links)."""
    if kind != "changed":
        return True
    wanted = "!pugAXSC" if flags[0] == "d" else "!<>pugHlAXSC"
    return any(c in wanted for c in flags[1:]) or flags[0] in "!?"


def updated_packages(pattern, since, until):
    """{package:architecture} updated between two local times (text), from dpkg.log and its rotated copies."""
    names = set()
    for path in glob.glob(pattern):
        try:
            text = read_text(path)
        except (OSError, EOFError):
            continue
        for line in text.splitlines():
            field = line.split(" ")
            if len(field) > 3 and field[2] in UPDATES and since < line[:19] <= until:
                names.add(field[3])
    return names


def rpm(*args):
    """Output of rpm (text); empty when it is missing."""
    try:
        return subprocess.run(["rpm", *args], capture_output=True, text=True, errors="replace", timeout=600, env=dict(os.environ, LC_ALL="C"), check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def rpm_updated(since, until):
    """{name-version-release.architecture} installed or updated between two local times (the RPM database keeps no trace of a removal)."""
    names = set()
    for line in rpm("-qa", "--qf", "%{INSTALLTIME} %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n").splitlines():
        when, _, name = line.partition(" ")
        if when.isdigit() and since < time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(when))) <= until:
            names.add(name)
    return names


def rpm_sums(names):
    """{path: digest} of the files of these packages (SHA-256 in general)."""
    sums, names = {}, sorted(names)
    for i in range(0, len(names), 200):
        for line in rpm("-q", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\n]", *names[i:i + 200]).splitlines():
            path, _, total = line.partition("\t")
            if total:
                sums[path] = total
    return sums


def packages_between(options, since, until):
    return rpm_updated(since, until) if options.rpm else updated_packages(options.dpkg_logs, since, until)


def twin(path):
    """The same file with or without /usr (merged /usr: dpkg may know /lib/x for /usr/lib/x)."""
    if re.match(r"^/usr/(bin|sbin|lib|lib64)/", path):
        return path[4:]
    return "/usr" + path if re.match(r"^/(bin|sbin|lib|lib64)/", path) else path


def package_sums(folder, names):
    """{path: MD5 sum} of the files of these packages: .md5sums, and the configuration files in the status of dpkg."""
    sums, plain = {}, {n.split(":")[0] for n in names}
    for name in names:
        for path in (os.path.join(folder, "info", name + ".md5sums"), os.path.join(folder, "info", name.split(":")[0] + ".md5sums")):
            try:
                text = read_text(path)
            except OSError:
                continue
            for line in text.splitlines():
                total, _, file_path = line.partition("  ")
                sums["/" + file_path] = total
            break
    try:
        status = read_text(os.path.join(folder, "status"))
    except OSError:
        return sums
    for block in status.split("\n\n"):
        found = re.match(r"Package: (\S+)", block)
        if found and found.group(1) in plain:
            for file_path, total in re.findall(r"^ (/\S+) ([0-9a-f]{32})", block, re.MULTILINE):
                sums[file_path] = total
    return sums


def digest(path, length):
    """Digest of a file with the algorithm of the package: MD5 for dpkg (32 characters), SHA-256 or another one for RPM."""
    name = {64: "sha256", 96: "sha384", 128: "sha512", 40: "sha1"}.get(length)
    total = hashlib.new(name) if name else hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        for part in iter(lambda: f.read(1 << 20), b""):
            total.update(part)
    return total.hexdigest()


def sort_entries(entries, sums, updated):
    """(to check, explained, not verifiable, {folder: number}, minor): entries is {path: (kind, flags)}."""
    check, explained, unverifiable, others, minor = [], [], [], {}, 0
    for path in sorted(entries):
        kind, flags = entries[path]
        if not matters(kind, flags):
            minor += 1
        elif not SYSTEM.match(path):
            part = path.split("/")
            folder = "/".join(part[:3] if len(part) > 3 else part[:2])
            others[folder] = others.get(folder, 0) + 1
        elif updated and (kind == "removed" or REGENERATED.search(path)):
            unverifiable.append((kind, flags, path))
        else:
            total = sums.get(path) or sums.get(twin(path))
            same = False
            # an owner or a mode that changed is never explained by the content
            if total and flags[0] == "f" and not (kind == "changed" and any(c in "pugAXC" for c in flags[1:])):
                try:
                    same = not os.path.islink(path) and digest(path, len(total)) == total
                except OSError:
                    same = False
            (explained if same else check).append((kind, flags, path))
    return check, explained, unverifiable, others, minor


def previous_log(log, start):
    """The report before this one (aide.log.0, aide.log.1, .gz), or None."""
    best = None
    for path in (log + ".0", log + ".1", log + ".0.gz", log + ".1.gz"):
        try:
            check = Check(read_text(path))
        except (OSError, EOFError):
            continue
        if check.start and check.start < start and (best is None or check.start > best.start):
            best = check
    return best


def new_entries(now, before, baseline):
    """The entries that the previous check did not have, or had with other values. Everything, when the baseline is not older than that check."""
    if before is None or before.start <= baseline:
        return now.entries, False
    return {p: e for p, e in now.entries.items()
            if before.entries.get(p) != e or before.details.get(p) != now.details.get(p)}, True


def report(options, fr):
    def t(a, b):
        return a if fr else b
    now = Check(read_text(options.log))
    if not now.start:
        raise ValueError(t("rapport d'AIDE sans date", "AIDE report without a date"))
    before = None if options.all else previous_log(options.log, now.start)
    entries, compared = new_entries(now, before, options.baseline)
    since = before.start if compared else options.baseline
    updated = packages_between(options, since, now.start)
    check, explained, unverifiable, others, minor = sort_entries(entries, (rpm_sums(updated) if options.rpm else package_sums(options.dpkg, updated)) if updated else {}, updated)
    first = (f"# check={now.start.replace(' ', 'T')} previous={(before.start if compared else '-').replace(' ', 'T')} baseline={options.baseline.replace(' ', 'T')} "
           f"new={len(entries)} to_check={len(check)} packages={len(updated)}")
    out = [first,
           t("Contrôle d'AIDE du", "AIDE check of") + f" {now.start}" + ("" if now.finished else t(" (incomplet)", " (not complete)")),
           t("Référence du", "Baseline of") + f" {options.baseline or '?'}",
           t("Différences avec la référence", "Differences with the baseline") + " : " + ", ".join(
               f"{sum(1 for k, _ in now.entries.values() if k == kind)} {name}" for kind, name in
               (("added", t("ajoutés", "added")), ("removed", t("retirés", "removed")), ("changed", t("changés", "changed")))),
           (t("Nouvelles depuis le contrôle du", "New since the check of") + f" {since} : {len(entries)}") if compared else
           t("Toutes les différences avec la référence sont listées", "Every difference with the baseline is listed")]
    names = {"added": t("ajouté", "added"), "removed": t("retiré", "removed"), "changed": t("changé", "changed")}

    def section(title, rows):
        out.append("")
        out.append(f"== {title} : {len(rows)}")
        shown = rows if options.limit <= 0 else rows[:options.limit]
        out.extend(f"{names[kind]:<8} {flags:<20} {path}" for kind, flags, path in shown)
        if len(shown) < len(rows):
            out.append(t(f"... et {len(rows) - len(shown)} autres", f"... and {len(rows) - len(shown)} more"))

    section(t("Fichiers système à vérifier (aucune mise à jour de paquet ne les explique)", "System files to check (no package update explains them)"), check)
    section(t("Retirés ou régénérés pendant une mise à jour (non vérifiables)", "Removed or regenerated during an update (not verifiable)"), unverifiable)
    out += ["", "== " + t("Expliqués par une mise à jour, contenu identique à celui du paquet", "Explained by an update, same content as in the package") + f" : {len(explained)}",
            "== " + t("Dates ou inode seulement", "Dates or inode only") + f" : {minor}",
            "== " + t("Hors des dossiers système", "Outside the system folders") + f" : {sum(others.values())}"]
    out += [f"{n:>8} {folder}" for folder, n in sorted(others.items(), key=lambda x: (-x[1], x[0]))[:15]]
    out += ["", "== " + t("Paquets mis à jour dans la période", "Packages updated in the period") + f" : {len(updated)}"]
    out += ["  " + n for n in sorted(updated)[:options.limit if options.limit > 0 else None]]
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description="New differences of AIDE (read-only)")
    p.add_argument("action", choices=("report", "start", "updates"))
    p.add_argument("--all", action="store_true", help="every difference with the baseline, not only the new ones")
    p.add_argument("--baseline", default="", help="local time of the baseline: YYYY-MM-DD HH:MM:SS")
    p.add_argument("--dpkg", default="/var/lib/dpkg")
    p.add_argument("--dpkg-logs", default="/var/log/dpkg.log*")
    p.add_argument("--lang", default="en", choices=("en", "fr"))
    p.add_argument("--limit", type=int, default=200, help="rows per section, 0: all")
    p.add_argument("--log", default="/var/log/aide/aide.log")
    p.add_argument("--rpm", action="store_true", help="packages of the RPM database (Fedora, RHEL) instead of dpkg")
    options = p.parse_args()
    if not re.fullmatch(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)?", options.baseline):
        p.error("--baseline: YYYY-MM-DD HH:MM:SS")
    try:
        if options.action == "report":
            sys.stdout.write(report(options, options.lang == "fr"))
        else:
            check = Check(read_text(options.log))
            if options.action == "start":
                print(check.start if check.finished else "")
            else:
                print(len(packages_between(options, options.baseline, check.start)))
    except (OSError, EOFError, ValueError) as error:
        print(f"_integrity_report.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
