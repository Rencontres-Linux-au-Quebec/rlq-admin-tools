"""Tables of the daily collection as CSV files: one row per day and machine from attack-advise-*.md, and one row per ban from
bans.tsv of nginx-log-audit.sh. Used by collect-daily-to-send.sh, which puts the CSV files in the .tar (folder csv/).

Usage: python3 _csv_collecte.py FOLDER_OF_THE_COLLECTION DESTINATION [--partial YYYY-MM-DD]
--partial: the day the collection was made; its row is flagged as partial (not a full day).
Exit code 0 when at least one file was written, 1 otherwise. Messages: English and French, as the other programs of the suite."""

import csv
import os
import re
import sys

__version__ = "1.0"

DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}$")
MACHINE_RE = re.compile(r"^(?:lxc-|vm-)?\d+-(.+)$")
ATTACK_RE = re.compile(r"attack-advise-.*\.md$")


def machine_of(path, root):
    """Machine name from the folder of the file: 'lxc-105-odoo18' or '105-odoo18' gives 'odoo18'. None when no folder matches."""
    rel = os.path.relpath(path, root)
    for part in reversed(rel.split(os.sep)):
        m = MACHINE_RE.match(part)
        if m:
            return m.group(1)
    return None


def daily_rows(md_path, machine, partial):
    """Rows of the table 'date ... received ...' of an attack-advise report: (header, rows). Empty when there is no table."""
    with open(md_path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("date ") and "received" in line), None)
    if start is None:
        return None, []
    header = lines[start].split()
    rows = []
    for line in lines[start + 2:]:
        if line.startswith("-") or line.startswith("TOTAL") or not line.strip():
            break
        parts = line.split()
        if len(parts) != len(header) or not DATE_RE.match(parts[0]):
            continue
        flags = [h for h, v in zip(header, parts) if v.endswith("*")]
        values = ["" if v == "-" else v.rstrip("*") for v in parts]
        rows.append([machine] + values + [";".join(flags), "oui" if parts[0] == partial else "non"])
    return header, rows


def write_daily(root, dest, partial):
    """One file tendance-quotidienne-MACHINE.csv per machine with an attack-advise report. Returns the files written."""
    os.makedirs(dest, exist_ok=True)
    written = []
    for folder, _dirs, files in os.walk(root):
        for name in sorted(files):
            if not ATTACK_RE.match(name):
                continue
            path = os.path.join(folder, name)
            machine = machine_of(path, root)
            if not machine:
                continue
            header, rows = daily_rows(path, machine, partial)
            if header is None:
                continue
            out = os.path.join(dest, f"tendance-quotidienne-{machine}.csv")
            with open(out, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["machine"] + header + ["valeurs_a_valider", "jour_partiel"])
                w.writerows(rows)
            written.append(out)
    return written


def write_bans(root, dest):
    """bannissements-nginx-audit.csv from every bans.tsv of the collection. Returns the file written, or None."""
    sources = []
    for folder, _dirs, files in os.walk(root):
        if "bans.tsv" in files:
            path = os.path.join(folder, "bans.tsv")
            machine = machine_of(path, root)
            if machine:
                sources.append((machine, path))
    if not sources:
        return None
    os.makedirs(dest, exist_ok=True)
    out = os.path.join(dest, "bannissements-nginx-audit.csv")
    total = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["machine", "date", "action", "ip", "source", "acteur", "echeance", "provenance"])
        for machine, path in sorted(sources):
            with open(path, encoding="utf-8", errors="replace") as src:
                for raw in src.read().splitlines():
                    cols = raw.split("\t")
                    if len(cols) < 3:
                        continue
                    cols = (cols + [""] * 8)[:8]
                    w.writerow([machine] + cols)
                    total += 1
    return out


def main(argv):
    args = list(argv)
    partial = ""
    if "--partial" in args:
        i = args.index("--partial")
        if i + 1 >= len(args):
            print("[ATTN] --partial needs a date / --partial demande une date", file=sys.stderr)
            return 2
        partial = args[i + 1]
        del args[i:i + 2]
    if len(args) != 2:
        print("usage: _csv_collecte.py FOLDER DESTINATION [--partial YYYY-MM-DD]", file=sys.stderr)
        return 2
    root, dest = args
    os.makedirs(dest, exist_ok=True)
    files = write_daily(root, dest, partial)
    bans = write_bans(root, dest)
    if bans:
        files.append(bans)
    for path in files:
        print(f"[OK] {path}")
    if not files:
        print("[ATTN] no table found / aucun tableau trouve", file=sys.stderr)
    return 0 if files else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
