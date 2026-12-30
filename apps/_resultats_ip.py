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
# _resultats_ip.py - SQLite table of the last investigation result of each IP address (nginx-log-audit.sh).
# An investigation (--investigate, --unban-check, --ban) reads the whole history of the logs: slow (up to an hour or more).
# This table keeps the result per address, so that a table sorted by score, date, address or verdict is instant.
#   * Written by nginx-log-audit.sh at the end of each investigation (ecrire) and at each manual ban or lift (marquer).
#   * File: /var/lib/nginx-tools/resultats-ip.sqlite (root), else ~/.cache/nginx-tools/resultats-ip.sqlite; mode 600.
#     Variable NGINX_TOOLS_RESULTATS: other path, or "off" to disable (the tests set it).
#   * Privacy: an address is personal information. Addresses not investigated for 180 days are erased (purger).
#   * The table is a copy: it does not know a ban made by fail2ban or CrowdSec, only the manual bans recorded by nginx-log-audit.sh.
#   * Errors never stop the caller: every function returns False or an empty result instead of raising.
#
# Usage (normalement appele par nginx-log-audit.sh) :
#   python3 apps/_resultats_ip.py --table [--sort score|date|ip|verdict] [--reverse] [--format text|csv]
#                                 [--verdict V] [--min-score N] [--lang fr|en]
#   python3 apps/_resultats_ip.py --write IP SCORE HOSTILE SQLI VERDICT [REASON [VERSION]]
#   python3 apps/_resultats_ip.py --mark IP banni|leve [DATE]
#   python3 apps/_resultats_ip.py --read IP [--max-hours N] [--program-version V]
#   python3 apps/_resultats_ip.py --purge [DAYS]
#   python3 apps/_resultats_ip.py --path
#   python3 apps/_resultats_ip.py --version

import argparse
import csv
import ipaddress
import io
import os
import sqlite3
import sys
from datetime import datetime

__version__ = "1.3.20261230.132811"

RETENTION_DAYS = 180
SORTS = ("score", "date", "ip", "verdict")

SCHEMA = """CREATE TABLE IF NOT EXISTS resultats (
    ip TEXT PRIMARY KEY,
    score INTEGER NOT NULL,
    hostile INTEGER NOT NULL DEFAULT 0,
    sqli INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL,
    raison TEXT NOT NULL DEFAULT '',
    banni INTEGER NOT NULL DEFAULT 0,
    date_enquete TEXT NOT NULL,
    date_ban TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    rapport TEXT NOT NULL DEFAULT ''
)"""

TEXTS = {
    "fr": {
        "ip": "Adresse", "score": "Pointage", "verdict": "Verdict", "sqli": "Injections SQL", "hostile": "Signes d'hostilité",
        "banned": "Bannie", "yes": "oui", "no": "non", "date": "Enquête", "date_ban": "Bannie depuis", "reason": "Raisons",
        "empty": "Aucun résultat enregistré.", "count": "{n} adresse(s)",
    },
    "en": {
        "ip": "Address", "score": "Score", "verdict": "Verdict", "sqli": "SQL injections", "hostile": "Hostility signs",
        "banned": "Banned", "yes": "yes", "no": "no", "date": "Investigated", "date_ban": "Banned since", "reason": "Reasons",
        "empty": "No result recorded.", "count": "{n} address(es)",
    },
}


def chemin(env=None):
    """Path of the table, or None when disabled (NGINX_TOOLS_RESULTATS=off)."""
    env = os.environ if env is None else env
    valeur = env.get("NGINX_TOOLS_RESULTATS", "")
    if valeur.lower() == "off":
        return None
    if valeur:
        return valeur
    if os.geteuid() == 0:
        return "/var/lib/nginx-tools/resultats-ip.sqlite"
    return os.path.join(os.path.expanduser("~"), ".cache", "nginx-tools", "resultats-ip.sqlite")


def ouvrir(chemin_base=None):
    """Connection to the table (created with its schema, mode 600). None when unavailable."""
    base = chemin_base if chemin_base is not None else chemin()
    if not base:
        return None
    try:
        os.makedirs(os.path.dirname(base), mode=0o700, exist_ok=True)
        existe = os.path.exists(base)
        conn = sqlite3.connect(base, timeout=15, isolation_level=None)
        conn.execute(SCHEMA)
        # 2.120: tables created before this version have no version column: it is added (empty = unknown, never reused).
        colonnes = [r[1] for r in conn.execute("PRAGMA table_info(resultats)")]
        if "version" not in colonnes:
            conn.execute("ALTER TABLE resultats ADD COLUMN version TEXT NOT NULL DEFAULT ''")
        # 2.126: the full report of the last investigation (shown from the cache by --unban-check and --unban-recommended).
        if "rapport" not in colonnes:
            conn.execute("ALTER TABLE resultats ADD COLUMN rapport TEXT NOT NULL DEFAULT ''")
        if not existe:
            os.chmod(base, 0o600)
        return conn
    except (OSError, sqlite3.Error):
        return None


def ecrire(conn, ip, score, hostile, sqli, verdict, raison="", version=""):
    """Stores the result of an investigation. The ban state (banni, date_ban) is kept: it belongs to marquer()."""
    maintenant = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn.execute(
        """INSERT INTO resultats (ip, score, hostile, sqli, verdict, raison, date_enquete, version)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET score = excluded.score, hostile = excluded.hostile, sqli = excluded.sqli,
           verdict = excluded.verdict, raison = excluded.raison, date_enquete = excluded.date_enquete,
           version = excluded.version, rapport = ''""",
        (ip, int(score), int(hostile), int(sqli), verdict, raison, maintenant, version),
    )


def marquer(conn, ip, etat, date=None):
    """Records a manual ban ("banni") or lift ("leve") of an address. An address never investigated gets a row with score 0."""
    maintenant = date or datetime.now().strftime("%Y-%m-%d %H:%M")
    if etat == "banni":
        conn.execute(
            """INSERT INTO resultats (ip, score, verdict, banni, date_enquete, date_ban) VALUES (?, 0, 'bannie', 1, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET banni = 1, date_ban = excluded.date_ban""",
            (ip, maintenant, maintenant),
        )
    elif etat == "leve":
        conn.execute("UPDATE resultats SET banni = 0, date_ban = '' WHERE ip = ?", (ip,))


def ecrire_rapport(conn, ip, texte):
    """Stores the full report of the investigation that --ecrire just recorded for this address (2.126)."""
    conn.execute("UPDATE resultats SET rapport = ? WHERE ip = ?", (texte, ip))


def lire_rapport(conn, ip, max_heures=24.0, version=""):
    """Full report of an address, same conditions as lire(); empty when there is none (old result, other version, no report)."""
    if not version:
        return ""
    row = conn.execute(
        """SELECT rapport FROM resultats
           WHERE ip = ? AND version = ? AND julianday('now', 'localtime') - julianday(date_enquete) <= ?""",
        (ip, version, float(max_heures) / 24.0),
    ).fetchone()
    return row[0] if row and row[0] else ""


def lire(conn, ip, max_heures=24.0, version=""):
    """Last result of an address (verdict, raison, score, date) when it is at most max_heures old AND was made by the same
    program version (a scoring change makes an old result wrong). An empty version never matches."""
    if not version:
        return None
    return conn.execute(
        """SELECT verdict, raison, score, date_enquete FROM resultats
           WHERE ip = ? AND version = ? AND julianday('now', 'localtime') - julianday(date_enquete) <= ?""",
        (ip, version, float(max_heures) / 24.0),
    ).fetchone()


def purger(conn, jours=RETENTION_DAYS):
    """Erases the addresses not investigated for the given number of days. Returns the number of rows erased."""
    cur = conn.execute("DELETE FROM resultats WHERE julianday('now', 'localtime') - julianday(date_enquete) > ?", (jours,))
    return cur.rowcount


def _cle_ip(ip):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def lignes(conn, tri="score", inverse=False, verdict=None, min_score=None):
    """Rows of the table, sorted. Default order: score and date from the highest, address and verdict from the lowest."""
    if tri not in SORTS:
        raise ValueError("tri inconnu : %s" % tri)
    clauses, args = [], []
    if verdict:
        clauses.append("verdict = ?")
        args.append(verdict)
    if min_score is not None:
        clauses.append("score >= ?")
        args.append(int(min_score))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        "SELECT ip, score, hostile, sqli, verdict, raison, banni, date_enquete, date_ban FROM resultats" + where, args
    ).fetchall()
    if tri == "score":
        rows.sort(key=lambda r: (-r[1], _cle_ip(r[0])))
    elif tri == "date":
        rows.sort(key=lambda r: (r[7], _cle_ip(r[0])), reverse=True)
    elif tri == "ip":
        rows.sort(key=lambda r: _cle_ip(r[0]))
    else:
        rows.sort(key=lambda r: (r[4], -r[1], _cle_ip(r[0])))
    if inverse:
        rows.reverse()
    return rows


def _couleur(score, seuil, actif):
    if not actif:
        return "", ""
    if score >= seuil:
        return "\x1b[1;31m", "\x1b[0m"
    if score > 0:
        return "\x1b[1;33m", "\x1b[0m"
    return "\x1b[1;32m", "\x1b[0m"


def texte(rows, lang="fr", couleur=False, seuil=3, largeur=0):
    """Text table, aligned, with a header in the chosen language. largeur > 0: each line is cut to that many columns."""
    t = TEXTS.get(lang, TEXTS["fr"])
    if not rows:
        return t["empty"] + "\n"
    entetes = (t["ip"], t["score"], t["verdict"], t["sqli"], t["hostile"], t["banned"], t["date"], t["date_ban"], t["reason"])
    corps = []
    for ip, score, hostile, sqli, verdict, raison, banni, date_enq, date_ban in rows:
        deb, fin = _couleur(score, seuil, couleur)
        corps.append((ip, "%s%d%s" % (deb, score, fin), verdict, str(sqli), str(hostile),
                      t["yes"] if banni else t["no"], date_enq, date_ban or "-", raison or "-"))
    largeurs = [max(len(str(e)), *(len(_sans_couleur(c[i])) for c in corps)) for i, e in enumerate(entetes)]
    sortie = io.StringIO()
    sortie.write(_tronquer("  ".join(e.ljust(largeurs[i]) for i, e in enumerate(entetes)).rstrip(), largeur) + "\n")
    for c in corps:
        cellules = []
        for i, val in enumerate(c):
            pad = largeurs[i] - len(_sans_couleur(val))
            cellules.append(val + " " * pad)
        sortie.write(_tronquer("  ".join(cellules).rstrip(), largeur) + "\n")
    sortie.write("\n" + t["count"].format(n=len(rows)) + "\n")
    return sortie.getvalue()


def _tronquer(ligne, largeur):
    """Cut a line to largeur visible columns (escape sequences are not counted); largeur <= 0: no cut.

    A cut line ends with "..."; when the line has colours, a colour reset comes first so the colour does not leak.
    """
    if largeur <= 0 or len(_sans_couleur(ligne)) <= largeur:
        return ligne
    garde = max(largeur - 3, 0)
    sortie, visibles, i = [], 0, 0
    while i < len(ligne) and visibles < garde:
        if ligne[i] == "\x1b":
            fin = ligne.find("m", i)
            fin = len(ligne) if fin < 0 else fin + 1
            sortie.append(ligne[i:fin])
            i = fin
            continue
        sortie.append(ligne[i])
        visibles += 1
        i += 1
    reset = "\x1b[0m" if "\x1b" in ligne else ""
    return "".join(sortie) + reset + "..."


def _sans_couleur(texte_):
    out, saute = [], False
    for ch in str(texte_):
        if ch == "\x1b":
            saute = True
        elif saute:
            if ch == "m":
                saute = False
        else:
            out.append(ch)
    return "".join(out)


def csv_texte(rows):
    """CSV with English headers (machine-readable), comma separated, with a header line."""
    sortie = io.StringIO()
    w = csv.writer(sortie)
    w.writerow(["ip", "score", "hostile", "sqli", "verdict", "reason", "banned", "date_investigation", "date_ban"])
    for ip, score, hostile, sqli, verdict, raison, banni, date_enq, date_ban in rows:
        w.writerow([ip, score, hostile, sqli, verdict, raison, int(bool(banni)), date_enq, date_ban])
    return sortie.getvalue()


# 1.2: options in English; the old French names stay accepted (callers and scripts written before 1.2), never shown in the help.
OLD_OPTIONS = {"--tableau": "--table", "--ecrire": "--write", "--marquer": "--mark", "--lire": "--read", "--rapport": "--save-report",
               "--lire-rapport": "--read-report", "--purger": "--purge", "--chemin": "--path", "--max-heures": "--max-hours",
               "--version-programme": "--program-version", "--largeur": "--width", "--seuil": "--threshold"}


def english_options(argv):
    """1.2: the old French option names (also --name=value) replaced by the English ones; the value "texte" of --format becomes "text"."""
    out = []
    for arg in argv:
        name, eq, value = arg.partition("=")
        out.append(OLD_OPTIONS.get(name, name) + eq + value if name.startswith("--") else arg)
    return ["text" if a == "texte" and i and out[i - 1] == "--format" else ("--format=text" if a == "--format=texte" else a)
            for i, a in enumerate(out)]


def _colors(program):
    """Colors on the standard output: the choice of the program that starts this one, NO_COLOR, COLOR, the terminal (apps/_color.py)."""
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location("_color", os.path.join(os.path.dirname(os.path.abspath(__file__)), "_color.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.enabled(program, argv=[])
    except (OSError, ImportError):
        return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def main(argv=None):
    argv = english_options(sys.argv[1:] if argv is None else argv)
    p = argparse.ArgumentParser(prog="_resultats_ip.py", add_help=True)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--table", dest="tableau", action="store_true", help="show the table")
    g.add_argument("--write", dest="ecrire", nargs="+", metavar=("IP", "ARG"), help="IP SCORE HOSTILE SQLI VERDICT [REASON]")
    g.add_argument("--mark", dest="marquer", nargs="+", metavar=("IP", "STATE"), help="IP banni|leve [DATE]")
    g.add_argument("--read", dest="lire", metavar="IP", help="last result of an address (verdict, reason, score, date), if recent enough")
    g.add_argument("--save-report", dest="rapport", nargs=2, metavar=("IP", "FILE"), help="save the full report (file) of the last investigation of the address")
    g.add_argument("--read-report", dest="lire_rapport", metavar="IP", help="show the full report saved for the address, if recent enough")
    g.add_argument("--purge", dest="purger", nargs="?", const=RETENTION_DAYS, type=int, metavar="DAYS")
    g.add_argument("--path", dest="chemin", action="store_true")
    p.add_argument("--format", choices=("text", "csv"), default="text")
    p.add_argument("--lang", choices=("fr", "en"), default="en" if os.environ.get("LANG", "").startswith("en") else "fr")
    p.add_argument("--min-score", metavar="N", type=int, default=None)
    p.add_argument("--max-hours", dest="max_heures", metavar="HOURS", type=float, default=24.0, help="with --read: maximum age of the result, in hours")
    p.add_argument("--program-version", dest="version_programme", metavar="VERSION", default="", help="with --read: version of the program that made the investigation")
    p.add_argument("--width", dest="largeur", metavar="COLUMNS", type=int, default=0, help="with --table as text: number of columns (0: no cut)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--threshold", dest="seuil", metavar="N", type=int, default=3, help="ban threshold (red colour)")
    p.add_argument("--sort", choices=SORTS, default="score")
    p.add_argument("--verdict", default=None)
    p.add_argument("--version", action="version", version="_resultats_ip.py version " + __version__)
    args = p.parse_args(argv)

    base = chemin()
    if args.chemin:
        print(base or "off")
        return 0
    conn = ouvrir(base)
    if conn is None:
        print("resultats-ip : base indisponible (%s)" % (base or "désactivée"), file=sys.stderr)
        return 1
    try:
        if args.ecrire:
            if len(args.ecrire) < 5:
                print("usage : --ecrire IP SCORE HOSTILE SQLI VERDICT [RAISON]", file=sys.stderr)
                return 2
            ip, score, hostile, sqli, verdict = args.ecrire[:5]
            raison = args.ecrire[5] if len(args.ecrire) > 5 else ""
            version = args.ecrire[6] if len(args.ecrire) > 6 else ""
            ecrire(conn, ip, score, hostile, sqli, verdict, raison, version)
        elif args.marquer:
            if len(args.marquer) < 2 or args.marquer[1] not in ("banni", "leve"):
                print("usage : --marquer IP banni|leve [DATE]", file=sys.stderr)
                return 2
            marquer(conn, args.marquer[0], args.marquer[1], args.marquer[2] if len(args.marquer) > 2 else None)
        elif args.lire:
            row = lire(conn, args.lire, args.max_heures, args.version_programme)
            if row:
                sys.stdout.write("\x1f".join(str(x).replace("\x1f", " ").replace("\n", " ") for x in row) + "\n")
        elif args.rapport:
            with open(args.rapport[1], encoding="utf-8", errors="replace") as f:
                ecrire_rapport(conn, args.rapport[0], f.read())
        elif args.lire_rapport:
            texte_rapport = lire_rapport(conn, args.lire_rapport, args.max_heures, args.version_programme)
            if texte_rapport:
                sys.stdout.write(texte_rapport)
        elif args.purger is not None:
            print(purger(conn, args.purger))
        elif args.tableau:
            rows = lignes(conn, args.sort, args.reverse, args.verdict, args.min_score)
            if args.format == "csv":
                sys.stdout.write(csv_texte(rows))
            else:
                couleur = not args.no_color and _colors("nginx-log-audit")
                sys.stdout.write(texte(rows, args.lang, couleur, args.seuil, args.largeur))
        else:
            p.print_help()
    except (sqlite3.Error, ValueError) as e:
        print("resultats-ip : %s" % e, file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
