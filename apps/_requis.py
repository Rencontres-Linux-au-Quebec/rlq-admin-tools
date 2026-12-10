#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Missing software of a program: checked at startup, installed after a question (rule of the repository, 2026-12-09).

  python3 apps/_requis.py --program NAME [--lang fr|en] COMMAND:PACKAGE[:REASON] ...    (REASON: "french|english" or one text)

  Each COMMAND absent from the PATH (and from /usr/sbin, /sbin) is reported with its Debian PACKAGE:
  - root, in a terminal: ONE question for all the missing packages ([o/N] / [y/N]); yes -> apt-get install -y (apt-get update, then
    one more try, if a package is unknown); no -> the refusal is remembered 30 days per package (no question at every start);
  - without a terminal (cron, systemd timer) or without root: one line with the exact command, at most once a day per program;
  - NGINX_TOOLS_INSTALL=no (or NGINX_TOOLS_TESTS set): nothing at all (the test suite sets both); without apt-get: the list of the missing packages only.
  The program goes on in every case: a missing tool only disables what needs it (each program already says so).
  Exit code: 0 (always, so that a caller never stops because of this check).

  Bash programs: apps/_requis.sh (requis_verifier PROGRAM "COMMAND:PACKAGE:REASON"...). Python programs: verifier(program, needs, lang).
"""
import os
import shutil
import subprocess
import sys
import time

__version__ = "1.1.20261209.214528"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REFUS_JOURS = 30                     # a "no" is remembered this many days per package
RAPPEL_HEURES = 24                   # without a terminal: the line with the command at most once in this many hours, per program
EXTRA_PATH = ("/usr/local/sbin", "/usr/sbin", "/sbin")

TEXTES = {
    "fr": {"absent": "Logiciel manquant pour {prog} : {liste}.",
           "question": "Installer maintenant ({cmd}) ? [o/N] ",
           "oui": ("o", "oui", "y", "yes"),
           "installe": "[OK] installé : {pkgs}",
           "echec": "[FAIL] installation en échec ({cmd}) : {err}",
           "refus": "[i] non installé (question reposée dans {jours} jours) ; à la main : {cmd}",
           "sans_root": "[ATTN] {liste} manquant(s) ; pour les installer : sudo {cmd}",
           "sans_terminal": "[ATTN] {liste} manquant(s) ; pour les installer : {cmd}",
           "sans_apt": "[ATTN] {liste} manquant(s) ; apt-get absent : les installer avec le gestionnaire de paquets du système",
           "pour": "pour"},
    "en": {"absent": "Missing software for {prog}: {liste}.",
           "question": "Install now ({cmd})? [y/N] ",
           "oui": ("y", "yes", "o", "oui"),
           "installe": "[OK] installed: {pkgs}",
           "echec": "[FAIL] installation failed ({cmd}): {err}",
           "refus": "[i] not installed (asked again in {jours} days); by hand: {cmd}",
           "sans_root": "[ATTN] {liste} missing; to install: sudo {cmd}",
           "sans_terminal": "[ATTN] {liste} missing; to install: {cmd}",
           "sans_apt": "[ATTN] {liste} missing; no apt-get: install them with the package manager of the system",
           "pour": "for"},
}


def langue(lang=None):
    """fr or en: --lang of the caller, else the language of the translator / of the tools, else the environment (apps/_i18n.py)."""
    if lang in ("fr", "en"):
        return lang
    for v in ("NGINX_TOOLS_I18N_LANGUE", "NGINX_TOOLS_LANG"):
        if os.environ.get(v, "")[:2] in ("fr", "en"):
            return os.environ[v][:2]
    try:
        sys.path.insert(0, SCRIPT_DIR)
        import _i18n
        return _i18n.langue(argv=[])
    except Exception:
        return "fr"


def present(commande):
    """True when the command is found in the PATH or in the sbin folders (a non-root PATH often lacks them)."""
    if shutil.which(commande):
        return True
    return any(os.access(os.path.join(d, commande), os.X_OK) for d in EXTRA_PATH)


def dossier_etat():
    """Folder of the remembered refusals and reminders (root: /var/lib/nginx-tools, else ~/.cache/nginx-tools); NGINX_TOOLS_REQUIS_DIR: tests."""
    d = os.environ.get("NGINX_TOOLS_REQUIS_DIR") or ("/var/lib/nginx-tools" if os.geteuid() == 0 else os.path.join(os.path.expanduser("~"), ".cache", "nginx-tools"))
    return d


def _lire_refus():
    chemin = os.path.join(dossier_etat(), "requis-refus.tsv")
    refus = {}
    try:
        with open(chemin, encoding="utf-8") as f:
            for ligne in f:
                paquet, _, quand = ligne.strip().partition("\t")
                if paquet and quand.isdigit():
                    refus[paquet] = int(quand)
    except OSError:
        pass
    return refus


def _ecrire_refus(paquets):
    refus = _lire_refus()
    maintenant = int(time.time())
    refus.update({p: maintenant for p in paquets})
    try:
        os.makedirs(dossier_etat(), exist_ok=True)
        with open(os.path.join(dossier_etat(), "requis-refus.tsv"), "w", encoding="utf-8") as f:
            f.writelines(f"{p}\t{t}\n" for p, t in sorted(refus.items()))
    except OSError:
        pass


def _rappel_du(programme):
    """Without a terminal: True at most once per RAPPEL_HEURES per program (the timestamp file is touched)."""
    chemin = os.path.join(dossier_etat(), f"requis-rappel-{programme}")
    try:
        if time.time() - os.path.getmtime(chemin) < RAPPEL_HEURES * 3600:
            return False
    except OSError:
        pass
    try:
        os.makedirs(dossier_etat(), exist_ok=True)
        with open(chemin, "w", encoding="utf-8"):
            pass
    except OSError:
        pass
    return True


class Terminal:
    """Question and answer on a terminal file descriptor. Not open("/dev/tty", "r+"): Python refuses that mode on a terminal
    (io.UnsupportedOperation: not seekable), so the question never appeared. Two file objects share the descriptor."""

    def __init__(self, fd):
        self._fd = fd
        self._lecture = os.fdopen(os.dup(fd), "r", encoding="utf-8", errors="replace")
        self._ecriture = os.fdopen(os.dup(fd), "w", encoding="utf-8", errors="replace")

    @classmethod
    def ouvrir(cls):
        """The controlling terminal (/dev/tty), or None when there is none (cron, ssh without -t, no terminal)."""
        try:
            fd = os.open("/dev/tty", os.O_RDWR)
        except OSError:
            return None
        return cls(fd)

    def write(self, texte):
        self._ecriture.write(texte)

    def flush(self):
        self._ecriture.flush()

    def readline(self):
        return self._lecture.readline()

    def close(self):
        for f in (self._lecture, self._ecriture):
            try:
                f.close()
            except OSError:
                pass
        try:
            os.close(self._fd)
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _terminal():
    """The terminal of the user (read and write), or None: the question never goes through a pipe (bash programs run behind the translator)."""
    if not sys.stdin.isatty():
        return None
    return Terminal.ouvrir()


def _apt(paquets):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    cmd = ["apt-get", "install", "-y", "-q", *paquets]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if r.returncode != 0 and "Unable to locate package" in (r.stderr + r.stdout):
        subprocess.run(["apt-get", "update", "-q"], capture_output=True, text=True, env=env)
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return r


def verifier(programme, besoins, lang=None, sortie=None):
    """besoins: [(command, package, reason)]. Prints its lines on `sortie` (default: standard error). Never raises."""
    try:
        return _verifier(programme, besoins, lang, sortie or sys.stderr)
    except Exception:                       # this check must never stop a program
        return 0


def _verifier(programme, besoins, lang, sortie):
    if os.environ.get("NGINX_TOOLS_INSTALL", "").lower() in ("no", "non", "0", "off") or os.environ.get("NGINX_TOOLS_TESTS"):
        return 0
    manquants = [(c, p, r) for c, p, r in besoins if not present(c)]
    if not manquants:
        return 0
    code = langue(lang)
    t = TEXTES[code]
    # REASON may be "french|english": the part of the display language
    manquants = [(c, p, (r.split("|", 1)[0 if code == "fr" else 1] if "|" in r else r)) for c, p, r in manquants]
    paquets = sorted({p for _, p, _ in manquants})
    liste = ", ".join(f"{c} ({p}{(' : ' if t is TEXTES['fr'] else ': ') + r if r else ''})" for c, p, r in manquants)
    cmd = "apt-get install -y " + " ".join(paquets)
    if not present("apt-get"):
        if _rappel_du(programme):
            print(t["sans_apt"].format(liste=liste), file=sortie)
        return 0
    if os.geteuid() != 0:
        if _rappel_du(programme):
            print(t["sans_root"].format(liste=liste, cmd=cmd), file=sortie)
        return 0
    tty = _terminal()
    if tty is None:
        if _rappel_du(programme):
            print(t["sans_terminal"].format(liste=liste, cmd=cmd), file=sortie)
        return 0
    refus = _lire_refus()
    a_demander = [p for p in paquets if time.time() - refus.get(p, 0) > REFUS_JOURS * 86400]
    if not a_demander:
        return 0
    cmd = "apt-get install -y " + " ".join(a_demander)
    with tty:
        tty.write(t["absent"].format(prog=programme, liste=liste) + "\n" + t["question"].format(cmd=cmd))
        tty.flush()
        reponse = tty.readline().strip().lower()
        if reponse not in t["oui"]:
            _ecrire_refus(a_demander)
            tty.write(t["refus"].format(jours=REFUS_JOURS, cmd=cmd) + "\n")
            return 0
        r = _apt(a_demander)
        if r.returncode == 0:
            tty.write(t["installe"].format(pkgs=" ".join(a_demander)) + "\n")
        else:
            err = ((r.stderr or r.stdout).strip().splitlines() or ["?"])[-1][:200]
            tty.write(t["echec"].format(cmd=cmd, err=err) + "\n")
    return 0


def main(argv):
    if argv[1:2] == ["--version"]:
        print(f"_requis.py version {__version__}")
        return 0
    programme, lang, besoins, reste = "?", None, [], argv[1:]
    while reste:
        a = reste.pop(0)
        if a == "--program" and reste:
            programme = reste.pop(0)
        elif a == "--lang" and reste:
            lang = reste.pop(0)
        elif ":" in a:
            commande, paquet, raison = (a.split(":", 2) + [""])[:3]
            besoins.append((commande, paquet, raison))
    return verifier(programme, besoins, lang)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
