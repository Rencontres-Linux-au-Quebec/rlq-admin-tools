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
  - NGINX_TOOLS_INSTALL=no (or NGINX_TOOLS_TESTS set): nothing at all (the test suite sets both).
  Other distributions: dnf (Fedora, RHEL), zypper (openSUSE) and pacman (Arch) are used in the same way, with the package names of
  apps/_requis-packages.tsv. A package without a known name there, or an unknown package manager: the list of the missing software only.
  The program goes on in every case: a missing tool only disables what needs it (each program already says so).
  Exit code: 0 (always, so that a caller never stops because of this check).

  Bash programs: apps/_requis.sh (requis_verifier PROGRAM "COMMAND:PACKAGE:REASON"...). Python programs: verifier(program, needs, lang).
"""
import os
import shutil
import subprocess
import sys
import time

__version__ = "1.3.20261230.220434"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REFUS_JOURS = 30                     # a "no" is remembered this many days per package
RAPPEL_HEURES = 24                   # without a terminal: the line with the command at most once in this many hours, per program
PAQUETS_TSV = os.path.join(SCRIPT_DIR, "_requis-packages.tsv")
OSTREE = "/run/ostree-booted"        # Fedora Silverblue and the like: the system is read-only, dnf cannot install there
# Install command of each package manager, in the order they are looked for when /etc/os-release does not tell.
INSTALLER = {"apt-get": ["apt-get", "install", "-y"], "dnf": ["dnf", "install", "-y"], "zypper": ["zypper", "--non-interactive", "install"],
             "pacman": ["pacman", "-S", "--needed", "--noconfirm"]}
FAMILLES = {"debian": "apt-get", "ubuntu": "apt-get", "fedora": "dnf", "rhel": "dnf", "centos": "dnf", "suse": "zypper", "opensuse": "zypper",
            "arch": "pacman"}
EXTRA_PATH = ("/usr/local/sbin", "/usr/sbin", "/sbin")

TEXTES = {
    "fr": {"absent": "Logiciel manquant pour {prog} : {liste}.",
           "question": "Installer maintenant ({cmd}) ? [o/N] ",
           "oui": ("o", "oui", "y", "yes"),
           "installe": "[OK] installé : {pkgs}",
           "echec": "[FAIL] installation en échec ({cmd}) : {err}",
           "a_jour": "[ATTN] mettre d'abord le système à jour (pacman -Syu), puis réessayer",
           "refus": "[i] non installé (question reposée dans {jours} jours) ; à la main : {cmd}",
           "sans_root": "[ATTN] {liste} manquant(s) ; pour les installer : sudo {cmd}",
           "sans_terminal": "[ATTN] {liste} manquant(s) ; pour les installer : {cmd}",
           "sans_apt": "[ATTN] {liste} manquant(s) : à installer avec les outils de la distribution",
           "pour": "pour"},
    "en": {"absent": "Missing software for {prog}: {liste}.",
           "question": "Install now ({cmd})? [y/N] ",
           "oui": ("y", "yes", "o", "oui"),
           "installe": "[OK] installed: {pkgs}",
           "echec": "[FAIL] installation failed ({cmd}): {err}",
           "a_jour": "[ATTN] update the system first (pacman -Syu), then try again",
           "refus": "[i] not installed (asked again in {jours} days); by hand: {cmd}",
           "sans_root": "[ATTN] {liste} missing; to install: sudo {cmd}",
           "sans_terminal": "[ATTN] {liste} missing; to install: {cmd}",
           "sans_apt": "[ATTN] {liste} missing: install with the tools of the distribution",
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


def gestionnaire():
    """Package manager: the one of the distribution (ID, then ID_LIKE of os-release), else the first one found; None: unknown or read-only system.
    os-release first: Fedora and Arch also have an apt package. Same rule in apps/_requis.sh (requis_gestionnaire)."""
    if os.path.exists(OSTREE):
        return None
    champs = {}
    try:
        with open(os.environ.get("NGINX_TOOLS_OS_RELEASE") or "/etc/os-release", encoding="utf-8", errors="replace") as f:
            for ligne in f:
                cle, _, valeur = ligne.strip().partition("=")
                champs[cle] = valeur.strip("\"'")
    except OSError:
        pass
    for mot in (champs.get("ID", "") + " " + champs.get("ID_LIKE", "")).lower().split():
        g = FAMILLES.get(mot.split("-")[0])
        if g and present(g):
            return g
    return next((g for g in INSTALLER if present(g)), None)


def paquets_de(paquet, g):
    """Packages of the manager g for a Debian package: a list (empty: nothing in the repositories), or None when the name is not known."""
    if g == "apt-get":
        return [paquet]
    if g is None:
        return None
    try:
        with open(PAQUETS_TSV, encoding="utf-8") as f:
            for ligne in f:
                champs = ligne.rstrip("\n").split("\t")
                if champs[0] == paquet and len(champs) == 4:
                    noms = champs[("dnf", "zypper", "pacman").index(g) + 1]
                    return [] if noms == "-" else noms.split()
    except OSError:
        pass
    return None


def commande(*paquets):
    """The command that installs these Debian packages here, for a message ("dnf install -y GeoIP"); "" when it is not known."""
    g, noms = gestionnaire(), []
    for p in paquets:
        for nom in paquets_de(p, g) or []:
            if nom not in noms:
                noms.append(nom)
    return " ".join(INSTALLER[g] + noms) if noms else ""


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


def _installer(g, paquets):
    """Installs with the manager g; returncode 0: done."""
    if g == "apt-get":
        return _apt(paquets)
    r = subprocess.run([*INSTALLER[g], *paquets], capture_output=True, text=True, env=dict(os.environ, LC_ALL="C"), stdin=subprocess.DEVNULL)
    if g == "zypper" and r.returncode in (102, 103):         # installed; a restart of the system or of zypper is advised
        r.returncode = 0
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
    g = gestionnaire()
    connus, inconnus = [], []
    for c, p, r in manquants:
        noms = paquets_de(p, g)
        if noms is None:
            inconnus.append((c, p, r))
        elif noms:                          # empty: nothing in the repositories, the program itself tells what to do
            connus.append((c, noms, r))

    def en_liste(besoins_):
        return ", ".join(f"{c} ({p}{(' : ' if code == 'fr' else ': ') + r if r else ''})" for c, p, r in besoins_)

    if inconnus and _rappel_du(programme + "-autres"):
        print(t["sans_apt"].format(liste=en_liste(inconnus)), file=sortie)
    if not connus:
        return 0
    paquets = sorted({p for _, noms, _ in connus for p in noms})
    liste = en_liste([(c, " ".join(noms), r) for c, noms, r in connus])
    prefixe = " ".join(INSTALLER[g]) + " "
    cmd = prefixe + " ".join(paquets)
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
    cmd = prefixe + " ".join(a_demander)
    with tty:
        tty.write(t["absent"].format(prog=programme, liste=liste) + "\n" + t["question"].format(cmd=cmd))
        tty.flush()
        reponse = tty.readline().strip().lower()
        if reponse not in t["oui"]:
            _ecrire_refus(a_demander)
            tty.write(t["refus"].format(jours=REFUS_JOURS, cmd=cmd) + "\n")
            return 0
        r = _installer(g, a_demander)
        if r.returncode == 0:
            tty.write(t["installe"].format(pkgs=" ".join(a_demander)) + "\n")
        else:
            err = ((r.stderr or r.stdout).strip().splitlines() or ["?"])[-1][:200]
            tty.write(t["echec"].format(cmd=cmd, err=err) + "\n")
            if g == "pacman":               # old package lists: Arch does not support an installation without the full update
                tty.write(t["a_jour"] + "\n")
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
