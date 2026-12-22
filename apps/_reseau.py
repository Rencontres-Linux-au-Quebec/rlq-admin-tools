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
# _reseau.py - OWNER of an IP address block (RDAP, otherwise whois): registered organization or network name, range, country, abuse
# report address. Not necessarily an ISP: host, cloud, search engine, company; all the addresses of the block have the same one.
# RDAP (whois successor, JSON response) queried via https://rdap.org, which redirects to the right registry
# (ARIN, RIPE, LACNIC, APNIC, AFRINIC); otherwise the whois command. Only the requested address is sent.
# Used by nginx-log-audit.sh (--investigate) and app-log-live.py.
#
#
# Usage (normalement appele par les programmes de la suite) :
#   python3 apps/_reseau.py IP            titulaire, reseau, plage, pays, abus (lisible)
#   python3 apps/_reseau.py --raw IP      une ligne, champs separes par le caractere 0x1f (pour les scripts bash)
#   python3 apps/_reseau.py --version

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

__version__ = "1.6.20261222.070715"

VERBOSE = False     # --verbose : chaque commande externe (curl, wget, whois) est affichee avant son execution
SEP = "\x1f"
CHAMPS = ("organisation", "reseau", "plage", "pays", "abus", "registre", "source")
WHOIS_CHAMPS = {"organisation": r"OrgName|org-name|owner|descr", "reseau": r"NetName|netname",
                "plage": r"CIDR|inetnum|NetRange|inet6num", "pays": r"Country", "abus": r"OrgAbuseEmail|abuse-mailbox"}

# 1.6: a registry asked about a block of ANOTHER registry (blocks moved between registries, old blocks) does not say "unknown": it answers with a
# placeholder, or with its own name. RIPE: netname NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK, "IPv4 address block not managed by the RIPE NCC", country
# "EU # Country is really world wide". It is not the owner: the other registries are asked, and it is never stored. Same rule in apps/_cache_ip.py.
PLACEHOLDER_RE = re.compile(r"NON-RIPE-NCC-MANAGED|not managed by the RIPE|^IANA-(?:NETBLOCK|BLK)|^(?:RIPE Network Coordination Cent|Asia Pacific Network Information Cent|"
                            r"Latin American and Caribbean IP address|African Network Information Cent)", re.I)
OTHER_REGISTRIES = ("whois.arin.net", "whois.apnic.net", "whois.lacnic.net", "whois.afrinic.net")


def is_placeholder(r):
    """1.6: True when the answer names no owner, only a registry that does not manage the block."""
    return any(PLACEHOLDER_RE.search(r.get(c) or "") for c in ("organisation", "reseau"))


def country_code(text):
    """1.6: the two-letter code at the start of the field ("CA", "NL # comment"); "" for anything else."""
    m = re.match(r"([A-Za-z]{2})(?![A-Za-z])", (text or "").strip())
    return m.group(1).upper() if m else ""


def lancer(cmd, delai):
    """Sortie standard d'une commande ; chaine vide si absente, en echec ou trop longue."""
    if VERBOSE:
        print("+ " + " ".join(cmd), file=sys.stderr)
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                           timeout=delai + 2, universal_newlines=True, errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout if r.returncode == 0 else ""


def _vcard(entite, champ):
    for x in (entite.get("vcardArray") or [None, []])[1]:
        if x and x[0] == champ:
            v = x[3]
            return " ".join(v) if isinstance(v, list) else str(v)
    return ""


def _entites(entite):
    for x in entite.get("entities") or []:
        yield x
        yield from _entites(x)


def lire_rdap(texte):
    """Champs d'une reponse RDAP (JSON) ; None si illisible."""
    try:
        d = json.loads(texte)
        # 1.5 : the registrant organisation first (role registrant, kind org), then another registrant, then the administrative
        # contact. Before, the first entity with role administrative won: a group « Admin » (RIPE) hid the real owner.
        orga_titulaire = titulaire = administratif = abus = ""
        for e in _entites(d):
            roles = e.get("roles") or []
            if "registrant" in roles and not orga_titulaire and _vcard(e, "kind") == "org":
                orga_titulaire = _vcard(e, "fn")
            elif "registrant" in roles and not titulaire:
                titulaire = _vcard(e, "fn")
            elif "administrative" in roles and not administratif:
                administratif = _vcard(e, "fn")
            if not abus and "abuse" in roles:
                abus = _vcard(e, "email")
        organisation = orga_titulaire or titulaire or administratif
        cidrs = ["%s/%s" % (c.get("v4prefix") or c.get("v6prefix"), c.get("length")) for c in d.get("cidr0_cidrs") or []]
        plage = ", ".join(cidrs) or " - ".join(x for x in (d.get("startAddress"), d.get("endAddress")) if x)
        return {"organisation": organisation, "reseau": d.get("name") or "", "plage": plage,
                "pays": country_code(d.get("country")), "abus": abus, "registre": d.get("port43") or "", "source": "RDAP"}
    except (ValueError, AttributeError, TypeError, IndexError):
        return None


def lire_whois(texte):
    r = {"registre": "", "source": "whois"}
    for champ, noms in WHOIS_CHAMPS.items():
        m = re.search(r"(?im)^(?:%s):[ \t]*(.+)$" % noms, texte)
        r[champ] = m.group(1).strip() if m else ""
    r["pays"] = country_code(r["pays"])
    return r


def ouvrir_cache(cache):
    """« auto » : le cache par défaut (apps/_cache_ip.py, selon NGINX_TOOLS_IP_CACHE) ; None : aucun cache ; un objet Cache : tel quel.
    Jamais d'exception : composant absent ou cache inutilisable = pas de cache."""
    if cache != "auto":
        return cache if cache is not None and getattr(cache, "actif", False) else None
    try:
        chemin = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_cache_ip.py")
        spec = importlib.util.spec_from_file_location("_cache_ip", chemin)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        c = module.ouvrir()
        return c if c.actif else None
    except (OSError, AttributeError, ImportError):
        return None


def fournisseur(ip, delai=10, cache="auto"):
    """{organisation, reseau, plage, pays, abus, registre, source} ou None (ni rdap.org joignable, ni whois). Le résultat est mémorisé 90 jours
    dans le cache des adresses (apps/_cache_ip.py) : une adresse n'est demandée qu'une fois ; un ÉCHEC n'est jamais mémorisé."""
    c = ouvrir_cache(cache)
    if c is not None:
        memorise = c.rdap(ip)
        if memorise:
            if VERBOSE:
                print(f"+ (cache des adresses) propriétaire du bloc de {ip} : {memorise['organisation'] or memorise['reseau']}", file=sys.stderr)
            return memorise
    r = _interroger(ip, delai)
    if r is not None and c is not None:
        c.ecrire_rdap(ip, r)
    return r


def _interroger(ip, delai):
    texte = ""
    if shutil.which("curl"):
        texte = lancer(["curl", "-fsSL", "--max-time", str(delai), "-H", "Accept: application/rdap+json",
                        "https://rdap.org/ip/" + ip], delai)
    elif shutil.which("wget"):
        texte = lancer(["wget", "-qO-", "--timeout=%d" % delai, "https://rdap.org/ip/" + ip], delai)
    r = lire_rdap(texte) if texte else None
    if (r is None or is_placeholder(r)) and shutil.which("whois"):
        r = lire_whois(lancer(["whois", ip], delai))
        for server in OTHER_REGISTRIES if is_placeholder(r) else ():
            r = lire_whois(lancer(["whois", "-h", server, ip], min(delai, 5)))
            if (r["organisation"] or r["reseau"]) and not is_placeholder(r):
                r["registre"] = server
                break
    if r is None or is_placeholder(r) or not (r["organisation"] or r["reseau"] or r["plage"]):
        return None
    return r


def main():
    p = argparse.ArgumentParser(description="Propriétaire du bloc d'adresses (RDAP, sinon whois) d'une adresse IP.")
    p.add_argument("ip", nargs="?", help="adresse IP")
    p.add_argument("--no-cache", action="store_true", help="Ne lit ni n'écrit le cache des adresses (apps/_cache_ip.py)")
    p.add_argument("--raw", action="store_true", help="Une ligne, champs séparés par le caractère 0x1f (pour bash)")
    p.add_argument("-v", "--verbose", action="store_true", help="Affiche chaque commande externe exécutée")
    p.add_argument("--version", action="version", version=f"_reseau.py version {__version__}")
    a = p.parse_args()
    global VERBOSE
    VERBOSE = a.verbose
    if not a.ip or not re.fullmatch(r"[0-9a-fA-F:.]+", a.ip):
        p.error("une adresse IP est attendue")
    r = fournisseur(a.ip, cache=None if a.no_cache else "auto")
    if a.raw:
        if r:
            print(SEP.join(r[c].replace(SEP, " ").replace("\n", " ") for c in CHAMPS))
        return 0 if r else 1
    if not r:
        print("Propriétaire du bloc d'adresses : inconnu (ni rdap.org joignable par curl/wget, ni commande whois)")
        return 1
    print(f"Propriétaire du bloc d'adresses : {r['organisation'] or r['reseau']} ({'organisation' if r['organisation'] else 'nom du réseau'})"
          + (f" — pays {r['pays']}" if r["pays"] else ""))
    print(f"  réseau {r['reseau'] or '?'}" + (f" ({r['plage']})" if r["plage"] else "")
          + f" — source {r['source']}" + (f" ({r['registre']})" if r["registre"] else ""))
    if r["abus"]:
        print(f"  signalement d'abus : {r['abus']}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
