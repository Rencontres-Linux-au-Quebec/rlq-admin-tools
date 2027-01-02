#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# nginx-log-audit.sh - quick audit of nginx blocks (bad-bot, method, traversal, 429, 5xx, upstream errors,
# catch-all) + statistiques de type goaccess + verification cible d'une IP.
#
#
# Usage : nginx-log-audit.sh [dev|lab|prod] [-v|--verbose] [--ip ADRESSE] [--history-active] [--history-all] [--stats] [--last HEURES]
#                            [--details] [--fail2ban] [--ban IP [--yes] [--reason TEXT]] [--unban IP] [--ban-history] [--investigate IP [IP...]] [--evidence IP]
#                            [--ban-days N] [--ban-days-hosting N] [--ban-days-isp N] [--ban-days-other N] [--ban-days-vpn N] [--unban-expired]
#                            [--unban-check] [--unban-cdn] [--unban-recommended] [--ban-threshold N] [--bloc-env-min N] [--page-burst N] [--parallel-threshold N] [--no-prompt] [--version]
#                            [--changelog]
#   - [dev|lab|prod]  : optional, auto-detected from the files present in /var/log/nginx/.
#   - -v/--verbose    : affiche aussi la commande shell exacte utilisee pour chaque verification.
#   - --ip ADDRESS    : dedicated section that searches this precise IP in the logs (complete file, not the delta).
#   - --history-active          : reaffiche TOUT l'historique du fichier (ignore la position memorisee), puis remet la
#                        up-to-date position - the following calls become incremental again from now on.
#   - --history-all      : comme --history-active, mais fusionne D'ABORD tous les fichiers de log connus pour l'environnement
#                        chosen - active + rotations (.1, .2...) + compressed (.gz), decompressed on the fly -
#                        avant d'analyser l'ensemble comme un seul historique complet. Combinable avec --last
#                        to restrict this complete history to a recent time window (useful for
#                        confirmer si quelque chose de vu il y a des semaines se reproduit encore aujourd'hui).
#                        May take several seconds depending on the volume of compressed files present.
#   - --last HOURS    : restricts ALL the sections (including --stats) to the entries of the last HOURS hours,
#                        peu importe l'historique du fichier ou la position memorisee. Ne touche jamais la
#                        normal incremental position - a call without --last restarts exactly where it was.
#   - --stats         : ajoute des statistiques generales sur le fichier complet (type goaccess), avec un accent
#                        on requests that would have been blocked (403/404/405/429/444) - useful to restart
#                        d'une vue d'ensemble plutot que ligne par ligne. Chaque ligne affiche aussi son % du total.
#   - --details       : with --stats, adds under each blocked path the responsible IPs (top 3).
#   - --fail2ban      : lists the IPs currently banned by fail2ban (all jails), with their reverse DNS - useful
#                        pour reperer un faux positif (ex. un vrai moteur de recherche banni par erreur). Affiche
#                        aussi les IP de la liste communautaire CrowdSec qui ont reellement ete bloquees (compteurs
#                        de sync-crowdsec-blocklist.sh --blocked ; 15 premieres, toutes avec --details ; root requis).
#   - --ban IP        : manual ban via firewall (ufw if present, otherwise iptables - same logic as
#                        nginx-hardening.sh). Requires root. Displays the number of known occurrences of this IP
#                        before asking for confirmation (skipped with --yes, useful in a script). Deliberately
#                        independent of the existing fail2ban jails: none of them watches the catch-all sensor,
#                        which is typically the justification for a manual ban by volume. Idempotent
#                        (never duplicates a rule already present).
#   - --unban IP      : (2.74) lifts EVERY ban of IP: manual firewall rule (ufw or iptables), the fail2ban jails that hold it (found by
#                        the program), the CrowdSec community list (ipset, and an exception in /etc/default/sync-crowdsec-blocklist.allow so that
#                        the next synchronisation does not block it again). Asks for confirmation like --ban (skipped with --yes).
#   - --ban-days N    : (2.73) duration in days of THIS ban, whatever the origin of the address (0 = no expiry). Without it, the duration
#                        depends on the origin: --ban-days-hosting (BAN_DAYS_HOSTING, default 30: hosting provider, cloud), --ban-days-isp
#                        (BAN_DAYS_ISP, default 30: access provider, address reassigned more often), --ban-days-other (BAN_DAYS_OTHER, default
#                        365: origin unknown), --ban-days-vpn (BAN_DAYS_VPN, default 7: VPN, Tor or relay exit, shared by many people).
#                        On a terminal, --ban also asks for the number of days (2.185; Enter = the default). The expiry date is written in bans.tsv (columns 6 and 7: expiry, origin).
#   - --repair-bans   : (2.175) does each ban really block? Order of the ufw rules, bans of fail2ban without a firewall rule; repairs after
#                        a confirmation (--yes: none). Called by nginx-hardening.sh; the order is also checked by --ban and --unban-expired.
#   - --unban-expired : (2.73) lifts the manual bans whose expiry date has passed (preview, then one question; --yes: none). A ban
#                        recorded before 2.73 gets its expiry date from its ban date and its origin, written once in bans.tsv. Run every
#                        day by /etc/cron.d/nginx-log-audit-expiry, written by --ban and --unban-expired (root).
#   - --yes           : saute la confirmation interactive de --ban ET --unban.
#   - --reason TEXT   : justification for --ban / --unban, recorded with the date and time in bans.tsv (2.40). Without --reason :
#                        asked at the keyboard (editable proposal: the evidence), automatic with --yes.
#   - --ban-history   : log of manual bans and lifts (date, time, IP, justification, origin), read-only.
#   - --investigate IP [IP...] : (2.78) ends with ANALYSE ET RECOMMANDATION (verdict, reasons, command); several addresses (IP1 IP2 or
#                        IP1,IP2): each one in turn, then a summary table and the commands to run. Type of address (VPN, Tor, relay,
#                        hosting) from apps/_vpn.py (2.75, 2.76).
#   - --investigate IP : enquete complete sur une IP dans TOUT l'historique disponible (journal actif, rotations et
#                        .gz) : preuves une par une, commandes equivalentes, score, puis proposition de bannissement
#                        avec confirmation. La section [10] du rapport normal fait la meme enquete, automatiquement,
#                        sur les IP les plus suspectes de la fenetre analysee (5 au maximum).
#                        Indices (1 point chacun) : rafale de pages distinctes en 10 s (assets exclus) ; outil de
#                        script declare (python-httpx, curl...) ; double identite (outil de script ET navigateur, ou
#                        plusieurs organisations de robots) ; recherche de fichiers sensibles (3+) ; taux d'erreurs
#                        eleve ; DNS inverse d'un hebergeur (AWS, OVH, Hetzner...) ; faux moteur de recherche (se dit
#                        Googlebot/Bingbot mais la double verification DNS echoue). Jamais proposes : l'equipe, les
#                        moteurs de recherche verifies, les IP deja bannies ou deja dans la liste CrowdSec, et les IP
#                        protegees : boucle locale, adresses du serveur (dont son IP publique, memorisee par le
#                        report), private networks (--ban refuses them), IPs of nginx "allow" rules (--ban warns).
#   - --unban-check   : re-evaluates each MANUAL ban in place (iptables "-s IP -j DROP", ufw "deny from";
#                        pas les bannissements temporaires de fail2ban) avec la logique ACTUELLE, sur tout l'historique
#                        (journal du site ET capteur catch-all, rotations et .gz compris) : URL demandees, indices,
#                        date of the ban if known, then verdict - lifting recommended (no sign of hostility, IP
#                        protegee, moteur verifie), bannissement justifie, ou aucune trace (decision manuelle). Propose
#                        la levee avec confirmation (terminal + root), sinon affiche la commande. Root requis.
#                        With more than 5 IPs to lift, a summary of those IPs is printed after the BILAN line.
#   - --export-bans [FICHIER] : exporte les bannissements MANUELS en place (IP, date du bannissement, serveur
#                        d'origine), vers FICHIER ou la sortie standard. Root requis.
#   - --import-bans FICHIER|- : bannit sur CE serveur les IP d'un export (- : entree standard). Apercu classe avant
#                        toute action (a bannir, deja bannies, protegees ICI, invalides), puis une confirmation (--yes
#                        pour un usage scripte). Les IP protegees sur ce serveur ne sont jamais importees. Root requis.
#                        Entre deux serveurs : ssh AUTRE nginx-log-audit.sh --export-bans | nginx-log-audit.sh --import-bans -
#   - --ban-threshold N : nombre d'indices a partir duquel le bannissement est propose (defaut : 3).
#                        ET au moins un signe d'HOSTILITE (rafale, fichiers sensibles, erreurs en masse, faux moteur) : les signes
#                        d'automatisation seuls (outil de script, double identite, hebergeur) decrivent un robot, souvent
#                        harmless - never a sufficient reason to ban. Each investigation displays the requested URLs.
#   - --page-burst N  : pages distinctes en 10 s a partir desquelles la rafale compte comme indice (defaut : 8).
#   - --scan-coordination : one pass over all the logs; groups of script-tool requests (same User-Agent, same time window) sent by
#                        several addresses (--coordination-ips N, --coordination-window S). Reports only: no ban, no score change.
#   - --parallel-threshold N : requetes dynamiques d'une meme IP dans la meme seconde a partir desquelles la section [11] les signale (defaut : 5).
#   - --no-prompt     : n'affiche que les recommandations, sans jamais poser de question (automatique hors terminal,
#                        ex. cron). La confirmation exige aussi root.
#   - --ua-rotation-threshold N : threshold of section [9] - minimum number of DIFFERENT bot families
#                        (Google, OpenAI, Meta...) declared by the same IP to report it. Default: 2. Browser
#                        User-Agents are ignored (a company or university NAT legitimately shows many of them);
#                        legitimately many); only an IP claiming several bot organizations at
#                        once is reported - no organization operates the bots of another.
#   - --unban-cdn     : lists the BANS (fail2ban and manual firewall) of addresses inside Cloudflare's published ranges
#                        (nginx/cdn/cloudflare-ips.txt), shows a preview, then asks ONCE before lifting them
#                        (--yes: no question; no terminal: preview only). Protected addresses are never lifted.
#   - --unban-recommended : liste les IP BANNIES (fail2ban et pare-feu manuel) dont --investigate recommande la LEVEE
#                        (same verdict, same process, logs read once); asks for each one whether it can be unbanned
#                        (--yes: without question; without terminal: list only). The score is shown for information.
#   - --version       : affiche la version et quitte.
#   - --changelog     : affiche CHANGELOG.md (numeros de version en couleur si terminal).
#
# Sections du rapport standard :
#   [1] 403 (bad bot)              - frequency per User-Agent. Almost always expected noise (bot_blocker.conf).
#   [2] 405 (refused method)       - should be empty in normal use.
#   [3] 444 in the NAMED LOG (not the catch-all) - ambiguous cases: a real domain matched, but still an internal 400.
#   [4] 404 from the traversal rule (%2e%2e, ../, ..\) - isolates these 404s from Odoo's normal 404s.
#   [5] 429 (rate limiting) per IP - a trusted IP here deserves a check against $is_trusted_ip.
#   [6] 5xx (server errors) - a real 500/502/503/504 on the Odoo side, not an nginx block. Never ignore.
#   [7] Upstream errors (error.log) - "connect() failed" = Odoo (or its gevent worker) unreachable.
#   [8] default_server sensor (catch-all) - volume + top IPs. Expected scan noise in large volume.
#
# Important reminder: rules 4 to 11 of securite-commune.conf (hidden files, extensions, frameworks, IoT,
# xmlrpc, CMS/diagnostics, JSON secrets, graphql/api) use "access_log off;" - their blocks never appear
# in the access log, by design. This script (including --stats) therefore cannot see anything from THOSE rules.
# ========================================================================================================================

set -euo pipefail
# 2.69: SQLI_RE is used by the --ban path (preuves_ip), which runs before the --ban-sqli section: define it first.
# PATH completed (2.x): under cron, PATH is limited to /usr/bin:/bin - ipset, iptables, nft, fail2ban-client, nginx
# (in /usr/sbin, /sbin) were then not found. Added AT THE END: never hide a command already found.
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && break; case ":$PATH:" in *":$_d:"*) ;; *) PATH="$PATH:$_d" ;; esac; done
# (During the test suite, NGINX_TOOLS_TESTS disables this addition: /usr/sbin/ufw & co would otherwise stay reachable.)
export PATH
# 2.190: a systemd service (timer) starts without HOME; under "set -u" the first use of $HOME stopped the program or one of its functions.
if [[ -z "${HOME:-}" ]]; then HOME=$(getent passwd "$EUID" 2>/dev/null | cut -d: -f6) || true; export HOME="${HOME:-/root}"; fi
# 2.184: shell commands in the URL (botnets Mozi, Mirai: "/shell?cd+/tmp;rm+-rf+*;wget+http://...", "/setup.cgi?...;wget+http://...") were not
# counted as attacks. Defined here, before --evidence, which reads it; never empty (an empty pattern matches every line).
readonly SENSITIVE_CMD='(wget|curl|tftp|busybox)(\+|%20)+(https?:|-)|[;|`](cd|rm|sh|chmod|wget|curl)(\+|%20)|/shell\?'
# 2.189: code injection against ASP.NET: cookieless segment of the path ("/(X(A))/", also A, F and S), VB.NET code (HttpContext.Current), pages of
# the Windows component store (/Windows/WinSxS/). Nothing legitimate asks for them on a Linux server. Read by --evidence too.
readonly SENSITIVE_ASPNET='/(\(|%28)[AFSXafsx](\(|%28)|[Hh]ttp[Cc]ontext\.[Cc]urrent|/[Ww]indows/[Ww]in[Ss]x[Ss]/'
# 2.192: files that hold passwords or keys, never served by a site (section 3 of --unban-check: suspect addresses, and answers 200 to check)
readonly SENSITIVE_SECRETS='/\.env|/\.git/|/\.(aws|ssh|docker|kube)/|/\.(dev\.vars|git-credentials|htpasswd|netrc|npmrc|pypirc|s3cfg)|/id_(rsa|dsa|ecdsa|ed25519)|/(secrets?|credentials)\.(json|ya?ml|env|txt)'
# 2.194: Odoo was stopped or did not answer (us=502, 503 or 504, after urt="..." of the log format): nginx served its maintenance page, whatever the
# address asked. Neither a file served (nginx answered 200 before the configuration 1.43) nor an error of the visitor. A User-Agent cannot
# imitate it: nginx writes a quote in it as \x22. Read by awk through ENVIRON.
declare -rx MAINTENANCE_RE=' urt="[^"]*" us=([0-9]+ ?[,:] ?)*50[234]( |$)'
SQLI_RE='union([[:space:]]|%20|[+]|/[*])+(all([[:space:]]|%20|[+])+)?select|extractvalue([(]|%28)|updatexml([(]|%28)|order([[:space:]]|%20|[+])+by([[:space:]]|%20|[+])+[0-9]|elt([(]|%28)[0-9]|concat([(]|%28)0x7e|sleep([(]|%28)[0-9]|benchmark([(]|%28)[0-9]|information_schema|waitfor([[:space:]]|%20|[+])+delay'
# 2.183: boolean test after a quote, plain or encoded (' AND 1=1, %27 OR %271%27=%271, %27nvOpzp%3B+AND+1%3D1: probe of the
# Acunetix scanner, seen on 155.254.22.112 on 2026-12-14). Added on a line of its own, in double quotes, for the quote.
SQLI_RE+="|(%27|')[[:alnum:]]*(;|%3b|[)]|%29)?([[:space:]]|%20|[+])+(and|or)([[:space:]]|%20|[+])+(%27|')?[0-9]+(%27|')?(=|%3d)(%27|')?[0-9]+"

# grep_q: equivalent of "grep -q" WITHOUT the SIGPIPE race. "cmd | grep -q pattern" under "set -o pipefail" can
# repondre FAUX alors que le motif est present : grep -q s'arrete a la premiere correspondance et ferme le tube ; si
# cmd still writing, it receives SIGPIPE and pipefail propagates this failure (race observed in test on "ipset list -n").
# grep sans -q lit toute l'entree : l'ecrivain n'est jamais interrompu.
grep_q() { grep "$@" >/dev/null; }

# Safety net: if "set -e" interrupts the script on a command that fails somewhere (for example a
# badly protected "sort | head" pipeline that we would have missed), this trap announces it clearly BEFORE bash exits
# silently - rather than letting the report stop dead with no visible explanation on screen.
# shellcheck disable=SC2154  # "ec" is set INSIDE the trap text (ec=$?), at execution: shellcheck
#                              ne peut pas le voir, le texte etant entre apostrophes (faux positif).
trap 'ec=$?; echo "" >&2; echo "*** ARRÊT INATTENDU DU SCRIPT (code $ec) À LA LIGNE $LINENO ***" >&2; echo "*** Commande fautive : $BASH_COMMAND" >&2; echo "*** Si le rapport ci-dessus semble incomplet (ex. sections Top 10 absentes), c'\''est probablement la cause." >&2' ERR

readonly SCRIPT_VERSION="2.218.20270101.220923"

# lire_journal FILE: the text of a log file, decompressed on the fly: .xz with xzcat, .gz with zcat, plain otherwise.
# The rotations written since 1.25 of the logrotate rules are .xz; the older ones stay .gz, and both are read.
lire_journal() {
    case "$1" in
        *.xz) xzcat -- "$1" ;;
        *.gz) zcat -- "$1" ;;
        *) cat -- "$1" ;;
    esac
}
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly SCRIPT_DIR
# theme_sgr CODE (2.86) : the SGR code as the color theme shows it (--theme N, THEME, NGINX_TOOLS_THEME; apps/_theme.py). Theme 0, no module or no python3: unchanged.
theme_sgr() {
    local n="${THEME:-${NGINX_TOOLS_THEME:-0}}" mapped=""
    if [[ "$n" =~ ^[1-4]$ && -r "$SCRIPT_DIR/apps/_theme.py" ]] && command -v python3 >/dev/null 2>&1; then
        mapped=$(python3 "$SCRIPT_DIR/apps/_theme.py" --sgr "$n" "$1" 2>/dev/null) || mapped=""
    fi
    printf '%s' "${mapped:-$1}"
}
# Chemin de ce programme (relances --investigate, --ban, --unban) : defini ICI, avant le bloc --ban qui l'utilise.
SELF_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
# Display language (en or fr): --lang, NGINX_LOG_AUDIT_LANG, LANGUAGE of the configuration file, LC_ALL / LANG - apps/_i18n.sh translates the output (nothing changes in French).
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    i18n_relancer nginx-log-audit NGINX_LOG_AUDIT_LANG "$0" "$@"
    config_fusion_si_demande nginx-log-audit "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, then exits
fi
# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide nginx-log-audit "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
# Changelog dans le sous-repertoire doc/ ; repli sur l'ancien emplacement (a cote du programme) tant que
# l'installation n'a pas ete reorganisee.
CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
readonly CHANGELOG_FILE

# Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading).
changelog_section() {
    awk -v cle="${BASH_SOURCE[0]##*/}" '/^## /{dans=($0 == "## " cle); if (dans) print; next} dans' "$CHANGELOG_FILE"
}

# Forces a UTF-8 locale if none is already defined (cron and some minimal services often run
# without LANG/LC_ALL, which can degrade the display of accented characters) - never replaces a locale
# already defined by the user/system, only the case where it is absent.
: "${LC_ALL:=C.UTF-8}"
export LC_ALL

VERBOSE=0
TARGET_IP=""
ENV=""
DO_INIT=0
DO_STATS=0
DO_COMPARE=0            # 2.63 --compare [FILE]: last 24 hours against the 24 hours before, written to FILE (no lock, read-only)
COMPARE_FILE=""
DO_DETAILS=0
DO_FAIL2BAN=0
DO_INIT_ALL=0
LAST_HOURS=""
BAN_IP=""
UNBAN_IP=""
DO_BAN_SQLI=0
DO_SCAN_HTTP429=0                # 2.154: --scan-http429
DO_SCAN_COORDINATION=0          # 2.168: --scan-coordination
NO_LOOKUP=0                # --no-lookup (2.60) : --ban-sqli sans requête DNS ni RDAP (les journaux seulement)
BAN_REASON=""
DO_BAN_HISTORY=0
DO_TABLE=0; TABLE_SORT=score; TABLE_FORMAT=text; TABLE_REVERSE=0; TABLE_VERDICT=""; TABLE_MIN=""   # 2.117: --table (apps/_resultats_ip.py)
RESULTATS_PY="$SCRIPT_DIR/apps/_resultats_ip.py"
# 2.118: where the results table is (apps/_resultats_ip.py) : shown at startup, so that the administrator knows where --unban-check writes.
resultats_chemin() {
    if [[ "${NGINX_TOOLS_RESULTATS:-}" == off ]]; then echo "désactivée (NGINX_TOOLS_RESULTATS=off)"; return 0; fi
    if [[ -n "${NGINX_TOOLS_RESULTATS:-}" ]]; then echo "$NGINX_TOOLS_RESULTATS"; return 0; fi
    if [[ "$EUID" -eq 0 ]]; then echo "/var/lib/nginx-tools/resultats-ip.sqlite"; else echo "$HOME/.cache/nginx-tools/resultats-ip.sqlite"; fi
}
resultats_afficher_chemin() {
    echo "  Base des résultats par IP : $(resultats_chemin) (--table)"
}
# 2.207: on a terminal, the starting lines (configuration, results table, lists, logs) in two columns, one file per line. Redirected or read by
# another program, they stay as they were.
ENTETE_ALIGNEE=0; [[ -t 1 && -t 2 ]] && ENTETE_ALIGNEE=1
ENTETE_LARGEUR=26
entete_aligner() {      # standard input: "LABEL : VALUE" lines; any other line is left as it is
    local ligne nom valeur v premiere
    if (( ENTETE_ALIGNEE == 0 )); then cat; return 0; fi
    while IFS= read -r ligne; do
        if [[ ! "$ligne" =~ ^[[:space:]]*([^:]*[^:[:space:]])[[:space:]]?:[[:space:]](.*)$ ]]; then printf '%s\n' "$ligne"; continue; fi
        nom="${BASH_REMATCH[1]}"; valeur="${BASH_REMATCH[2]}"; premiere=1
        valeur="${valeur//, puis /$'\n'}"; valeur="${valeur//, then /$'\n'}"; valeur="${valeur// ; /$'\n'}"; valeur="${valeur//); /)$'\n'}"
        while IFS= read -r v; do
            if (( premiere )); then printf '  %s%*s : %s\n' "$nom" $(( ENTETE_LARGEUR > ${#nom} ? ENTETE_LARGEUR - ${#nom} : 0 )) '' "$v"; premiere=0
            else printf '  %*s   %s\n' "$ENTETE_LARGEUR" '' "$v"; fi
        done <<< "$valeur"
    done
}
DO_UNBAN_CHECK=0
REFRESH=0; CACHE_HEURES=24          # 2.119: --unban-check reuses a result of the table up to CACHE_HEURES old; --refresh forces investigations
DO_UNBAN_RECOMMENDED=0
DO_UNBAN_CDN=0           # --unban-cdn: lift the bans of Cloudflare addresses (preview first)
DO_REPAIR_BANS=0         # 2.175 --repair-bans: do the bans really block? (order of the ufw rules, bans of fail2ban without a firewall rule)
DO_UNBAN_EXPIRED=0       # 2.73 --unban-expired: lift the manual bans whose expiry date has passed
BAN_DAYS=""              # 2.73 --ban-days N: duration of THIS ban (any origin); empty = by origin (below)
BAN_UNTIL=""             # 2.201 --ban-until "YYYY-MM-DD HH:MM": exact expiry of a shared ban
SHARED_EVIDENCE=""       # 2.201 --shared-evidence SERVER:N/7: ban decided by the gate of another server (pve-ban-sync.py)
BAN_DAYS_HOSTING=30      # 2.73 hosting provider / cloud (BAN_DAYS_HOSTING); 2.129: 30 days (was 365)
BAN_DAYS_ISP=30          # 2.73 access provider: addresses reassigned to other customers more often (BAN_DAYS_ISP)
BAN_DAYS_OTHER=365       # 2.73 origin unknown (BAN_DAYS_OTHER)
BAN_DAYS_VPN=7           # 2.185 VPN, Tor or relay exit: shared by many people, left quickly by the attacker (BAN_DAYS_VPN)
# Set by investigate_and_propose: ENQUETE_INCOHERENTE=1 when the address changed during the investigation (no verdict then);
# SIGNE_FORT=1 when a strong sign of hostility was found (sensitive files, errors, fake search engine, catch-all).
ENQUETE_INCOHERENTE=0
SIGNE_FORT=0
REVOIR_IPS=()                  # --unban-check: addresses whose ban must be checked by hand (section 5 of the review)
# 2.136: folders that already hold the output (out.IP) and the RÉSUMÉ line (res.IP) of an investigation made by this run (batch or cache):
# verdict_par_enquete and enquetes_compactes read them instead of starting a new --investigate.
ENQUETES_PRETES=()
EXPORT_BANS=""
IMPORT_BANS=""
CATCHALL_MERGED=""
ASSUME_YES=0
INVESTIGATE_IP=""
EVIDENCE_IP=""
APP_FORCE=""
NO_PROMPT=0
BAN_THRESHOLD=3
BLOC_ENV_MIN=3                     # 2.125: addresses of the same /24 block requesting .env files from which the block is hostile (--bloc-env-min)
THEME=""                    # 2.86: color theme 0 to 4 (--theme, THEME of the configuration, NGINX_TOOLS_THEME, then 0); see apps/_theme.py
PAGE_BURST=8
F2B_REPEAT_BANS=3           # 2.140: fail2ban bans of one address (fail2ban.log and rotations) from which recidivism adds 1 to the score (0: off)
SCRIPT_SWEEP=10              # 2.109: distinct script files (.php, .asp, .jsp, .cgi) not served (not 2xx) from one address: strong sign from this number
ACCOUNT_FORM_POSTS=5         # 2.102: sendings of the password reset / sign-up forms from one address: strong sign from this number
SCAN_HTTP429_MIN=20           # 2.154: --scan-http429: 429 of one address from which it is a candidate (and filter combinations, FACET_SWEEP_N)
SCAN_HTTP429_MAX=10           # 2.154: --scan-http429: at most this many addresses investigated
COORDINATION_IPS=3            # 2.168: --scan-coordination: distinct addresses (not protected) with the same script-tool User-Agent in one window
COORDINATION_WINDOW=60        # 2.168: --scan-coordination: width of the time window, in seconds
FACET_SWEEP_N=60             # 2.102: combinations of filters of a listing from one address: sign from this number (strong sign from 5 times)
PARALLEL_THRESHOLD=5
UA_ROTATION_THRESHOLD=2
DO_VERIFY_BOTS=0            # 2.97 --verify-bots: are the addresses refused with 403 by bot_blocker.conf really robots? (action)
VERIFY_BOTS=1               # 2.97: the same check in the report, section [1 bis] (--no-verify-bots, VERIFY_BOTS=no)
BOT_EXEMPT_IP=""            # 2.97 --bot-exempt IP: exempt IP from the 403 by User-Agent only
BOT_EXEMPT_DAYS=30          # 2.97 --bot-exempt-days N / BOT_EXEMPT_DAYS: duration of an exemption (0: no end)

# --report-err: error report to copy-paste at the end of execution (program, version, server, failures...) - apps/_rapport.sh
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
# First line of EVERY execution, even with --help: the name and version of the program (--version displays it itself).
# --export-bans writes a LIST of addresses meant to be redirected into a file then re-imported: the version goes to the error output.
case " $* " in *" --version "*) ;; *" --export-bans "*) echo "nginx-log-audit.sh v$SCRIPT_VERSION" >&2 ;; *) echo "nginx-log-audit.sh v$SCRIPT_VERSION" ;; esac
# Configuration (/etc/default/nginx-log-audit.conf, then ~/.nginx-log-audit.conf; -c/--config: this file ONLY): default values of the options, the command line wins.
# Keys: APP, BAN_DAYS_HOSTING, BAN_DAYS_ISP, BAN_DAYS_OTHER, BAN_DAYS_VPN, BAN_THRESHOLD, BLOC_ENV_MIN, F2B_REPEAT_BANS, LANGUAGE, NO_PROMPT, PAGE_BURST, PARALLEL_THRESHOLD, SCRIPT_SWEEP, THEME, UA_ROTATION_THRESHOLD, VERBOSE.
if declare -F config_lire >/dev/null; then
    config_lire nginx-log-audit "$@"
    config_defaut ACCOUNT_FORM_POSTS ACCOUNT_FORM_POSTS --account-form-posts nombre
    config_defaut APP_FORCE APP --app texte
    config_defaut BAN_DAYS_HOSTING BAN_DAYS_HOSTING --ban-days-hosting nombre
    config_defaut BAN_DAYS_ISP BAN_DAYS_ISP --ban-days-isp nombre
    config_defaut BAN_DAYS_OTHER BAN_DAYS_OTHER --ban-days-other nombre
    config_defaut BAN_DAYS_VPN BAN_DAYS_VPN --ban-days-vpn nombre
    config_defaut BAN_THRESHOLD BAN_THRESHOLD --ban-threshold nombre
    config_defaut BLOC_ENV_MIN BLOC_ENV_MIN --bloc-env-min nombre
    config_defaut NO_PROMPT NO_PROMPT --no-prompt booleen
    config_defaut PAGE_BURST PAGE_BURST --page-burst nombre
    config_defaut F2B_REPEAT_BANS F2B_REPEAT_BANS --f2b-repeat-bans nombre
    config_defaut FACET_SWEEP_N FACET_SWEEP --facet-sweep nombre
    config_defaut PARALLEL_THRESHOLD PARALLEL_THRESHOLD --parallel-threshold nombre
    config_defaut SCRIPT_SWEEP SCRIPT_SWEEP --script-sweep nombre
    config_defaut THEME THEME --theme nombre
    config_defaut UA_ROTATION_THRESHOLD UA_ROTATION_THRESHOLD --ua-rotation-threshold nombre
    config_defaut COORDINATION_IPS COORDINATION_IPS --coordination-ips nombre
    config_defaut COORDINATION_WINDOW COORDINATION_WINDOW --coordination-window nombre
    config_defaut VERIFY_BOTS VERIFY_BOTS --no-verify-bots booleen
    config_defaut BOT_EXEMPT_DAYS BOT_EXEMPT_DAYS --bot-exempt-days nombre
    config_defaut VERBOSE VERBOSE --verbose booleen
    case " $* " in *" --version "*|*" --help "*|*" -h "*|*" --changelog "*) ;; *" --export-bans "*) config_afficher >&2 ;; *) config_afficher | entete_aligner; export NGINX_TOOLS_CONFIG_VUE=1 ;; esac
fi
# 2.118: the path of the results table is shown at startup (not for the short commands).
case " $* " in *" --version "*|*" --help "*|*" -h "*|*" --changelog "*|*" --export-bans "*|*" --table "*) ;; *) resultats_afficher_chemin | entete_aligner ;; esac

# Menu --menu (2.x) : apps/_menu.sh (dialog si installé, sinon texte). Entrées : TAG|FR|EN|CONFIRMATION.
# shellcheck source=/dev/null  # bibliothèque livrée à côté du programme
[[ -r "$SCRIPT_DIR/apps/_menu.sh" ]] && . "$SCRIPT_DIR/apps/_menu.sh"
# shellcheck disable=SC2034  # lues par apps/_menu.sh (chargé plus haut)
MENU_ENTREES=(
    "|Rapport du jour (sans option)|Today's report (no option)|0"
    "--stats|Statistiques du trafic|Traffic statistics|0"
    "--fail2ban|État de fail2ban et historique des bannissements|fail2ban state and ban history|0"
    "--ban-history|Journal des bannissements (manuels et automatiques)|Ban journal (manual and automatic)|0"
    "--unban-check|Réévaluer les bannissements manuels|Re-check manual bans|0"
    "--unban-expired|Lever les bannissements échus|Lift expired bans|0"
    "--repair-bans|Vérifier et réparer les bannissements sans effet|Check and repair the bans that block nothing|0"
    "--export-bans|Exporter les bannissements manuels|Export manual bans|0"
)
declare -F menu_si_demande >/dev/null && menu_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$@"

# An option without its value is refused here, with a message (apps/_options.sh).
if [[ -r "$SCRIPT_DIR/apps/_options.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_options.sh"
    options_values_check --account-form-posts --app --ban --ban-days --ban-days-hosting --ban-days-isp --ban-days-other --ban-days-vpn --ban-threshold \
        --ban-until --bloc-env-min --bot-exempt --bot-exempt-days -c --cache-heures --cache-hours --color --config --coordination-ips \
        --coordination-window --evidence --f2b-repeat-bans --facet-sweep --format --import-bans --investigate --ip --lang --last \
        --min-score --page-burst --parallel-threshold --reason --script-sweep --shared-evidence --sort --theme --ua-rotation-threshold \
        --unban --verdict :: "$@"
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        dev|lab|prod) ENV="$1"; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --ip) TARGET_IP="${2:-}"; shift 2 ;;
        --history-active) DO_INIT=1; shift ;;
        --init) echo "WARNING: '--init' is deprecated, use --history-active" >&2; DO_INIT=1; shift ;;   # 2.142: old name
        --stats) DO_STATS=1; shift ;;
        --compare) DO_COMPARE=1
            if [[ -n "${2:-}" && "${2:0:2}" != "--" ]]; then COMPARE_FILE="$2"; shift 2; else COMPARE_FILE=""; shift; fi ;;   # 2.63: read-only, written to a file (mode 600)
        --last) LAST_HOURS="${2:-}"; shift 2 ;;
        --details) DO_DETAILS=1; shift ;;
        --fail2ban) DO_FAIL2BAN=1; shift ;;
        --history-all) DO_INIT_ALL=1; shift ;;
        --init-all) echo "WARNING: '--init-all' is deprecated, use --history-all" >&2; DO_INIT_ALL=1; shift ;;   # 2.142: old name
        --ban) BAN_IP="${2:-}"; shift 2 ;;
        --ban-sqli) DO_BAN_SQLI=1; shift ;;
        --scan-http429) DO_SCAN_HTTP429=1; shift ;;   # 2.154
        --scan-coordination) DO_SCAN_COORDINATION=1; shift ;;   # 2.168
        --coordination-ips) COORDINATION_IPS="${2:-}"; shift 2 ;;
        --coordination-window) COORDINATION_WINDOW="${2:-}"; shift 2 ;;
        --unban) UNBAN_IP="${2:-}"; shift 2 ;;
        --reason) BAN_REASON="${2:-}"; shift 2 ;;
        --reason=*) BAN_REASON="${1#--reason=}"; shift ;;
        --ban-history) DO_BAN_HISTORY=1; shift ;;
        --table) DO_TABLE=1; shift ;;
        --sort) TABLE_SORT="${2:-}"; shift 2 ;;
        --format) TABLE_FORMAT="${2:-}"; shift 2 ;;
        --reverse) TABLE_REVERSE=1; shift ;;
        --verdict) TABLE_VERDICT="${2:-}"; shift 2 ;;
        --min-score) TABLE_MIN="${2:-}"; shift 2 ;;
        --bot-exempt) BOT_EXEMPT_IP="${2:-}"; shift 2 ;;
        --bot-exempt-days) BOT_EXEMPT_DAYS="${2:-}"; shift 2 ;;
        --verify-bots) DO_VERIFY_BOTS=1; shift ;;
        --no-verify-bots) VERIFY_BOTS=0; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        --ua-rotation-threshold) UA_ROTATION_THRESHOLD="${2:-}"; shift 2 ;;
        --investigate) INVESTIGATE_IP="${2:-}"; shift 2      # 2.78: several addresses: --investigate IP1 IP2 ... or IP1,IP2
            while [[ $# -gt 0 && "$1" =~ ^[0-9a-fA-F.:,]+$ && "$1" == *[.:]* ]]; do INVESTIGATE_IP="$INVESTIGATE_IP,$1"; shift; done ;;
        --evidence) EVIDENCE_IP="${2:-}"; shift 2 ;;
        --unban-check) DO_UNBAN_CHECK=1; shift ;;
        --refresh) REFRESH=1; shift ;;
        --cache-hours|--cache-heures) CACHE_HEURES="${2:-}"; shift 2 ;;   # 2.133: --cache-hours; the French name stays accepted
        --unban-cdn) DO_UNBAN_CDN=1; shift ;;
        --unban-recommended|--unban-low-score) DO_UNBAN_RECOMMENDED=1; shift ;;      # 2.124: former name, still accepted
        --unban-expired) DO_UNBAN_EXPIRED=1; shift ;;
        --repair-bans) DO_REPAIR_BANS=1; shift ;;
        --ban-days) BAN_DAYS="${2:-}"; shift 2 ;;
        --ban-until) BAN_UNTIL="${2:-}"; shift 2 ;;
        --shared-evidence) SHARED_EVIDENCE="${2:-}"; shift 2 ;;
        --ban-days-hosting) BAN_DAYS_HOSTING="${2:-}"; shift 2 ;;
        --ban-days-isp) BAN_DAYS_ISP="${2:-}"; shift 2 ;;
        --ban-days-other) BAN_DAYS_OTHER="${2:-}"; shift 2 ;;
        --ban-days-vpn) BAN_DAYS_VPN="${2:-}"; shift 2 ;;
        --export-bans) if [[ -n "${2:-}" && "${2:0:2}" != "--" ]]; then EXPORT_BANS="$2"; shift 2; else EXPORT_BANS="-"; shift; fi ;;
        --import-bans) IMPORT_BANS="${2:-}"; shift 2 ;;
        -c|--config) shift 2 ;;                # lus avant (apps/_i18n.sh : config_lire)
        --config=*|--lang=*) shift ;;
        --lang) shift 2 ;;
        --app) APP_FORCE="${2:-}"; shift 2 ;;
        --app=*) APP_FORCE="${1#--app=}"; shift ;;
        --no-lookup) NO_LOOKUP=1; shift ;;
        --no-prompt) NO_PROMPT=1; shift ;;
        --ban-threshold) BAN_THRESHOLD="${2:-}"; shift 2 ;;
        --bloc-env-min) BLOC_ENV_MIN="${2:-}"; shift 2 ;;
        --page-burst) PAGE_BURST="${2:-}"; shift 2 ;;
        --account-form-posts) ACCOUNT_FORM_POSTS="${2:-}"; shift 2 ;;
        --f2b-repeat-bans) F2B_REPEAT_BANS="${2:-}"; shift 2 ;;
        --facet-sweep) FACET_SWEEP_N="${2:-}"; shift 2 ;;
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) THEME="${2:-}"; shift 2 ;;
        --theme=*) THEME="${1#--theme=}"; shift ;;
        --parallel-threshold) PARALLEL_THRESHOLD="${2:-}"; shift 2 ;;
        --script-sweep) SCRIPT_SWEEP="${2:-}"; shift 2 ;;
        --version) echo "nginx-log-audit.sh version $SCRIPT_VERSION"; exit 0 ;;
        --menu) shift ;;     # --menu (apps/_menu.sh) : traité avant la boucle
        --changelog)
            if [[ ! -r "$CHANGELOG_FILE" ]]; then
                echo "Changelog introuvable : $CHANGELOG_FILE" >&2
                exit 1
            fi
            if (( COLOR_ON )); then
                # Version numbers (X.Y.AAAAMMDD.HHMMSS) in bold cyan - standard ANSI colors, adapt to
                # theme clair/sombre du terminal plutot que d'imposer une couleur fixe potentiellement illisible.
                changelog_section | sed -E $'s/([0-9]+\\.[0-9]+\\.[0-9]{8}\\.[0-9]{6})/\\x1b['"$(theme_sgr '1;36')"$'m\\1\\x1b[0m/' 2>/dev/null || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu, pas une erreur
            else
                changelog_section 2>/dev/null || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu, pas une erreur
            fi
            # "|| true": without it, the script's ERR trap took the SIGPIPE of a reader closed earlier (e.g.

            # "--changelog | head") for a failure and displayed "UNEXPECTED STOP (code 141)".
            exit 0
            ;;
        -h|--help)
            cat <<'AIDE'
Usage : nginx-log-audit.sh [dev|lab|prod] [OPTION]...
Rapport des journaux nginx : robots, refus, attaques, enquêtes sur les IP suspectes, bannissements.

Arguments :
  dev | lab | prod             environnement (journal du site) ; défaut : celui du profil détecté

Options (par ordre alphabétique) :
  --account-form-posts N       envois des formulaires de compte (mot de passe oublié, inscription) d'une adresse à partir desquels l'indice est un signe fort (défaut : 5)
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME                   application derrière nginx (profil apps/NAME.conf : odoo, bbb…) ; détectée par défaut
  --ban IP                     bannir IP au pare-feu (preuves affichées, justification et confirmation demandées)
  --ban-days N                 avec --ban : durée de CE bannissement en jours, quelle que soit la provenance (0 : sans expiration)
  --ban-days-hosting N         durée d'un bannissement d'une adresse d'hébergeur ou de nuage, en jours (défaut : 30 ; 0 : sans expiration)
  --ban-days-isp N             durée d'un bannissement d'une adresse de fournisseur d'accès, en jours (défaut : 30 ; 0 : sans expiration)
  --ban-days-other N           durée d'un bannissement d'une adresse de provenance inconnue, en jours (défaut : 365 ; 0 : sans expiration)
  --ban-days-vpn N             durée d'un bannissement d'une sortie de VPN, de Tor ou d'un relais, en jours (défaut : 7 ; 0 : sans expiration)
  --ban-history                journal des bannissements et levées, manuels et automatiques (fail2ban) : date, heure, justification, origine (lecture seule)
  --ban-sqli                   bannir les adresses ayant envoyé une injection SQL dans le journal d'accès (liste et confirmation demandées, sauf --yes)
  --ban-threshold N            nombre d'indices à partir duquel le bannissement est proposé (défaut : 3)
  --ban-until DATE             avec --shared-evidence : échéance exacte du bannissement (AAAA-MM-JJ HH:MM)
  --bloc-env-min N             nombre d'adresses du même bloc /24 qui demandent des fichiers .env à partir duquel le bloc est jugé hostile (défaut : 3)
  --bot-exempt IP              exempter IP du SEUL refus par User-Agent (bot_blocker.conf) pendant --bot-exempt-days jours : une personne vérifiée (confirmation, sauf --yes)
  --bot-exempt-days N          durée d'une exemption en jours (défaut : 30 ; 0 : sans fin) ; clé BOT_EXEMPT_DAYS
  --cache-hours N              avec --unban-check et --unban-recommended : réutiliser le résultat de la table des moins de N heures, de cette machine et de cet environnement, sauf une levée et sauf un résultat sans rapport complet (défaut : 24 ; 0 : jamais)
  --changelog                  affiche le journal des modifications
  --color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  --compare [FICHIER]          compare les dernières 24 h avec les 24 h précédentes (codes, blocages, IP, chemins) et écrit le rapport dans FICHIER (mode 600) ; lecture seule
  -c, --config FILE            fichier de configuration à lire SEUL (sinon : /etc/default/nginx-log-audit.conf, puis ~/.nginx-log-audit.conf ;
                               clés : APP, BAN_THRESHOLD, BLOC_ENV_MIN, COLOR, LANGUAGE, NO_PROMPT, PAGE_BURST, PARALLEL_THRESHOLD, SCRIPT_SWEEP, THEME, UA_ROTATION_THRESHOLD, VERBOSE)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --coordination-ips N         adresses distinctes avec le même outil (User-Agent) dans une fenêtre à partir desquelles --scan-coordination signale un groupe (défaut : 3)
  --coordination-window S      largeur de la fenêtre de temps de --scan-coordination, en secondes (défaut : 60)
  --details                    avec --stats : détail de chaque indicateur
  --evidence IP                preuves pour ou contre le bannissement d'une IP et verdict, sans rien demander ni bannir (lecture seule)
  --export-bans [FILE]         exporter les bannissements manuels (sortie standard par défaut)
  --f2b-repeat-bans N          bannissements par fail2ban d'une adresse à partir desquels la récidive ajoute 1 au score de l'enquête (défaut : 3 ; 0 : jamais)
  --facet-sweep N              combinaisons de filtres d'une liste (/event?tags=[..], /blog/tag/a,b) d'une adresse à partir desquelles l'indice est retenu (défaut : 60)
  --fail2ban                   état des jails et historique des bannissements de fail2ban
  --format                     format du tableau de --table : text (défaut) ou csv
  -h, --help                   affiche cette aide et quitte
  --history-active                       analyser tout le fichier actif (et non seulement le nouveau depuis le dernier passage)
  --history-all                   analyser tout l'historique, rotations comprises
  --import-bans FILE|-         importer des bannissements (- : entrée standard) ; aperçu, puis confirmation
  --investigate IP [IP...]     enquête complète (tout l'historique, propriétaire du bloc, VPN ou Tor), puis verdict et recommandation ; plusieurs IP : synthèse
                               et les comptes Odoo actifs pendant ses requêtes (base PostgreSQL, lecture seule)
  --ip ADDRESS                 limiter le rapport à une adresse
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --last HOURS                 limiter toutes les sections aux HOURS dernières heures
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --min-score                  avec --table : seulement les adresses dont le pointage est au moins N
  --no-lookup                  avec --ban-sqli : aucune requête DNS ni RDAP (propriétaire, pays) ; seuls les journaux sont lus
  --no-prompt                  ne pas proposer de bannir en fin de rapport
  --no-verify-bots             le rapport ne vérifie pas les robots refusés en 403 (section [1 bis]) ; clé VERIFY_BOTS=no
  --page-burst N               pages distinctes en 10 s à partir desquelles l'indice « rafale » est retenu
  --parallel-threshold N        requêtes dynamiques d'une même IP dans la même seconde à partir desquelles la section [11] les signale (défaut : 5)
  --reason TEXT                avec --ban ou --unban : justification enregistrée dans le journal des bannissements
  --refresh                    avec --unban-check et --unban-recommended : refaire toutes les enquêtes, sans utiliser la table
  --repair-bans                vérifier que chaque bannissement bloque vraiment (ordre des règles ufw, bannissements de fail2ban sans règle de pare-feu) et corriger après confirmation (--yes : sans question) ; code 3 s'il reste à corriger
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
  --reverse                    avec --table : inverser l'ordre du tri
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --scan-coordination          scan de tous les journaux : outil de script commun à plusieurs adresses dans une même fenêtre de temps (aucun bannissement)
  --scan-http429               scan de tous les journaux : adresses avec beaucoup de 429 ou de combinaisons de filtres, puis enquête complète (sans bannissement ni question)
  --script-sweep N             fichiers de script (.php, .asp, .jsp, .cgi) distincts et non servis à partir desquels l'indice « balayage de scripts » est retenu (défaut : 10)
  --shared-evidence SRV:N/7    avec --ban et --yes : preuve établie sur un autre serveur (pve-ban-sync.py) ; liste blanche et CDN vérifiés ici
  --sort                       avec --table : tri par score, date, ip ou verdict (défaut : score)
  --stats                      statistiques du trafic (codes, IP, User-Agents, appareils des visiteurs)
  --table                      tableau des résultats par adresse IP (base SQLite : aucune enquête, aucun journal lu)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --ua-rotation-threshold N    identités de robots différentes pour l'indice « double identité »
  --unban IP                   lever TOUS les bannissements de IP : pare-feu, jails fail2ban, liste CrowdSec (justification demandée)
  --unban-cdn                  lever les bannissements des adresses Cloudflare (aperçu, puis confirmation)
  --unban-check                réévaluer chaque bannissement manuel (levée proposée si injustifié)
  --unban-expired              lever les bannissements manuels dont l'échéance est passée (aperçu, puis confirmation ; lancé chaque jour par cron)
  --unban-recommended          lister les IP bannies que --investigate recommande de lever (même verdict que --investigate), et proposer de les débannir (ancien nom : --unban-low-score)
  -v, --verbose                affiche chaque commande lancée
  --verdict                    avec --table : seulement les adresses de ce verdict (ex. BANNIR)
  --verify-bots                les adresses refusées en 403 par la règle des User-Agent sont-elles vraiment des robots ? (équipe, compte Odoo, navigation
                               normale, nom DNS vérifié des moteurs) ; exemption proposée pour une personne ; tout le journal actif, ou --last HOURS
  --version                    affiche la version et quitte
  --yes                        avec --ban ou --unban : sans question (justification : --reason, sinon automatique)
AIDE
            exit 0
            ;;
        --report-err) shift ;;                 # handled earlier (apps/_rapport.sh); accepted here with --help, --version...
        *) echo "Argument inconnu: $1" >&2; exit 1 ;;
    esac
done
# Missing software (rule of 2026-12-09, apps/_requis.sh): checked at startup, installed after a question (root, terminal);
# without a terminal or without root, one line with the command, at most once a day. The program goes on in every case.
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    requis_verifier "nginx-log-audit.sh" "host:bind9-host:DNS inverse des adresses|reverse DNS of the addresses" "dig:bind9-dnsutils:vérification DNS des moteurs de recherche|DNS check of the search engines" "whois:whois:propriétaire du bloc d adresses sans rdap.org|owner of the address block without rdap.org"
fi

# 2.134: a ban asked by a fail2ban jail (action nginx-gate-ban, --reason "fail2ban <jail>") always leaves a trace. fail2ban kills an action
# that exceeds its timeout: SIGTERM to the whole process group, then SIGKILL about 0.2 s later. On 2026-12-08 the gate was killed this way
# and nothing was blocked nor recorded. The TERM trap therefore uses shell builtins only; the EXIT trap covers the lock and any other error.
GATE_JAIL=""
GATE_NOTED=0
if [[ -n "$BAN_IP" && "$BAN_REASON" == fail2ban\ * ]]; then
    GATE_JAIL="${BAN_REASON#fail2ban }"; GATE_JAIL="${GATE_JAIL//[^A-Za-z0-9_.-]/_}"
    GATE_TRACE_IP="${BAN_IP//[^0-9A-Fa-f.:]/_}"
    GATE_TRACE_DIR="${NGINX_LOG_AUDIT_STATE_DIR:-$HOME/.local/state/nginx-log-audit}"
fi
gate_trace_failure() {   # $1 why: one line in gate-refusals.tsv, unless a refusal was already recorded by this run
    [[ -n "$GATE_JAIL" && "$GATE_NOTED" == 0 ]] || return 0
    GATE_NOTED=1
    [[ -d "$GATE_TRACE_DIR" ]] || mkdir -p "$GATE_TRACE_DIR" 2>/dev/null || return 0
    printf '%(%Y-%m-%d %H:%M)T\t%s\t%s\t%s\n' -1 "$GATE_JAIL" "$GATE_TRACE_IP" "$1" 2>/dev/null >> "$GATE_TRACE_DIR/gate-refusals.tsv" || true
}
if [[ -n "$GATE_JAIL" ]]; then
    trap 'gate_trace_failure "contrôle interrompu après $SECONDS s (délai de fail2ban ou arrêt du service) : adresse NON bloquée"; exit 143' TERM
    # shellcheck disable=SC2154  # gate_ec is set inside the trap text
    trap 'gate_ec=$?; if (( gate_ec != 0 )); then gate_trace_failure "contrôle en échec (code $gate_ec) après $SECONDS s : adresse NON bloquée"; fi; exit "$gate_ec"' EXIT
fi

# Lock (flock): only one MODIFYING execution at a time - cron, systemd timer and manual launch may
# cross. Wait in seconds (0: immediate abort). Directory: NGINX_TOOLS_LOCK_DIR (tests), otherwise /run/lock, otherwise
# /tmp. A nested call of the same script (e.g. --import-bans which runs --ban) reuses the lock already held.
prendre_verrou() {
    local attente="$1" nom="$2" var ok dir="${NGINX_TOOLS_LOCK_DIR:-/run/lock}"
    var="VERROU_TENU_${nom//-/_}"
    [[ -n "${!var:-}" ]] && return 0
    command -v flock >/dev/null 2>&1 || return 0
    [[ -d "$dir" && -w "$dir" ]] || dir="${TMPDIR:-/tmp}"
    VERROU_FICHIER="$dir/$nom.lock"
    exec 9>>"$VERROU_FICHIER" || return 0
    if (( attente > 0 )); then flock -w "$attente" 9 && ok=1 || ok=0; else flock -n 9 && ok=1 || ok=0; fi
    if (( ! ok )); then
        echo "ERREUR: une autre exécution de $nom est en cours (verrou $VERROU_FICHIER) — abandon." >&2
        exit 75
    fi
    export "$var=1"
}
# verrou_pare_feu (2.187): short lock taken by --ban and --unban just before they change the firewall and the ban journal, whoever asks (gate,
# report, administrator). The general lock above is held by the hourly report for minutes; a ban of fail2ban no longer waits for it.
verrou_pare_feu() {
    local attente="${NGINX_TOOLS_FIREWALL_LOCK_WAIT:-60}" dir="${NGINX_TOOLS_LOCK_DIR:-/run/lock}"
    command -v flock >/dev/null 2>&1 || return 0
    [[ -d "$dir" && -w "$dir" ]] || dir="${TMPDIR:-/tmp}"
    exec 8>>"$dir/nginx-log-audit-firewall.lock" || return 0
    if ! flock -w "$attente" 8; then
        echo "ERREUR: le pare-feu est en cours de modification par une autre exécution (verrou $dir/nginx-log-audit-firewall.lock) : abandon." >&2
        exit 75
    fi
}
# Lecture seule (--stats, --investigate, --evidence, --export-bans, --ban-history) : sans verrou ; sinon (rapport, positions, --ban, --unban,
# --unban-check, --import-bans): wait for NGINX_TOOLS_LOCK_WAIT seconds at most (120 by default).
# 2.187: the gate of fail2ban does not take it either: its investigation only reads, and verrou_pare_feu protects the change itself.
if [[ -z "$GATE_JAIL" && "$DO_STATS" != "1" && "$DO_COMPARE" != "1" && -z "$INVESTIGATE_IP" && -z "$EVIDENCE_IP" && -z "$EXPORT_BANS" && "$DO_BAN_HISTORY" != "1" ]]; then
    # 2.205: --unban-check and --unban-recommended wait for answers, for hours when nobody is there: with the general lock, 15 hourly reports were
    # abandoned on 2026-12-23. They have their own lock. They only read; each --ban or --unban they start is protected by verrou_pare_feu, and must
    # not wait for the report either (the answer would be lost): the general lock is said to be held.
    if [[ "$DO_UNBAN_CHECK" == "1" || "$DO_UNBAN_RECOMMENDED" == "1" ]]; then
        prendre_verrou "${NGINX_TOOLS_LOCK_WAIT:-120}" nginx-log-audit-unban
        export VERROU_TENU_nginx_log_audit=1
    else
        prendre_verrou "${NGINX_TOOLS_LOCK_WAIT:-120}" nginx-log-audit
    fi
fi

if [[ -n "$LAST_HOURS" ]] && ! [[ "$LAST_HOURS" =~ ^[0-9]+$ ]]; then
    echo "ERREUR: --last attend un nombre d'heures entier positif (reçu: '$LAST_HOURS')" >&2
    exit 1
fi

for pair in "BAN_THRESHOLD:--ban-threshold" "BLOC_ENV_MIN:--bloc-env-min" "PAGE_BURST:--page-burst" "PARALLEL_THRESHOLD:--parallel-threshold" "SCRIPT_SWEEP:--script-sweep"; do
    var="${pair%%:*}"; opt="${pair##*:}"
    if ! [[ "${!var}" =~ ^[1-9][0-9]*$ ]]; then
        echo "ERREUR: $opt attend un entier >= 1 (reçu: '${!var}')" >&2
        exit 1
    fi
done
if ! [[ "$F2B_REPEAT_BANS" =~ ^[0-9]+$ ]]; then          # 2.140: 0 = recidivism never counted
    echo "ERREUR: --f2b-repeat-bans attend un entier >= 0 (reçu: '$F2B_REPEAT_BANS')" >&2
    exit 1
fi
for pair in "BAN_DAYS:--ban-days" "BAN_DAYS_HOSTING:--ban-days-hosting" "BAN_DAYS_ISP:--ban-days-isp" "BAN_DAYS_OTHER:--ban-days-other" "BAN_DAYS_VPN:--ban-days-vpn"; do
    var="${pair%%:*}"; opt="${pair##*:}"
    if [[ -n "${!var}" ]] && ! [[ "${!var}" =~ ^[0-9]+$ && "${!var}" -le 36500 ]]; then        # 2.73: 0 = no expiry; 100 years at most
        echo "ERREUR: $opt attend un nombre de jours entre 0 et 36500 (reçu: '${!var}')" >&2
        exit 1
    fi
done
if [[ -n "$BAN_DAYS" && -z "$BAN_IP" ]]; then
    echo "ERREUR: --ban-days s'utilise avec --ban IP (durée de ce bannissement)." >&2
    exit 1
fi
# 2.201: a shared ban. The score was reached on ANOTHER server, so no investigation runs here (the logs of this server know nothing of the
# address); everything else is checked here: format, threshold, expiry, protected addresses, CDN.
if [[ -n "$SHARED_EVIDENCE$BAN_UNTIL" ]]; then
    if [[ -z "$BAN_IP" || -z "$SHARED_EVIDENCE" || "$ASSUME_YES" != "1" ]]; then
        echo "ERREUR: --shared-evidence s'utilise avec --ban IP --yes, et --ban-until avec --shared-evidence." >&2
        exit 1
    fi
    if ! [[ "$SHARED_EVIDENCE" =~ ^[A-Za-z0-9._-]+:[0-9]/7$ ]]; then
        echo "ERREUR: --shared-evidence attend SERVEUR:N/7 (reçu: '$SHARED_EVIDENCE')" >&2
        exit 1
    fi
    if [[ -n "$BAN_UNTIL" ]] && ! { [[ "$BAN_UNTIL" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]] && date -d "$BAN_UNTIL" >/dev/null 2>&1; }; then
        echo "ERREUR: --ban-until attend une date AAAA-MM-JJ HH:MM (reçu: '$BAN_UNTIL')" >&2
        exit 1
    fi
fi
# 2.78: --investigate with several addresses: each one is investigated in turn (same program, --no-prompt), then a summary table gives the verdict
# of each and the commands to run. No ban question in this mode: the commands are shown.
IFS=', ' read -r -a INV_LISTE <<< "$INVESTIGATE_IP"
for inv_ip in "${INV_LISTE[@]}"; do
    if ! [[ "$inv_ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$inv_ip" =~ ^[0-9a-fA-F:]+:[0-9a-fA-F:]*$ ]]; then
        echo "ERREUR: --investigate attend une adresse IP (reçu: '$inv_ip')" >&2
        exit 1
    fi
done

if ! [[ "$UA_ROTATION_THRESHOLD" =~ ^[0-9]+$ ]] || [[ "$UA_ROTATION_THRESHOLD" -lt 2 ]]; then
    echo "ERREUR: --ua-rotation-threshold attend un entier >= 2 (reçu: '$UA_ROTATION_THRESHOLD')" >&2
    exit 1
fi
if ! [[ "$COORDINATION_IPS" =~ ^[0-9]+$ ]] || [[ "$COORDINATION_IPS" -lt 2 ]]; then
    echo "ERREUR: --coordination-ips attend un entier >= 2 (reçu: '$COORDINATION_IPS')" >&2
    exit 1
fi
if ! [[ "$COORDINATION_WINDOW" =~ ^[0-9]+$ ]] || [[ "$COORDINATION_WINDOW" -lt 1 ]]; then
    echo "ERREUR: --coordination-window attend un entier >= 1 (reçu: '$COORDINATION_WINDOW')" >&2
    exit 1
fi

# --- Theme de couleurs (2.86) : --theme N, puis THEME (configuration), puis NGINX_TOOLS_THEME, puis 0 ; exporte pour les programmes lances ------
THEME="${THEME:-${NGINX_TOOLS_THEME:-0}}"
if ! [[ "$THEME" =~ ^[0-4]$ ]]; then
    echo "ERREUR: --theme attend un nombre de 0 à 4 (reçu: '$THEME')" >&2
    exit 1
fi
export NGINX_TOOLS_THEME="$THEME"

# --- Couleur conditionnelle : jamais si la sortie n'est pas un terminal (fichier, mail, pipe) -------------------
if (( COLOR_ON )); then
    C_RED=$'\x1b['"$(theme_sgr '1;31')"m; C_YELLOW=$'\x1b['"$(theme_sgr '1;33')"m; C_GREEN=$'\x1b['"$(theme_sgr '1;32')"m; C_RESET=$'\x1b[0m'; C_BOLD=$'\x1b['"$(theme_sgr '1')"m
    C_MAL=$'\x1b['"$(theme_sgr '1;35')"m     # magenta : elements malveillants (URL sensibles, codes de blocage ou d'erreur, IP a bannir)
else
    C_RED=""; C_YELLOW=""; C_GREEN=""; C_RESET=""; C_MAL=""; C_BOLD=""
fi

log() { if [[ "$VERBOSE" == "1" ]]; then echo ">>> $*" >&2; fi; }

# run : execute une commande systeme en l'annoncant d'abord si -v/--verbose. Affichage via le descripteur 3 (copie
# du stderr d'origine) : ces appels masquent souvent leur propre stderr ("2>/dev/null"), ce qui ferait disparaitre
# l'annonce avec. Fonctionne aussi a l'interieur des $(...).
exec 3>&2
run() {
    if [[ "$VERBOSE" == "1" ]]; then echo ">>> $*" >&3; fi
    "$@"
}

# progress: what the program does, ONE LINE PER STEP with the elapsed time, on the error output - in a terminal or
# with --verbose; nothing in a pipe nor a scheduled task (reports stay clean). Log reads (one per
# file), DNS and whois lookups (one per address): we see that it moves forward and where, instead of a program that seems frozen.
PROGRES_ACTIF=0
if [[ "$VERBOSE" == "1" || -t 2 ]]; then PROGRES_ACTIF=1; fi
progres() {
    if (( PROGRES_ACTIF )); then printf '[%4d s] %s\n' "$SECONDS" "$*" >&3; fi
    return 0
}
progres_detail() {      # comme progres, mais SEULEMENT avec --details (lecture de chaque fichier de rotation)
    if [[ "$DO_DETAILS" == "1" ]]; then progres "$@"; fi
    return 0
}
progres_point() {       # progres_point N: un point par journal lu ("." puis " ." ensuite), sans --details
    if (( PROGRES_ACTIF )) && [[ "$DO_DETAILS" != "1" ]]; then
        if (( $1 > 1 )); then printf ' .' >&3; else printf '.' >&3; fi
    fi
    return 0
}
progres_fin_points() {  # progres_fin_points N: fin de la ligne de points (saut de ligne) si N points ont été écrits
    if (( PROGRES_ACTIF )) && [[ "$DO_DETAILS" != "1" ]] && (( $1 > 0 )); then printf '\n' >&3; fi
    return 0
}
taille_lisible() {      # taille_lisible FILE: "4 MB" (or "812 KB"), "?" if unreadable
    local o
    o=$(stat -c %s -- "$1" 2>/dev/null) || { echo "?"; return 0; }
    if (( o >= 1048576 )); then echo "$(( o / 1048576 )) Mo"; else echo "$(( (o + 1023) / 1024 )) Ko"; fi
}

# highlight: colors in magenta, in the log excerpts, what is MALICIOUS - sensitive file paths
# (.env, .git/, wp-login...) and blocking or error HTTP codes (403, 404, 429, 444, 5xx) - so that they stand out.
# Sans effet quand la sortie est redirigee (C_MAL vide). Lit l'entree standard.
surligner() {
    if [[ -z "${C_MAL:-}" ]]; then cat; return 0; fi
    # (sed: no "\|" inside a class; ERE alternation; & = matched text)
    sed -E -u "s#(/?\\.env[^ \"]*|/?\\.git/[^ \"]*|/wp-[^ \"]*|/?wp-login[^ \"]*|/?xmlrpc\\.php|/?phpmyadmin[^ \"]*|/?\\.aws/[^ \"]*|/?\\.ssh/[^ \"]*|/config\\.(php|json|yml)|/server-status)#${C_MAL}&${C_RESET}#g; s#(\" |^| |[0-9]x)(4(03|04|29|44)|5[0-9][0-9])([ ,]|$)#\\1${C_MAL}\\2${C_RESET}\\4#g"
}

# couleur_score N (2.174): colour of a score out of 7: green 0, yellow below the threshold, magenta (ban recommended) from the threshold on.
couleur_score() {
    if ! [[ "${1:-}" =~ ^[0-9]+$ ]]; then printf '%s' "$C_RESET"
    elif (( $1 >= BAN_THRESHOLD )); then printf '%s' "$C_MAL"
    elif (( $1 > 0 )); then printf '%s' "$C_YELLOW"
    else printf '%s' "$C_GREEN"; fi
}

# colorer_enquete [all] (2.174): colours what matters in the FRENCH text of an investigation (standard input): score, verdict, clues that
# fired, number of signs, sensitive URLs, command. One place for the live output and for the reports captured or read from the cache, which
# are kept without colour. A line that already has a colour is left as it is. The spans end where the messages end, so that the
# translation (apps/_traduire.py, done afterwards) still recognizes them. "all": every URL of the list is suspicious.
# No effect when the output is redirected (C_MAL empty).
colorer_enquete() {
    if [[ -z "${C_MAL:-}" ]]; then cat; return 0; fi
    SENSITIVE_RE="${SENSITIVE_RE:-}" awk -v M="$C_MAL" -v R="$C_RED" -v Y="$C_YELLOW" -v G="$C_GREEN" -v B="$C_BOLD" -v E="$C_RESET" \
        -v seuil="$BAN_THRESHOLD" -v tout="${1:-}" '
        function niveau(n) { return n + 0 >= seuil ? M : (n + 0 > 0 ? Y : G) }
        function ton(v) {
            if (v ~ /^(BANNIR|À EXAMINER)/) return M
            if (v ~ /^(GARDER|LAISSER|REFUSER)/) return Y
            return v ~ /^aucun/ ? B : G }
        function ligne(c,   t) { t = $0; match(t, /^ */); return substr(t, 1, RLENGTH) c substr(t, RLENGTH + 1) E }
        # fin(re, c): the text after the part that matches re takes the colour c
        function fin(re, c) { match($0, re); return substr($0, 1, RSTART + RLENGTH - 1) c substr($0, RSTART + RLENGTH) E }
        # nombre(re, c): the number that follows the part that matches re takes the colour c
        function nombre(re, c,   a, z) { match($0, re); a = substr($0, 1, RSTART + RLENGTH - 1); z = substr($0, RSTART + RLENGTH)
            match(z, /^[0-9]+(\/7)?/); return a c substr(z, 1, RLENGTH) E substr(z, RLENGTH + 1) }
        function valeur(re) { match($0, re); return substr($0, RSTART + RLENGTH) + 0 }
        /\033/ { print; next }
        /^ *\[✓\] / {       # yellow: sign of automation (or recidivism); red: sign of hostility
            print ligne($0 ~ /\[✓\] (Rafale|Outil de script|Double identité|Serveur loué|Récidive) ?/ ? Y : R); next }
        /^ *▶ / { match($0, /▶ [0-9a-fA-F.:]+/); if (RLENGTH > 0) $0 = substr($0, 1, RSTART - 1) Y substr($0, RSTART, RLENGTH) E substr($0, RSTART + RLENGTH); print; next }
        /^ *→ Score [0-9]\/7/ {
            if (/bannissement recommandé/) print ligne(M)
            else if (/SOUS SURVEILLANCE/) print ligne(Y)
            else if (/IP protégée|connectée à Odoo|AUTOMATISATION|moteur vérifié|adresse d.un CDN/) print ligne(G)
            else print nombre("→ Score ", niveau(valeur("→ Score ")))
            next }
        /^ *Score : [0-9]+ points/ { print nombre("Score : ", niveau(valeur("Score : "))); next }
        /^ *Signes d.hostilité : [0-9]/ { print nombre("hostilité : ", valeur("hostilité : ") > 0 ? M : G); next }
        /^ *Signes d.automatisation : [0-9]/ { print nombre("automatisation : ", valeur("automatisation : ") > 0 ? Y : G); next }
        /^ *Verdict : / { v = $0; sub(/^ *Verdict : /, "", v); print fin("^ *Verdict : ", ton(v)); next }
        /^ *verdict : .*, score [0-9?]+\/7$/ {
            v = $0; sub(/^ *verdict : /, "", v); sub(/, score .*/, "", v)
            s = $0; sub(/.*, score /, "", s); n = s; sub(/\/7$/, "", n)
            match($0, /^ *verdict : /); print substr($0, 1, RLENGTH) ton(v) v E ", score " (n == "?" ? B : niveau(n)) s E; next }
        /^ *raison retenue par l.enquête : / { print fin("enquête : ", B); next }
        /^ *Commande : / { print fin("^ *Commande : ", B); next }
        /^ *(ANALYSE ET RECOMMANDATION|Indices :|URL demandées :)$/ { print ligne(B); next }
        /^ *Liste blanche : oui/ || /^ *\[i\] Connectée à Odoo/ { print ligne(G); next }
        /^ *\[i\] (Limitation de débit|Répétition)/ || /^ *· fail2ban la bannit/ { print ligne(Y); next }
        /: [0-9]+ détections, [0-9]+ bannissements \(/ {
            if (valeur("détections, ") > 0) print nombre("détections, ", M); else print
            next }
        /^ *Codes HTTP : / { gsub(/[0-9]+x[45][0-9][0-9]/, M "&" E); print; next }
        /^ *[0-9]+x \// {
            if (tout != "" || (ENVIRON["SENSITIVE_RE"] != "" && $2 ~ ENVIRON["SENSITIVE_RE"])) print fin("^ *[0-9]+x ", M); else print
            next }
        { print }'
}
indice() { printf '      %s\n' "$*" | colorer_enquete; }      # 2.174: one clue that fired

# demander_oui QUESTION: returns 0 if the answer is yes (o, oui, y, yes, in any case), 1 otherwise - "no" by default, Enter alone,
# Ctrl-D ou Ctrl-C. Dans un terminal : lecture par readline (read -e), qui comprend la touche d'effacement que le
# terminal sends ^H or ^? (many SSH clients send ^H, which the simple read displayed as "^H" without erasing),
# les fleches, Debut/Fin ; les touches non gerees (Page precedente...) sont ignorees au lieu d'inserer des caracteres.
# The reading takes place in a SUB-SHELL: Ctrl-C stops it (default signal), the main script - whose trap
# ":" does nothing - continues; DEMANDER_INTERROMPU is then 1. (An INT trap on a "read" in the shell
# principal ne suffit pas : bash 5.2 execute le piege puis REPREND l'attente.) Hors terminal (reponse par un tube,
# e.g. "printf 'o\n' | ... --ban IP"): simple read.
DEMANDER_INTERROMPU=0
DEMANDER_REPONSE=""
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # 1.x: apps/_i18n.sh absent: no terminal preparation
demander_oui() {
    local question="$1" reply="" tmp rc=0
    DEMANDER_INTERROMPU=0; DEMANDER_REPONSE=""
    if [[ -t 0 ]]; then
        tmp=$(mktemp)
        trap ':' INT
        ( trap - INT; tty_ligne; read -e -r -p "$question" r && printf '%s' "$r" > "$tmp" ) || rc=$?
        trap - INT; ctrl_c_installer        # remet la confirmation de Ctrl+C
        reply=$(cat "$tmp" 2>/dev/null) || reply=""
        rm -f "$tmp"
        if (( rc == 130 )); then DEMANDER_INTERROMPU=1; echo; fi
    else
        tty_ligne; read -e -r -p "$question" reply || reply=""
    fi
    # 2.178: "y" and "yes" too. The question is shown as [y/N] in English, and "y" was taken as a "no".
    reply="${reply//[[:space:]]/}"
    DEMANDER_REPONSE="${reply,,}"       # 2.198: read by the questions with a third answer
    case "${reply,,}" in o|oui|y|yes) return 0 ;; *) return 1 ;; esac
}

# 2.87: strict confirmation. No default answer: asks again until the reply is o/oui/y/yes or n/non/no. Ctrl+C or end of input counts as "no".
# Return 0 = yes, 1 = no. Only used on a terminal (callers check it first).
demander_oui_strict() {
    local question="$1" reply="" rc
    DEMANDER_INTERROMPU=0
    while true; do
        reply=""; rc=0
        tty_ligne; read -e -r -p "$question" reply || rc=$?
        if (( rc != 0 )); then DEMANDER_INTERROMPU=1; echo; return 1; fi
        case "${reply,,}" in
            o|oui|y|yes) return 0 ;;
            n|non|no) return 1 ;;
            *) echo "  Réponse attendue : o (oui) ou n (non)." ;;
        esac
    done
}

# --- Firewall: ufw only if it is ACTIVE (installed but inactive, "ufw deny" records the rule without
# l'appliquer : le bannissement serait sans effet) ; sauvegarde persistante apres chaque changement ----------------
ufw_active() {
    command -v ufw >/dev/null 2>&1 && run ufw status 2>/dev/null | grep_q '^Status: active'
}

# dns_inverse IP : nom inverse (PTR), « (confirmé) » si ce nom renvoie vers la même adresse ; « aucun » sinon. Délai 5 s.
dns_inverse() {
    local ip="$1" ptr="" retour=""
    if command -v host >/dev/null 2>&1; then
        ptr=$(timeout --foreground 5 host "$ip" 2>/dev/null | { grep -m1 -oE 'pointer [^ ]+' || true; } | awk '{print $2}' | sed 's/\.$//') || ptr=""
    elif command -v getent >/dev/null 2>&1; then
        ptr=$(timeout --foreground 5 getent hosts "$ip" 2>/dev/null | awk 'NF > 1 { print $2; exit }') || ptr=""
    fi
    if [[ -z "$ptr" ]]; then
        echo "aucun"
        return 0
    fi
    retour=$(timeout --foreground 5 getent ahosts "$ptr" 2>/dev/null | awk '{print $1}' | sort -u) || retour=""
    if printf '%s\n' "$retour" | grep_q -xF "$ip"; then
        echo "$ptr (confirmé)"
    else
        echo "$ptr (NON confirmé : ce nom ne renvoie pas vers $ip)"
    fi
}
# cdn_cloudflare IP (2.150): 0 when IP is inside a Cloudflare range published in nginx/cdn/cloudflare-ips.txt.
cdn_cloudflare() {
    local ip="$1" plage
    [[ -r "$SCRIPT_DIR/nginx/cdn/cloudflare-ips.txt" ]] || return 1
    while IFS= read -r plage; do
        plage=${plage%%#*}; plage=${plage// /}
        [[ -n "$plage" ]] && ip_dans "$ip" "$plage" && return 0
    done < "$SCRIPT_DIR/nginx/cdn/cloudflare-ips.txt"
    return 1
}
# adresse_cdn IP: 0 when IP is a CDN node (Cloudflare ranges of nginx/cdn/cloudflare-ips.txt, or a reverse name of a CDN): many visitors behind it.
adresse_cdn() {
    local ip="$1" nom
    cdn_cloudflare "$ip" && return 0
    nom=$(dns_inverse "$ip")
    [[ "${nom,,}" =~ (cloudflare|akamai|fastly|incapsula|imperva|bunnycdn|b-cdn) ]]
}
# cdn_fournisseur TEXT (2.150): the CDN named by a reverse name or an RDAP organisation, in lower case; nothing otherwise.
# 2.203: Akamai also rents servers (Akamai Connected Cloud, formerly Linode): not a CDN node, anybody can attack from there.
cdn_fournisseur() {
    local t="${1,,}"
    if [[ "$t" =~ linode|akamai\ connected\ cloud ]]; then t="${t//akamai/}"; fi
    [[ "$t" =~ (cloudflare|akamai|fastly|incapsula|imperva|bunnycdn|b-cdn) ]] && printf '%s\n' "${BASH_REMATCH[1]}"
    return 0
}
# cdn_noeud IP PTR ORG NET (2.203): the CDN of this node, nothing otherwise: published range of Cloudflare, owner of the block (RDAP), or reverse
# name. The owner of an address writes its reverse name as he likes: it counts only when this name leads back to the address, otherwise an
# attacker would escape every ban with a name like x.cloudflare.example.
cdn_noeud() {
    local ip="$1" ptr="$2" org="$3" net="$4" nom
    if cdn_cloudflare "$ip"; then echo cloudflare; return 0; fi
    if [[ "${ptr,,}" == *linode* ]]; then net="$net linode"; fi
    nom=$(cdn_fournisseur "$org $net")
    if [[ -z "$nom" ]]; then
        nom=$(cdn_fournisseur "$ptr")
        if [[ -n "$nom" && "$(dns_inverse "$ip")" != *"(confirmé)" ]]; then nom=""; fi
    fi
    if [[ -n "$nom" ]]; then printf '%s\n' "$nom"; fi
    return 0
}

# 2.175: the bans of ufw ("deny from IP"). ufw applies the FIRST rule that matches: a "deny" placed after "allow 443" blocks nothing.
# ufw_bans_ips: the banned addresses, one per line (whole addresses: 45.148.10.18 is not 45.148.10.187). ufw_ban_present IP: is it one of them?
ufw_bans_ips() {
    ufw_active || return 0
    run ufw status 2>/dev/null | awk '/^Anywhere( \(v6\))? +DENY/ { sub(/ +#.*/, ""); print $NF }' | grep -E '^[0-9a-fA-F:.]+$' || true
}
ufw_ban_present() { ufw_bans_ips | grep_q -xF -- "$1"; }
# ufw_bans_mal_places: the "deny from IP" rules that come after a rule that lets everyone in (ALLOW or LIMIT from Anywhere, same family,
# IPv4 or IPv6): "IP<TAB>comment". Only the rules for every port; a "deny" limited to a port is never touched.
ufw_bans_mal_places() {
    ufw_active || return 0
    run ufw status numbered 2>/dev/null | awk '
        { sub(/^\[ *[0-9]+\] */, ""); sub(/ +$/, "") }      # 2.206: ufw pads the source with spaces, up to the end of the line
        / (ALLOW|LIMIT)( IN)? +Anywhere/ { if ($0 ~ /\(v6\)/) ouvert6 = 1; else ouvert4 = 1; next }
        /^Anywhere( \(v6\))? +DENY( IN)? +[0-9a-fA-F:.]+( +#.*)?$/ {
            c = ""; if (match($0, / +# */)) { c = substr($0, RSTART + RLENGTH); $0 = substr($0, 1, RSTART - 1) }
            ip = $NF
            if (index(ip, ":") ? ouvert6 : ouvert4) printf "%s\t%s\n", ip, c }' || true
}
# ufw_ban_en_tete IP [COMMENT]: "deny from IP" before every other rule (prepend, ufw 0.36; insert 1 before that, IPv4 only).
ufw_ban_en_tete() {
    local -a c=()
    [[ -n "${2:-}" ]] && c=(comment "$2")
    run ufw prepend deny from "$1" ${c[@]+"${c[@]}"} >/dev/null 2>&1 || run ufw insert 1 deny from "$1" ${c[@]+"${c[@]}"} >/dev/null 2>&1
}
# ufw_bans_reordonner: moves the misplaced bans before the rules that let everyone in. Sets REORDRE_OK, REORDRE_KO and REORDRE_GARDES.
# A rule that blocked nothing starts to block: never for a protected address (team, place, CDN, this server) nor for an address connected
# over SSH now. When the new rule is refused, the former one is put back.
ufw_bans_reordonner() {
    local ip com ssh_ips ssh_con="${SSH_CONNECTION:-}"      # 2.177: not set under sudo, cron or a console
    REORDRE_OK=0; REORDRE_KO=0; REORDRE_GARDES=0
    local col="${IP_LARGEUR:-15}" ipc                       # 2.207: the addresses in a column (15: the longest IPv4 address)
    ssh_ips=$( { who 2>/dev/null | sed -nE 's/.*\(([0-9a-fA-F:.]+)\)$/\1/p'; printf '%s\n' "${ssh_con%% *}"; } | sort -u) || ssh_ips=""
    while IFS=$'\t' read -r ip com <&7; do
        [[ -n "$ip" ]] || continue
        printf -v ipc '%-*s' "$col" "$ip"
        if protected_ip_reason "$ip" >/dev/null || adresse_cdn "$ip" || printf '%s\n' "$ssh_ips" | grep_q -xF -- "$ip"; then
            echo "  ${C_YELLOW}[ATTN]${C_RESET} $ipc : règle non déplacée (adresse protégée, de CDN ou connectée en SSH) ; à examiner : nginx-log-audit.sh --investigate $ip"
            REORDRE_GARDES=$((REORDRE_GARDES + 1)); continue
        fi
        if run ufw delete deny from "$ip" >/dev/null 2>&1 && ufw_ban_en_tete "$ip" "$com"; then
            echo "  ${C_GREEN}[OK]${C_RESET}   $ipc : règle ufw déplacée avant les autorisations, le blocage est maintenant effectif"
            REORDRE_OK=$((REORDRE_OK + 1))
        else
            ufw_ban_present "$ip" || run ufw deny from "$ip" >/dev/null 2>&1 || true
            echo "  ${C_RED}[FAIL]${C_RESET} $ipc : déplacement de la règle ufw impossible"
            REORDRE_KO=$((REORDRE_KO + 1))
        fi
    done 7< <(ufw_bans_mal_places)
}

# 2.112: manual bans kept by nftables itself. A rule added with iptables (or nft) lives in the kernel only: nftables loads
# /etc/nftables.conf at boot, which flushes the ruleset and includes /etc/nftables.d/*.conf (YunoHost writes its own file there).
# This file holds the table rlq_bans: a set of addresses and a chain of priority -10 (before the YunoHost chain of priority 0),
# so that a banned address is dropped even where the YunoHost rules accept it (ports 80, 443). Rewritten, then loaded, after each
# manual ban or unban. Its addresses are those of the file plus the iptables DROP rules of this program, without the one being
# lifted: after a reboot the file is the only source left.
NFT_BANS_FILE="${NGINX_LOG_AUDIT_NFT_BANS_FILE:-/etc/nftables.d/rlq-bans.conf}"
NFT_BANS_CONF="${NGINX_LOG_AUDIT_NFT_CONF:-/etc/nftables.conf}"

nft_bans_lire() {
    [[ -r "$NFT_BANS_FILE" ]] || return 0
    grep -E '^ *set bans ' "$NFT_BANS_FILE" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' || true
}

# 2.215: Fedora, RHEL, openSUSE and Arch have no netfilter-persistent, and nftables.service conflicts with firewalld: a small unit loads the file of
# the bans at boot, after the firewall of the distribution. Its table is separate: a reload of firewalld does not touch it.
NFT_BANS_UNIT="${NGINX_LOG_AUDIT_NFT_UNIT:-/etc/systemd/system/rlq-bans.service}"
nft_bans_autre_systeme() {
    case "$(requis_gestionnaire)" in dnf|zypper|pacman) command -v nft >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 && ! ufw_active ;; *) return 1 ;; esac
}
nft_bans_unite() {
    local texte
    texte="# Written by nginx-log-audit.sh: loads the manual bans at boot. To remove it: systemctl disable --now rlq-bans.service
[Unit]
Description=Manual bans of nginx-log-audit.sh
After=firewalld.service nftables.service iptables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f $NFT_BANS_FILE
[Install]
WantedBy=multi-user.target"
    if [[ "$(cat "$NFT_BANS_UNIT" 2>/dev/null)" != "$texte" ]]; then
        printf '%s\n' "$texte" > "$NFT_BANS_UNIT" 2>/dev/null || return 0
        run systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    run systemctl enable rlq-bans.service >/dev/null 2>&1 || true
    return 0
}

# nft_bans_ecrire [IP] : writes the file and loads the table. IP (optional) is left out, as being lifted.
nft_bans_ecrire() {
    local retirer="${1:-}" ips elems tmp
    command -v nft >/dev/null 2>&1 || return 0
    if ! grep -q 'nftables\.d' "$NFT_BANS_CONF" 2>/dev/null && ! nft_bans_autre_systeme; then
        # 2.199: said only when nothing else keeps the rules. On Odoo (iptables-persistent) and BigBlueButton (ufw), nftables is not used: the
        # warning was false, even at a lift ("ban not kept"), just before "rules saved".
        if command -v netfilter-persistent >/dev/null 2>&1 || ufw_active; then return 0; fi
        echo "${C_YELLOW}nftables ne charge pas $NFT_BANS_FILE au démarrage ($NFT_BANS_CONF) : bannissement non conservé.${C_RESET}"
        return 0
    fi
    ips="$({ nft_bans_lire; iptables -S INPUT 2>/dev/null | sed -nE 's#^-A INPUT -s ([0-9.]+)(/32)? -j DROP$#\1#p'; } \
        | grep -vxF -- "$retirer" | grep -E '^[0-9.]+$' | sort -u || true)"
    tmp="$(mktemp)" || return 0
    {
        echo "# Bannissements manuels de nginx-log-audit.sh : charges au demarrage par nftables (/etc/nftables.conf)."
        echo "# Genere par nginx-log-audit.sh : ne pas modifier a la main."
        echo "table inet rlq_bans {"
        if [[ -n "$ips" ]]; then
            elems="$(paste -sd, - <<<"$ips" | sed 's/,/, /g')"
            echo "    set bans { type ipv4_addr; elements = { $elems }; }"
        else
            echo "    set bans { type ipv4_addr; }"
        fi
        echo "    chain input { type filter hook input priority -10; policy accept; ip saddr @bans drop; }"
        echo "}"
    } > "$tmp"
    mkdir -p "$(dirname "$NFT_BANS_FILE")" 2>/dev/null || true
    if ! install -m 644 "$tmp" "$NFT_BANS_FILE" 2>/dev/null; then
        rm -f "$tmp"
        echo "${C_RED}Écriture impossible : $NFT_BANS_FILE (droits ?).${C_RESET}" >&2
        return 0
    fi
    rm -f "$tmp"
    run nft delete table inet rlq_bans >/dev/null 2>&1 || true
    if run nft -f "$NFT_BANS_FILE" >/dev/null 2>&1; then
        if ! grep -q 'nftables\.d' "$NFT_BANS_CONF" 2>/dev/null; then nft_bans_unite; fi
        echo "${C_GREEN}Bannissements conservés par nftables : $NFT_BANS_FILE ($(grep -c . <<<"$ips") adresse(s)).${C_RESET}"
    else
        echo "${C_RED}nft -f $NFT_BANS_FILE a échoué : lancer « nft -c -f $NFT_BANS_FILE » pour voir l'erreur.${C_RESET}" >&2
    fi
    return 0
}

# nftables keeps the manual bans across a reboot when /etc/nftables.conf includes /etc/nftables.d/ and nftables starts at boot:
# the file written by nft_bans_ecrire is then loaded by nftables itself, with no backup tool to install.
nft_bans_persistant() {
    [[ -f "$NFT_BANS_FILE" ]] || return 1
    if [[ -f "$NFT_BANS_UNIT" ]] && nft_bans_autre_systeme && systemctl is-enabled rlq-bans.service >/dev/null 2>&1; then return 0; fi
    grep -q 'nftables\.d' "$NFT_BANS_CONF" 2>/dev/null || return 1
    command -v systemctl >/dev/null 2>&1 && systemctl is-enabled nftables >/dev/null 2>&1
}

# Rend les regles iptables permanentes (survie au redemarrage), dans l'ordre :
#   1. ufw actif : rien a faire, ufw enregistre lui-meme ses regles ;
#   2. nftables charge le fichier rlq-bans.conf au demarrage : le bannissement survit, rien a installer ;
#   3. netfilter-persistent installe : sauvegarde, puis retrait des chaines fail2ban (f2b-*), que fail2ban recree au demarrage ;
#   4. paquet yunohost installe : iptables-persistent est en conflit avec lui (apt le refuse) : on ne l'installe jamais ;
#   5. sinon : installation de iptables-persistent et ipset-persistent (root, apt).
persist_firewall() {
    if ufw_active; then
        echo "${C_GREEN}Règle permanente : ufw enregistre lui-même ses règles (survit au redémarrage).${C_RESET}"
        return 0
    fi
    nft_bans_ecrire ""
    if nft_bans_persistant; then
        echo "${C_GREEN}Règle permanente : nftables charge $NFT_BANS_FILE au démarrage (survit au redémarrage).${C_RESET}"
        return 0
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if run netfilter-persistent save >/dev/null 2>&1; then
            local f
            for f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets; do
                if [[ -f "$f" ]] && grep -q 'f2b-' "$f" 2>/dev/null; then
                    run sed -i '/f2b-/d' "$f"
                fi
            done
            echo "${C_GREEN}Règles sauvegardées (netfilter-persistent save, chaînes fail2ban exclues) : survivront au redémarrage.${C_RESET}"
        else
            echo "${C_YELLOW}Échec de netfilter-persistent save : règle en mémoire seulement jusqu'au prochain redémarrage.${C_RESET}"
        fi
        return 0
    fi
    if dpkg -s yunohost >/dev/null 2>&1; then
        # YunoHost ships its own package that conflicts with iptables-persistent: apt would refuse the install, and forcing it would break YunoHost.
        echo "${C_YELLOW}Règle en mémoire seulement : YunoHost est installé, et iptables-persistent est en conflit avec son paquet (non installé).${C_RESET}"
        echo "${C_YELLOW}Pour la rendre permanente : inclure /etc/nftables.d/*.conf dans $NFT_BANS_CONF et activer nftables (systemctl enable nftables).${C_RESET}"
        return 0
    fi
    if { ! command -v ufw >/dev/null 2>&1 || [[ "${FIREWALL_TOOL:-}" == "iptables" ]]; } && [[ "$(requis_gestionnaire)" == apt-get ]] && command -v apt-get >/dev/null 2>&1 && [[ "$(id -u)" == "0" ]]; then
        # Neither ufw nor a backup tool: the firewall is iptables alone, whose rules disappear at reboot - we install what keeps them (iptables-persistent removes nothing
        # without ufw; with ufw installed, apt would remove it, hence the exclusion above). 2.188: a server whose profile says iptables (Odoo)
        # does not use ufw: ufw_active was false above, so removing it takes no protection away.
        echo "${C_YELLOW}Aucun outil de sauvegarde des règles : installation de iptables-persistent et ipset-persistent...${C_RESET}"
        if DEBIAN_FRONTEND=noninteractive run apt-get install -y iptables-persistent ipset-persistent >/dev/null 2>&1 && command -v netfilter-persistent >/dev/null 2>&1; then
            persist_firewall
            return 0
        fi
        echo "${C_RED}Installation de iptables-persistent en échec : lancer « apt-get install iptables-persistent ipset-persistent » et lire l'erreur.${C_RESET}"
    fi
    echo "${C_YELLOW}Règle en mémoire seulement : aucun outil de sauvegarde installé (netfilter-persistent absent).${C_RESET}"
    if [[ "$(requis_gestionnaire)" != apt-get ]]; then
        echo "${C_YELLOW}Pour la rendre permanente : installer nftables, puis relancer ce bannissement.${C_RESET}"
    elif command -v ufw >/dev/null 2>&1 && [[ "${FIREWALL_TOOL:-}" != "iptables" ]]; then
        echo "${C_YELLOW}ufw est installé (inactif) : NE PAS installer iptables-persistent, apt supprimerait ufw.${C_RESET}"
    else
        echo "${C_YELLOW}Pour la rendre permanente : apt install iptables-persistent ipset-persistent, puis relancer ce${C_RESET}"
        echo "${C_YELLOW}bannissement (ou lancer sync-crowdsec-blocklist.sh, qui installe et configure ces paquets).${C_RESET}"
    fi
}

# --- IP protegees : jamais proposees au bannissement (sections [9]/[10], --investigate), --ban refuse ou avertit ---
# Address lists: WHITE LIST (team) and PLACES (/etc/default/nginx-tools-*.conf, outside the archives) - common reader apps/_listes.sh.
# No address is written in this program: without a white list, no address is protected by this list (the protections of the server
# itself, of the private network and of nginx "allow" rules remain active).
# shellcheck source=/dev/null
[[ -r "$SCRIPT_DIR/apps/_listes.sh" ]] && . "$SCRIPT_DIR/apps/_listes.sh"
TEAM_IPS=$(listes_blanche | listes_valides | cut -d "$LISTES_SEP" -f1 | tr '\n' ' ') || TEAM_IPS=""
LIEUX_LIGNES=$(listes_lieux | listes_valides) || LIEUX_LIGNES=""
listes_resume | entete_aligner >&2
# migrer_chemin OLD NEW: renaming of the programs in 2.0 - renames a file or directory from the old name
# s'il existe et que le nouveau n'existe PAS encore (jamais d'ecrasement) ; silencieux si rien a faire ou si les
# droits manquent (le programme continue avec le nouveau chemin).
migrer_chemin() {
    local ancien="$1" nouveau="$2"
    if [[ -e "$ancien" && ! -e "$nouveau" ]]; then
        mkdir -p "$(dirname "$nouveau")" 2>/dev/null || true
        if mv "$ancien" "$nouveau" 2>/dev/null; then
            echo "Migration (renommage des programmes, version 2.0) : $ancien → $nouveau" >&2
        fi
    fi
    return 0
}
[[ -z "${NGINX_LOG_AUDIT_STATE_DIR:-}" ]] && migrer_chemin "$HOME/.local/state/chk-nginx-logs" "$HOME/.local/state/nginx-log-audit"
# Noms de fichiers d'etat en anglais (2.2) : bannissements.tsv -> bans.tsv, ip-publique -> public-ip.
ETAT_MIGR="${NGINX_LOG_AUDIT_STATE_DIR:-$HOME/.local/state/nginx-log-audit}"
migrer_chemin "$ETAT_MIGR/bannissements.tsv" "$ETAT_MIGR/bans.tsv"
migrer_chemin "$ETAT_MIGR/ip-publique" "$ETAT_MIGR/public-ip"
PUBLIC_IP_CACHE="${NGINX_LOG_AUDIT_STATE_DIR:-$HOME/.local/state/nginx-log-audit}/public-ip"
# --- Hosting providers (rented servers): reverse DNS (PTR) and, 2.72, owner of the address block (RDAP) -----------------------------------
# Defined here, before the --ban block, which uses them too (2.73: duration of the ban by origin).
CLOUD_PTR_RE='ip-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}\.(eu|net|us)$|amazonaws\.com|googleusercontent\.com|compute\.|cloudapp\.|azure|ovh\.(net|com|ca)|hetzner|your-server\.de|digitalocean|linode|akamai|vultr|contabo|scaleway|oraclecloud|aliyun|alibaba|tencent|leaseweb|m247|choopa|hwclouds|kimsufi|hostinger|ionos'
# 2.72: owner of the address block (RDAP organisation, network name or abuse mailbox), when the reverse DNS does not show the provider
# (140.82.7.85: Vultr Holdings, LLC, PTR valtrona.eu). Names of providers, plus a few generic words of the trade.
CLOUD_ORG_RE='amazon|(^|[^a-z])aws([^a-z]|$)|vultr|choopa|digitalocean|linode|akamai connected cloud|(^|[^a-z])ovh|hetzner|scaleway|online s\.?a\.?s|contabo|leaseweb|m247|oracle|google cloud|google llc|microsoft|alibaba|aliyun|tencent|huawei cloud|ionos|hostinger|kamatera|hostwinds|colocrossing|datacamp|cdn77|g-core|gcore|interserver|quadranet|selectel|timeweb|netcup|hostkey|hosting|data ?cent(er|re)|colocation|h4y technologies|@[a-z0-9.-]*host[a-z0-9-]*\.[a-z]'
# reseau_lire IP (2.72): owner of the address block through apps/_reseau.py (RDAP, then whois; cache of addresses), without display.
# Sets RESEAU_ORG, RESEAU_NET, RESEAU_PLAGE, RESEAU_PAYS, RESEAU_ABUS, RESEAU_REGISTRE, RESEAU_SOURCE (all empty when unknown).
RESEAU_LU_IP=""; RESEAU_LU=""; VPN_LU_CLE=""; VPN_LU=""
reseau_lire() {
    local ip="$1" ligne="" reseau_py="${APPS_DIR:-$SCRIPT_DIR/apps}/_reseau.py"
    RESEAU_ORG=""; RESEAU_NET=""; RESEAU_PLAGE=""; RESEAU_PAYS=""; RESEAU_ABUS=""; RESEAU_REGISTRE=""; RESEAU_SOURCE=""
    # 2.197: asked up to 3 times by one investigation: the answer (even empty) is kept for the run
    if [[ "$RESEAU_LU_IP" == "$ip" ]]; then ligne="$RESEAU_LU"
    elif [[ -r "$reseau_py" ]] && command -v python3 >/dev/null 2>&1; then
        if [[ "$VERBOSE" == "1" ]]; then     # --verbose is passed to the component: its commands (curl, whois) are displayed
            ligne=$(run python3 "$reseau_py" --verbose --raw "$ip" 2>&3) || ligne=""
        else
            ligne=$(run python3 "$reseau_py" --raw "$ip" 2>/dev/null) || ligne=""
        fi
    fi
    RESEAU_LU_IP="$ip"; RESEAU_LU="$ligne"
    [[ -n "$ligne" ]] || { RESEAU_LABEL=""; return 1; }
    IFS=$'\037' read -r RESEAU_ORG RESEAU_NET RESEAU_PLAGE RESEAU_PAYS RESEAU_ABUS RESEAU_REGISTRE RESEAU_SOURCE <<< "$ligne"
    # 2.77: the name to show - the organisation, unless it says nothing ("Admin", "Abuse", "-"...), then the network name (same rule as apps/_vpn.py).
    RESEAU_LABEL="$RESEAU_ORG"
    if [[ -z "$RESEAU_ORG" ]] || printf '%s' "$RESEAU_ORG" | grep -qiE "$GENERIC_ORG_RE"; then RESEAU_LABEL="${RESEAU_NET:-$RESEAU_ORG}"; fi
    return 0
}
# RDAP organisation names that say nothing about the owner (2.77; 45.138.12.41: organisation "Admin", network TC-DATACENTER-LIMITED).
GENERIC_ORG_RE='^[^[:alnum:]]*(admin(istrator)?|abuse|noc|hostmaster|network( operations?)?|support|technical( contact)?|tech|n/?a|none|private|unknown|not disclosed|redacted( for privacy)?|data protected|-+)[^[:alnum:]]*$'
# vpn_lire IP (2.75, 2.76): VPN, Tor, relay or hosting provider behind the address, through apps/_vpn.py (owner read by reseau_lire, official
# list of the Tor exits cached one day). Sets VPN_TYPE (VPN, Tor, Relay, Hosting or empty), VPN_NOM, VPN_TOR (1/0), VPN_TOR_DATE. Never an error.
vpn_lire() {
    local ip="$1" ligne="" cle="$1|$RESEAU_ORG|$RESEAU_NET|$RESEAU_ABUS" vpn_py="${APPS_DIR:-$SCRIPT_DIR/apps}/_vpn.py"
    VPN_TYPE=""; VPN_NOM=""; VPN_TOR=0; VPN_TOR_DATE=""
    if [[ "$VPN_LU_CLE" == "$cle" ]]; then ligne="$VPN_LU"        # 2.197: as reseau_lire
    elif [[ -r "$vpn_py" ]] && command -v python3 >/dev/null 2>&1; then
        if [[ "$VERBOSE" == "1" ]]; then
            ligne=$(run python3 "$vpn_py" "$ip" --org "$RESEAU_ORG" --net "$RESEAU_NET" --abuse "$RESEAU_ABUS" --verbose 2>&3) || ligne=""
        else
            ligne=$(run python3 "$vpn_py" "$ip" --org "$RESEAU_ORG" --net "$RESEAU_NET" --abuse "$RESEAU_ABUS" 2>/dev/null) || ligne=""
        fi
    fi
    VPN_LU_CLE="$cle"; VPN_LU="$ligne"
    [[ -n "$ligne" ]] || return 0
    # shellcheck disable=SC2034  # 2.75: VPN_TOR (1/0) is part of the output of vpn_lire, read by no caller in this version
    IFS=$'\037' read -r VPN_TYPE VPN_NOM VPN_TOR VPN_TOR_DATE _ <<< "$ligne"
    return 0
}
# reseau_hebergeur (2.72): 0 when the owner read by reseau_lire is a hosting provider (CLOUD_ORG_RE on the organisation, the network name
# and the abuse mailbox), 1 otherwise or when unknown.
# 2.183: an abuse mailbox whose domain contains "host" (abuse@host4yourself.com) is a hosting provider: H4Y Technologies LLC has no
# hosting word in its name.
reseau_hebergeur() {
    [[ -n "$RESEAU_ORG$RESEAU_NET$RESEAU_ABUS" ]] || return 1
    printf '%s %s %s' "$RESEAU_ORG" "$RESEAU_NET" "$RESEAU_ABUS" | grep -qiE "$CLOUD_ORG_RE"
}
# Journal des bannissements et levees manuels : --unban-check, --investigate et --ban-history affichent la date, l'heure et la
# justification. Colonnes (TAB) : date heure | evenement (banni / leve) | IP | justification | origine (compte et programme).
# Les 3 premieres colonnes ne changent jamais : web-monitor.py --summary et --list-users les lisent. 4e colonne : avant la 2.40,
# seulement l'origine d'un import (BAN_NOTE) ; une ligne plus ancienne n'a que 3 colonnes (justification inconnue).
BAN_LOG="${NGINX_LOG_AUDIT_STATE_DIR:-$HOME/.local/state/nginx-log-audit}/bans.tsv"
# Une seule ligne, sans TAB ni retour de ligne ni code de controle (le fichier est lu colonne par colonne), 300 caracteres au plus.
nettoyer_texte() {
    local t
    t=$(printf '%s' "$1" | tr '\t\r\n' '   ' | tr -d '\000-\010\013\014\016-\037\177' | sed -E 's/  +/ /g; s/^ //; s/ $//')
    printf '%s' "${t:0:300}"            # in characters (UTF-8 locale), never in the middle of an accented letter
}
# Qui a demande l'action : le compte (sudo compris) et le programme appelant avec son option principale (web-monitor.py
# --ban-recommended, app-log-live.py, nginx-log-audit.sh --unban-check or the report...), otherwise "command line". Walks up
# the parent processes (/proc, 8 levels at most) skipping the wrappers of THIS call (sudo, timeout, bash... whose line contains
# already --ban or --unban of this program). Never an error.
origine_appel() {
    local qui="${SUDO_USER:-${USER:-$(id -un 2>/dev/null || echo root)}}" pid="$PPID" niveau mot prog="" opt="" meme
    local -a args
    for (( niveau = 0; niveau < 8 && pid > 1; niveau++ )); do
        [[ -r "/proc/$pid/cmdline" ]] || break
        mapfile -d '' -t args < "/proc/$pid/cmdline" 2>/dev/null || break       # one argument per element (NUL separated)
        prog=""; opt=""; meme=0
        for mot in "${args[@]}"; do
            [[ "$mot" == *[[:space:]]* ]] && continue                           # e.g. "bash -c 'script...'": not a program name
            case "$mot" in
                *web-monitor.py|*app-log-live.py|*app-log-check.py|*nginx-log-audit.sh|*nginx-hardening.sh) [[ -z "$prog" ]] && prog=$(basename "$mot") ;;
                --ban|--unban) [[ "$prog" == nginx-log-audit.sh ]] && meme=1 ;;
                --*) [[ -n "$prog" && -z "$opt" ]] && opt="${mot%%=*}" ;;
            esac
        done
        if [[ -n "$prog" && "$meme" == "0" ]]; then
            [[ "$prog" == nginx-log-audit.sh && -z "$opt" ]] && opt="(rapport)"
            printf '%s via %s%s' "$qui" "$prog" "${opt:+ $opt}"
            return 0
        fi
        pid=$(awk '/^PPid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null) || break
        [[ -n "$pid" ]] || break
    done
    printf '%s via ligne de commande' "$qui"
}
# note_ban EVENT IP [EXPIRY ORIGIN]: one line of the journal. 2.73: EXPIRY ("YYYY-MM-DD HH:MM" or "jamais") and ORIGIN (e.g. "hébergeur : Vultr
# Holdings, LLC") are columns 6 and 7, written for the events "banni" and "echeance" (expiry date fixed for a ban recorded before 2.73).
note_ban() {
    if [[ "$1" == banni ]]; then GATE_NOTED=1; fi      # 2.134: the ban is in bans.tsv: a later interruption is not "not blocked"
    mkdir -p "$(dirname "$BAN_LOG")" 2>/dev/null || return 0
    local raison
    raison=$(nettoyer_texte "${BAN_NOTE:+$BAN_NOTE${BAN_REASON:+ — }}${BAN_REASON}")
    if [[ -n "${3:-}" ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%d %H:%M')" "$1" "$2" "${raison:--}" "$(nettoyer_texte "$(origine_appel)")" \
            "$3" "$(nettoyer_texte "${4:--}")" >> "$BAN_LOG" 2>/dev/null || true
    else
        printf '%s\t%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%d %H:%M')" "$1" "$2" "${raison:--}" "$(nettoyer_texte "$(origine_appel)")" >> "$BAN_LOG" 2>/dev/null || true
    fi
    case "$1" in banni) resultats_marquer "$2" banni ;; leve) resultats_marquer "$2" leve ;; esac
}

# 2.117: the result table (apps/_resultats_ip.py, SQLite) is kept up to date. Errors are ignored: the table never stops a ban.
# 2.135: key of a cached result: program version AND machine, environment and application. A result made on another
# machine (PROD and DEV sharing the table, a copy of the table) or for another environment never answers here: its logs are not ours.
resultats_cle() {
    printf '%s host=%s env=%s app=%s' "$SCRIPT_VERSION" "$(hostname -s 2>/dev/null || echo unknown)" "${ENV:-}" "${APP_NAME:-}"
}
resultats_enregistrer() {
    [[ -r "$RESULTATS_PY" && "${ENQUETE_INCOHERENTE:-0}" != "1" && -n "${INV_IP:-}" ]] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 "$RESULTATS_PY" --write "$INV_IP" "${INV_SCORE:-0}" "${INV_HOSTILE:-0}" "${INV_SQLI:-0}" "$INV_VERDICT" "${INV_RAISON:-}" "$(resultats_cle)" >/dev/null 2>&1 || true
}

resultats_marquer() {
    [[ -r "$RESULTATS_PY" ]] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 "$RESULTATS_PY" --mark "$1" "$2" >/dev/null 2>&1 || true
}

# 2.119: cache_enquete IP SORTIE RESUME : in --unban-check and --unban-recommended (2.122; without --refresh), an address investigated less than CACHE_HEURES hours ago
# keeps its result from the table: SORTIE and RESUME are filled as the output of --investigate would fill them. Returns 1 when there is no
# usable result (the investigation runs as before).
cache_enquete() {
    local ip="$1" sortie="$2" resume="$3" ligne verdict raison score date prot rapport_txt cle
    [[ ( "$DO_UNBAN_CHECK" == "1" || "$DO_UNBAN_RECOMMENDED" == "1" ) && "$REFRESH" != "1" && "$CACHE_HEURES" -gt 0 && -r "$RESULTATS_PY" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    # 2.120: an address that is protected now (white list, team, CDN...) is never answered from the cache: the investigation decides.
    if prot=$(protected_ip_reason "$ip") && [[ -n "$prot" ]]; then return 1; fi
    cle=$(resultats_cle)
    ligne=$(python3 "$RESULTATS_PY" --read "$ip" --max-hours "$CACHE_HEURES" --program-version "$cle" 2>/dev/null) || return 1
    [[ -n "$ligne" ]] || return 1
    IFS=$'\x1f' read -r verdict raison score date <<< "$ligne"
    [[ -n "$verdict" && "$score" =~ ^[0-9]+$ ]] || return 1
    # 2.135: a LIFT is never proposed from the cache. Lifting is the risky direction (45.153.34.39: a cached "LEVER" with
    # "no trace", while a new investigation found 14 attempts at the catch-all sensor and said "GARDER"): a new investigation decides.
    [[ "$verdict" == "LEVER LE BANNISSEMENT" ]] && return 1
    # 2.126: the full report of the last investigation is read back from the table (same version, not older than CACHE_HEURES);
    # without it, only the summary line is shown, as before.
    # 2.135: the cached report always says so, right under its title (it used to look like a new investigation).
    # 2.141: without the full report (result written by a direct --investigate or by the gate of fail2ban, which do not keep it), the cache
    # is not used: a new investigation runs. The question "Bannir durablement ?" used to come with an empty "ANALYSE ET RECOMMANDATION"
    # block and no justification at all (20.217.192.216, score 6/7).
    rapport_txt=$(python3 "$RESULTATS_PY" --read-report "$ip" --max-hours "$CACHE_HEURES" --program-version "$cle" 2>/dev/null) || rapport_txt=""
    [[ -n "$rapport_txt" ]] || return 1
    printf '%s\n' "$rapport_txt" | awk -v note="(résultat en cache, enquête du $date : --refresh pour une nouvelle enquête)" '
        { print } !vu && /ANALYSE ET RECOMMANDATION/ { print " " note; vu = 1 }
        END { if (!vu) print note }' > "$sortie"
    printf '  RÉSUMÉ|%s|%s|%s|0|%s\n' "$ip" "$verdict" "$raison" "$score" >> "$resume"
    return 0
}

# 2.102: a ban asked by a fail2ban jail (--reason "fail2ban <jail>") and REFUSED by the gate is written in gate-refusals.tsv, next to bans.tsv:
# date time | jail | IP | why. Shown by web-monitor.py --alert-history with the bans: the administrator sees every automatic decision,
# accepted or refused, without e-mail. Never an error.
GATE_REFUSALS_LOG="$(dirname "$BAN_LOG")/gate-refusals.tsv"
note_gate_refusal() {
    local demandeur
    if [[ -n "$SHARED_EVIDENCE" ]]; then demandeur="partage ${SHARED_EVIDENCE%%:*}"      # 2.201
    elif [[ "${BAN_REASON:-}" == fail2ban\ * ]]; then demandeur="${BAN_REASON#fail2ban }"
    else return 0; fi
    GATE_NOTED=1
    mkdir -p "$(dirname "$GATE_REFUSALS_LOG")" 2>/dev/null || return 0
    printf '%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%d %H:%M')" "$(nettoyer_texte "$demandeur")" "$1" "$(nettoyer_texte "$2")" \
        >> "$GATE_REFUSALS_LOG" 2>/dev/null || true
}

# 2.204: an address refused by the gate and still active was banned, investigated, refused and lifted again and again (118.194.251.101: 7 times in
# 3 minutes on 2026-12-23). Its last refusal is kept GATE_REPEAT_S seconds, with what the logs held at that time.
GATE_REPEAT_S="${NGINX_TOOLS_GATE_REPEAT_S:-600}"
GATE_RECENT_DIR="$(dirname "$BAN_LOG")/gate-recent"
GATE_REPEAT_CODE=76          # exit code read by the action nginx-gate-ban (nginx-hardening.sh): the address leaves the jail later
GATE_SIGNS=""
# gate_signs IP: "PROBES CATCHALL SITE SQLI": its lines in the active logs of nginx (archives left out: a fraction of a second).
gate_signs() {
    local ipre site
    ipre="^$(printf '%s' "$1" | sed 's/[.]/\\./g') "
    site=$(find /var/log/nginx -maxdepth 1 -type f -name '*access.log' ! -name '*catchall*' -exec grep -hE -- "$ipre" {} + 2>/dev/null) || true
    printf '%s %s %s %s\n' "$(cat /var/log/nginx/blocked-probes.log 2>/dev/null | grep -cE -- "$ipre" || true)" \
        "$(find /var/log/nginx -maxdepth 1 -type f -name '*catchall*.log' -exec cat {} + 2>/dev/null | grep -cE -- "$ipre" || true)" \
        "$(printf '%s' "$site" | grep -c . || true)" "$(printf '%s' "$site" | grep -Eic -- "$SQLI_RE" || true)"
}
# gate_remember IP: keeps this refusal, with the signs read BEFORE the investigation (the requests received meanwhile count as new).
gate_remember() {
    [[ -n "$GATE_JAIL" && -n "$GATE_SIGNS" ]] || return 0
    mkdir -p "$GATE_RECENT_DIR" 2>/dev/null || return 0
    find "$GATE_RECENT_DIR" -maxdepth 1 -type f -mmin +60 -delete 2>/dev/null || true
    printf '%s %s\n' "$(date +%s)" "$GATE_SIGNS" > "$GATE_RECENT_DIR/$1" 2>/dev/null || true
}
# gate_same_refusal IP: 0 when IP was refused less than GATE_REPEAT_S seconds ago and shows nothing new since: no log where its requests doubled,
# no new SQL injection. A kind of request seen for the first time counts as doubled. Sets GATE_AGE (seconds since that refusal).
gate_same_refusal() {
    local -a avant=() ici=()
    local i
    [[ "$GATE_REPEAT_S" =~ ^[0-9]+$ && -r "$GATE_RECENT_DIR/$1" ]] || return 1
    read -r -a avant < "$GATE_RECENT_DIR/$1" || return 1
    read -r -a ici <<< "$GATE_SIGNS"
    [[ "${avant[*]} ${ici[*]}" =~ ^[0-9]+(\ [0-9]+){8}$ ]] || return 1
    GATE_AGE=$(( $(date +%s) - avant[0] ))
    (( GATE_AGE >= 0 && GATE_AGE < GATE_REPEAT_S )) || return 1
    for i in 0 1 2; do
        if (( ici[i] > avant[i+1] && ici[i] >= 2 * avant[i+1] )) || (( ici[i] < avant[i+1] )); then return 1; fi      # fewer lines: log rotated
    done
    (( ici[3] <= avant[4] ))
}

# --- Expiry of manual bans (2.73) ----------------------------------------------------------------------------------------------------------
# A firewall ban is no longer kept forever: an address is reassigned (a cloud instance to another customer, a home line to another subscriber).
# The duration depends on the origin of the address, decided by provenance_ip; the expiry is written in bans.tsv; --unban-expired lifts it.
# Reverse DNS of an access provider's customer line (words of the trade, or the address itself written in the name).
ISP_PTR_RE='(^|[.-])(dyn|dynamic|dhcp|dsl|adsl|vdsl|xdsl|cable|pool|ppp|pppoe|ftth|fttx|fibre|fiber|broadband|cust|customer|client|clients|res|resi|residential|home|subscriber|cpe|wireless|mobile|lte|cgnat)([0-9.-]|$)'
# provenance_ip IP: sets PROV_TYPE ("vpn", "hebergeur", "acces" or "inconnue") and PROV_TEXTE (shown and written in bans.tsv). Reverse DNS first, then
# the owner of the block (RDAP, reseau_lire) for a hosting provider. Never an error; without network, "inconnue".
provenance_ip() {
    local ip="$1" ptr="" a b c d
    PROV_TYPE="inconnue"; PROV_TEXTE="provenance inconnue"
    # 2.185: VPN, Tor or relay exit FIRST (most of them are in a data center): the address is shared by many people, so the ban is short.
    reseau_lire "$ip" || true
    vpn_lire "$ip"
    case "$VPN_TYPE" in
        VPN)   PROV_TYPE="vpn"; PROV_TEXTE="VPN : ${VPN_NOM:-$RESEAU_LABEL}"; return 0 ;;
        Tor)   PROV_TYPE="vpn"; PROV_TEXTE="sortie Tor"; return 0 ;;
        Relay) PROV_TYPE="vpn"; PROV_TEXTE="relais : ${VPN_NOM:-$RESEAU_LABEL}"; return 0 ;;
    esac
    ptr=$(run timeout --foreground 3 host "$ip" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//' | head -1) || ptr=""
    [[ -n "$ptr" ]] || ptr=$(run timeout --foreground 3 getent hosts "$ip" 2>/dev/null | awk '{print $2}' | head -1) || ptr=""
    if [[ -n "$ptr" ]] && printf '%s' "$ptr" | grep_q -iE "$CLOUD_PTR_RE"; then
        PROV_TYPE="hebergeur"; PROV_TEXTE="hébergeur : $ptr"; return 0
    fi
    if reseau_lire "$ip" && reseau_hebergeur; then
        PROV_TYPE="hebergeur"; PROV_TEXTE="hébergeur : ${RESEAU_LABEL:-$RESEAU_NET}"; return 0
    fi
    if [[ -n "$ptr" && "$ip" != *:* ]]; then
        IFS=. read -r a b c d <<< "$ip"
        if printf '%s' "$ptr" | grep_q -iE "$ISP_PTR_RE" || printf '%s' "$ptr" | grep_q -E "(^|[^0-9])(${a}[.-]${b}[.-]${c}[.-]${d}|${d}[.-]${c}[.-]${b}[.-]${a})([^0-9]|$)"; then
            PROV_TYPE="acces"; PROV_TEXTE="fournisseur d'accès : $ptr${RESEAU_LABEL:+ ($RESEAU_LABEL)}"; return 0
        fi
    fi
    [[ -n "$RESEAU_LABEL$ptr" ]] && PROV_TEXTE="provenance inconnue : ${ptr:-$RESEAU_LABEL}"
    return 0
}
# duree_ban_jours TYPE: days of a ban for that origin (--ban-days wins); 0 = no expiry.
duree_ban_jours() {
    if [[ -n "$BAN_DAYS" ]]; then echo "$BAN_DAYS"; return 0; fi
    case "$1" in
        hebergeur) echo "$BAN_DAYS_HOSTING" ;;
        acces) echo "$BAN_DAYS_ISP" ;;
        vpn) echo "$BAN_DAYS_VPN" ;;
        *) echo "$BAN_DAYS_OTHER" ;;
    esac
}
# cle_duree TYPE: the configuration key that gives that duration (shown next to the expiry date).
cle_duree() {
    if [[ -n "$BAN_DAYS" ]]; then echo "--ban-days"; return 0; fi
    case "$1" in hebergeur) echo "BAN_DAYS_HOSTING" ;; acces) echo "BAN_DAYS_ISP" ;; vpn) echo "BAN_DAYS_VPN" ;; *) echo "BAN_DAYS_OTHER" ;; esac
}
# echeance_calcul START DAYS: "YYYY-MM-DD HH:MM" (local time), or "jamais" for 0 days; empty when START is unreadable.
echeance_calcul() {
    (( $2 == 0 )) && { echo "jamais"; return 0; }
    date -d "$1 $2 days" '+%Y-%m-%d %H:%M' 2>/dev/null || true      # no sign: "21:38 +365" would be read as a time zone
}
# echeance_ban IP: "BAN_DATE<TAB>EXPIRY" of the ban in place, from bans.tsv (last "banni", then a later "echeance"; a "leve" resets).
# BAN_DATE empty: no line in the journal ("?" when only an "echeance" line exists); EXPIRY empty: ban recorded before 2.73.
echeance_ban() {
    [[ -r "$BAN_LOG" ]] || { printf '\t\n'; return 0; }
    awk -F'\t' -v ip="$1" '$3 == ip {
            if ($2 == "banni") { debut = $1; fin = (NF >= 6 && $6 != "-") ? $6 : "" }
            else if ($2 == "echeance") { if (debut == "") debut = "?"; fin = $6 }
            else if ($2 == "leve") { debut = ""; fin = "" } }
        END { printf "%s\t%s\n", debut, fin }' "$BAN_LOG" 2>/dev/null || printf '\t\n'
}
# texte_echeance EXPIRY: how the expiry is shown.
texte_echeance() {
    case "$1" in
        "") echo "échéance non fixée (--unban-expired la calcule)" ;;
        jamais) echo "sans expiration (durée 0)" ;;
        *) echo "échéance $1" ;;
    esac
}
# cron_echeances_installer: /etc/cron.d/nginx-log-audit-expiry runs --unban-expired every day at 04:23 (root). Not written when every duration
# is 0 (no ban expires). Written only if absent or different; never an error.
cron_echeances_installer() {
    local dossier="${NGINX_LOG_AUDIT_CRON_DIR:-/etc/cron.d}" cron contenu
    cron="$dossier/nginx-log-audit-expiry"
    [[ "$EUID" -eq 0 && -d "$dossier" ]] || return 0
    (( BAN_DAYS_HOSTING + BAN_DAYS_ISP + BAN_DAYS_OTHER + BAN_DAYS_VPN > 0 )) || return 0
    contenu="# nginx-log-audit.sh $SCRIPT_VERSION: lifts every day the manual bans whose expiry date has passed (BAN_DAYS_HOSTING, BAN_DAYS_ISP, BAN_DAYS_OTHER, BAN_DAYS_VPN).
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
23 4 * * * root bash $SELF_PATH --unban-expired --yes --no-prompt >> /var/log/nginx-log-audit-expiry.log 2>&1"
    if [[ "$(sed 1d "$cron" 2>/dev/null)" != "$(printf '%s\n' "$contenu" | sed 1d)" ]]; then
        printf '%s\n' "$contenu" > "$cron" 2>/dev/null && chmod 644 "$cron" 2>/dev/null \
            && echo "Échéances : $cron écrit (levée des bannissements échus chaque jour à 04:23 ; journal /var/log/nginx-log-audit-expiry.log)."
        requis_cron
    fi
    return 0
}
# Address ALREADY banned: a justification given (at the keyboard or --reason, not the automatic one) is added to the log by an event
# "justifies" (the ban date does not change) - this is how a ban prior to 2.40 is justified after the fact.
ajouter_justification() {
    # 2.73: a ban in place without an expiry date (recorded before 2.73, or rule set by hand) gets one now, from today.
    local eb_debut eb_fin
    IFS=$'\t' read -r eb_debut eb_fin <<< "$(echeance_ban "$1")"
    if [[ -z "$eb_fin" && -n "${BAN_ECHEANCE:-}" ]]; then
        note_ban echeance "$1" "$BAN_ECHEANCE" "$PROV_TEXTE"
        echo "Échéance fixée : $(texte_echeance "$BAN_ECHEANCE") ($PROV_TEXTE)."
        cron_echeances_installer
    fi
    [[ -z "$BAN_REASON" || "$BAN_REASON" == automatique* ]] && return 0
    note_ban justifie "$1"
    echo "Justification ajoutée au bannissement existant ($(date '+%Y-%m-%d %H:%M')) : $BAN_REASON"
}
# demander_texte QUESTION [DEFAULT]: one line at the keyboard (DEFAULT proposed, editable); Ctrl+C = DEFAULT; without terminal: DEFAULT.
demander_texte() {
    local question="$1" defaut="${2:-}" tmp rc=0 reponse=""
    if [[ ! -t 0 ]]; then printf '%s' "$defaut"; return 0; fi
    tmp=$(mktemp)
    trap ':' INT
    ( trap - INT; tty_ligne; read -e -r -i "$defaut" -p "$question" r && printf '%s' "$r" > "$tmp" ) </dev/tty >/dev/tty 2>&1 || rc=$?
    trap - INT; declare -F ctrl_c_installer >/dev/null && ctrl_c_installer
    reponse=$(cat "$tmp" 2>/dev/null) || reponse=""
    rm -f "$tmp"
    if (( rc != 0 )); then reponse="$defaut"; echo >/dev/tty; fi
    printf '%s' "$reponse"
}
# demander_duree INDENT DEFAULT (2.185): number of days of this ban, asked on a terminal (Enter = DEFAULT, 0 = no expiry); the reply is in
# DUREE_CHOISIE. Asks again until it is a number from 0 to 36500; without a terminal, or on Ctrl+C, the default. The text goes through
# echo (translated), only "> " is written on /dev/tty.
demander_duree() {
    local indent="$1" defaut="$2" reponse
    DUREE_CHOISIE="$defaut"
    [[ -t 0 ]] || return 0
    echo "${indent}Durée du bannissement en jours (Entrée accepte la proposition ; 0 = sans expiration) :"
    while true; do
        reponse=$(demander_texte "${indent}> " "$defaut")
        reponse="${reponse//[[:space:]]/}"
        [[ -n "$reponse" ]] || reponse="$defaut"
        if [[ "$reponse" =~ ^[0-9]{1,5}$ ]] && (( 10#$reponse <= 36500 )); then DUREE_CHOISIE=$(( 10#$reponse )); return 0; fi
        echo "${indent}Un nombre de jours entre 0 et 36500 est attendu."
    done
}
# Raison d'un bannissement par un jail fail2ban (ceux de nginx-hardening.sh et les jails courants), pour --investigate.
raison_jail() {
    case "$1" in
        nginx-blocked-probes) echo "requêtes REFUSÉES par nginx (fichiers sensibles, failles, outils d'attaque) — blocked-probes.log" ;;
        nginx-catchall)       echo "accès par adresse IP brute ou domaine inconnu (capteur catch-all) — typique d'un scanner" ;;
        odoo-auth)            echo "échecs de connexion à Odoo (mot de passe) répétés" ;;
        sshd|ssh)             echo "échecs de connexion SSH répétés" ;;
        recidive)             echo "bannie à répétition par d'autres jails (récidive)" ;;
        nginx-limit-req)      echo "trop de requêtes (limite de débit de nginx dépassée)" ;;
        nginx-http-auth)      echo "échecs d'authentification HTTP de nginx" ;;
        nginx-botsearch)      echo "recherche de pages d'administration ou de failles (robot)" ;;
        nginx-bad-request)    echo "requêtes HTTP malformées" ;;
        *)                    echo "règle du jail $1 (filtre /etc/fail2ban/filter.d/$1.conf)" ;;
    esac
}
ALLOWED_IPS_CACHE=""
ALLOWED_IPS_LOADED=0
# Displays the reason and returns 0 if the IP is protected; returns 1 otherwise. Second line displayed: "refused" (the
# server itself or an internal network: --ban refuses) or "warning" (team, nginx white list: --ban
# demande confirmation avec un avertissement explicite).
# Bannissements MANUELS en place (--ban, ou regle equivalente posee a la main) : regles directes de la chaine INPUT
# "-s IP -j DROP" (nor the fail2ban chains, temporary, nor the port rules of nginx-hardening.sh, nor the ipset
# CrowdSec), and ufw "deny from" rules if it is active.
list_manual_bans() {
    {
        if command -v iptables >/dev/null 2>&1; then
            run iptables -S INPUT 2>/dev/null | sed -nE 's#^-A INPUT -s ([0-9.]+)(/32)? -j DROP$#\1#p' || true
        fi
        if command -v ip6tables >/dev/null 2>&1; then
            run ip6tables -S INPUT 2>/dev/null | sed -nE 's#^-A INPUT -s ([0-9a-fA-F:]+)(/128)? -j DROP$#\1#p' || true
        fi
        ufw_bans_ips
    } | sort -V -u
}

# 2.201: a ban received from another server has no evidence in the logs of this one: the reviews (--unban-check, --unban-recommended) would
# always propose to lift it. They leave it out; it is lifted on its server of origin, by its expiry, or by --unban.
PARTAGE_MARQUE="partagé : établi sur"
bans_partages() {
    [[ -r "$BAN_LOG" ]] || return 0
    awk -F'\t' -v m="$PARTAGE_MARQUE" '$2 == "banni" { p[$3] = (index($4, m) == 1) } $2 == "leve" { p[$3] = 0 } END { for (i in p) if (p[i]) print i }' "$BAN_LOG" 2>/dev/null || true
}
list_manual_bans_locaux() { list_manual_bans | grep -vxF -f <(bans_partages) || true; }

# Preuves rassemblees pour une IP avant un bannissement (2.5) : identite DNS (PTR, confirmation, scanners declares),
# historique fail2ban (fail2ban.log et rotations), requetes au capteur catch-all et au site (rotations comprises), journal
# system for jails other than nginx (sshd, odoo-auth), then "for / against" summary and verdict. All the sources:
# une IP bannie par la jail nginx-catchall n'apparait QUE dans le journal du capteur, jamais dans celui du site.
PREUVES_SITE=0
PREUVES_VERDICT=""   # 2.69: "justifie" | "examiner" | "aucune" (verdict des preuves pour --ban)
# Fichiers du plus ancien au plus recent (rotations d'abord), pour des exemples et des dates dans l'ordre chronologique.
chrono_cle() { printf '%s\0' "$@" | cksum | cut -d' ' -f1; }      # name of the shared extract of a list of files
LOT_IP=""            # 2.197: single address of this run (--investigate IP, --ban IP); empty when the caller reads several addresses
lot_extrait() {      # lot_extrait DIR NAME IP (2.197): the lines of this address in the extract NAME of a shared read
    local dossier="$1"
    dossier+=/par-ip
    if [[ ! -d "$dossier" ]]; then awk -v ip="$3" '$1 == ip' "$1/$2"; return 0; fi
    dossier="$dossier/$3"
    if [[ -r "$dossier/$2" ]]; then cat -- "$dossier/$2"; fi
}
lire_chrono() {
    local f cle seul
    # 2.88: during --unban-recommended the logs are read ONCE for all the banned addresses (lot_preparer); the investigations then read the
    # pre-filtered copy (same arguments = same file; only lines that mention one of the addresses, which is all the callers keep).
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" ]]; then
        cle=$(chrono_cle "$@")
        # 2.197: LOT_IP, the address of this investigation or ban: its own lines only (215 addresses: 215 times less to read)
        seul="$NGINX_TOOLS_BATCH_CACHE"
        seul+=/par-ip
        if [[ -n "$LOT_IP" && -d "$seul" && -r "$NGINX_TOOLS_BATCH_CACHE/chrono.$cle" ]]; then
            if [[ -r "$seul/$LOT_IP/chrono.$cle" ]]; then cat -- "$seul/$LOT_IP/chrono.$cle"; fi
            return 0
        fi
        if [[ -r "$NGINX_TOOLS_BATCH_CACHE/chrono.$cle" ]]; then cat -- "$NGINX_TOOLS_BATCH_CACHE/chrono.$cle"; return 0; fi
    fi
    # shellcheck disable=SC2012  # noms de fichiers de journaux maitrises (pas d'espaces) : ls -tr suffit
    ls -1tr -- "$@" 2>/dev/null | while IFS= read -r f; do
        if [[ -r "$f" ]]; then progres_detail "  lecture de $(basename "$f") ($(taille_lisible "$f"))"; lire_journal "$f"; fi
    done 2>/dev/null || true
}

# urls_refusees IP [N]: the pages requested by IP and REFUSED by nginx, according to blocked-probes.log - the log read by the jail
# nginx-blocked-probes: it is that one, and not the site logs, that contains what got the address banned (our refusal rules
# write there instead of the site log). One line per page, most frequent first: "<count><TAB><page> (<code>)".
# 2.93: a request for /robots.txt refused by nginx is NOT evidence of an attack: a robot reads robots.txt first, and a refusal of it
# (securite-commune.conf, rule 5, before 1.27) was counted as a sensitive-file probe. Removed from the refusals counted as evidence.
# 2.108: the same for the standard DISCOVERY files that the robots of search engines, AI agents and advertising ask for on every site
# (/.well-known/ gpc.json, ai-plugin.json, ucp, security.txt...; /ads.txt, /llms.txt, /humans.txt...): refused by the nginx configuration
# before 1.36, they are still in the kept blocked-probes.log, and 5 of them (one each) banned a crawler. Exact names only, as in
# securite-commune.conf: /.well-known/ucp.php or /ads.txt.bak are still evidence.
# 2.198: a site map under its usual names (/SiteMap.aspx, /sitemap.php...): a search robot looks for it. nginx still refuses the scripts, but it is
# neither a sensitive file nor an attack: Meta was proposed for a ban because of it.
declare -rx PLAN_SITE_RE='/site[-_]?map[a-z0-9_-]*[.](xml|aspx?|php|txt)'
DECOUVERTE_RE="$PLAN_SITE_RE|"'/(robots|ads|app-ads|llms|llms-full|humans)\.txt|/\.well-known/(security\.txt|gpc\.json|ai-plugin\.json|ucp|assetlinks\.json|apple-app-site-association|change-password|traffic-advice|openid-configuration|host-meta|webfinger|nodeinfo|mta-sts\.txt|trust\.txt)'
# journal_serveur_defaut (2.200): 0 when the default server of nginx (raw IP address, unknown name) has its own log, access.log, that the
# profile does not name: YunoHost (one log per domain) and BigBlueButton. On Odoo, the catch-all sensor plays this part.
journal_serveur_defaut() {
    [[ "${APP_NAME:-odoo}" != "odoo" && "${ORIG_ACCESS_LOG:-${ACCESS_LOG:-}}" != "/var/log/nginx/access.log" ]] || return 1
    compgen -G "/var/log/nginx/access.log*" >/dev/null
}
# sans_doublons_defaut IP_REGEX (2.200): standard input without the lines already in access.log (same address, time, request and status)
sans_doublons_defaut() {
    awk -F'"' 'function cle() { split($3, s, " "); return $1 "\"" $2 "\"" s[1] }
        NR == FNR { vu[cle()] = 1; next } !(cle() in vu)' <(lire_chrono /var/log/nginx/access.log* | { grep -E "^$1 " || true; }) -
}
sans_decouverte() { grep -viE "\"(GET|HEAD) ($DECOUVERTE_RE)[? ]" || true; }

# refused_and_served ACCESS_LOG...: the addresses that got a page 200 in the site logs AND a refusal in blocked-probes.log, "N<TAB>address"
# (section 3 of --unban-check). 2.192: N = refused requests for a sensitive file; more than 0: a suspect, listed first. Loopback is excluded (local checks of the server). 2.139: the refusals are filtered by sans_decouverte,
# as in urls_refusees and --investigate: a /robots.txt or a discovery file refused by an older nginx configuration (before
# securite-commune 1.27 and 1.36) is still in the kept blocked-probes.log, and listed the address with an empty list of refusals.
refused_and_served() {
    join -t "$(printf '\t')" <(lire_chrono "$@" 2>/dev/null | awk '$9 == 200 && $1 != "127.0.0.1" && $1 != "::1" && $0 !~ ENVIRON["MAINTENANCE_RE"] { print $1 }' | sort -u) \
             <(lire_chrono /var/log/nginx/blocked-probes.log* 2>/dev/null | sans_decouverte \
                 | S_RE="${SENSITIVE_RE:+$SENSITIVE_RE|}$SENSITIVE_SECRETS" awk '{ n[$1] += ($7 ~ ENVIRON["S_RE"]) } END { for (i in n) printf "%s\t%d\n", i, n[i] }' \
                 | sort -t "$(printf '\t')" -k1,1) \
        | awk -F'\t' '{ print $2 "\t" $1 }' | sort -t "$(printf '\t')" -k1,1nr -k2,2
}
# secrets_servis ACCESS_LOG... (2.192): "N<TAB>address<TAB>path" for each file of SENSITIVE_SECRETS answered with 200 (without the query string)
secrets_servis() {
    lire_chrono "$@" 2>/dev/null | S_RE="$SENSITIVE_SECRETS" awk '$9 == 200 && $1 != "127.0.0.1" && $1 != "::1" && $0 !~ ENVIRON["MAINTENANCE_RE"] { u = $7; sub(/\?.*/, "", u); if (u ~ ENVIRON["S_RE"]) c[$1 "\t" u]++ }
        END { for (k in c) printf "%d\t%s\n", c[k], k }' | sort -t "$(printf '\t')" -k1,1nr -k2,2
}

# lot_frais DIR IP (2.196): DIR is a shared read of the logs that includes this address and was started less than LOT_FRAIS_S seconds ago
LOT_FRAIS_S=600
lot_frais() {
    local age
    if [[ -z "$1" || ! -e "$1/lot.ok" ]] || ! grep -qxF -- "$2" "$1/ips.txt" 2>/dev/null; then return 1; fi
    age=$(( $(date +%s) - $(stat -c %Y -- "$1/ips.txt" 2>/dev/null || echo 0) ))
    (( age >= 0 && age < LOT_FRAIS_S ))
}
scan_lister() {       # scan_lister DIR (2.196): with --details, one line per file of the shared read (as lire_chrono)
    local f
    if [[ "$DO_DETAILS" != "1" || ! -r "$1/plan.tsv" ]]; then return 0; fi
    cut -f3 "$1/plan.tsv" | awk '!vu[$0]++' | while IFS= read -r f; do progres_detail "  lecture de $(basename "$f") ($(taille_lisible "$f"))"; done
}
urls_refusees() {
    local ip="$1" n="${2:-5}" ipre
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null || return 0
    lire_chrono /var/log/nginx/blocked-probes.log* | { grep -E "^$ipre " || true; } | sans_decouverte \
        | awk '{ u = $7; sub(/\?.*/, "", u); c[u " (" $9 ")"]++ } END { for (k in c) printf "%d\t%s\n", c[k], k }' \
        | sort -t"$(printf '\t')" -k1,1nr -k2,2 | awk -v n="$n" 'NR <= n'
}
# urls_servies IP N FICHIERS... (2.148): the N most requested URLs served with 200 to this address (access logs), with their count.
urls_servies() {
    local ip="$1" n="${2:-5}"
    shift 2
    lire_chrono "$@" 2>/dev/null | awk -v ip="$ip" '$1 == ip && $9 == 200 && $0 !~ ENVIRON["MAINTENANCE_RE"] { u = $7; sub(/\?.*/, "", u); c[u]++ } END { for (k in c) printf "%d\t%s\n", c[k], k }' \
        | sort -t"$(printf '\t')" -k1,1nr -k2,2 | awk -v n="$n" 'NR <= n'
}
# 2.156: justification proposed by --ban from the investigation (the "Verdict : BANNIR" block of --investigate, read in its output):
# the score and the reasons kept by the verdict. Prints nothing when that block is absent (no proposal).
# journaux_site_lister (2.196): JOURNAUX_SITE = every site log (rotations included), without the catch-all sensor.
journaux_site_lister() {
    local f
    JOURNAUX_SITE=()
    for f in /var/log/nginx/*access.log*; do case "$f" in *catchall*) ;; *) [[ -e "$f" ]] && JOURNAUX_SITE+=("$f") ;; esac; done
    return 0
}
proposition_depuis_enquete() {
    local texte="$1" score motifs
    texte=$(printf '%s\n' "$texte" | sed 's/\x1b\[[0-9;]*m//g')
    score=$(printf '%s\n' "$texte" | grep -oE 'Score [0-9]/7' | head -1 | grep -oE '[0-9]/7' || true)
    motifs=$(printf '%s\n' "$texte" | awk '/^  Verdict : BANNIR/ { on = 1; next } on && /^    - / { sub(/^    - /, ""); m = (m == "" ? $0 : m " ; " $0); next } on { on = 0 } END { print m }')
    [[ -n "$motifs" ]] || return 0
    printf 'enquête %s : score %s, %s\n' "$(date '+%Y-%m-%d %H:%M')" "${score:-?/7}" "$motifs"
}
preuves_ip() {
    local ip="$1" ipre out rc ptr="" dns="" f
    local -a pour=() contre=() faible=()
    PREUVES_VERDICT=""
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    echo "${C_BOLD}PREUVES RASSEMBLÉES POUR $ip${C_RESET}"
    # --- 1) Identite ---
    echo
    echo "  Identité (DNS inverse)"
    # Meme interrogation que l'enquete (host IP), avec dig puis getent en repli : une seule reponse DNS partout.
    if command -v host >/dev/null 2>&1; then
        out=$(timeout --foreground 5 host "$ip" 2>&1) && rc=0 || rc=$?
        if (( rc == 124 )) || printf '%s' "$out" | grep_q -Ei 'timed out|no servers'; then dns="délai"
        else ptr=$(printf '%s\n' "$out" | { grep -m1 -oE 'pointer [^ ]+' || true; } | awk '{print $2}' | sed 's/\.$//'); fi
    elif command -v dig >/dev/null 2>&1; then
        out=$(timeout --foreground 5 dig +short +time=2 +tries=1 -x "$ip" 2>&1) && rc=0 || rc=$?
        if (( rc == 124 )) || printf '%s' "$out" | grep_q -Ei 'timed out|no servers'; then dns="délai"
        else ptr=$(printf '%s\n' "$out" | { grep -m1 -E '^[A-Za-z0-9._-]+\.$' || true; } | sed 's/\.$//'); fi
    elif command -v getent >/dev/null 2>&1; then
        out=$(timeout --foreground 5 getent hosts "$ip") && rc=0 || rc=$?
        if (( rc == 124 )); then dns="délai"; else ptr=$(printf '%s\n' "$out" | awk 'NF > 1 { print $2; exit }'); fi
    else
        dns="outil"
    fi
    if [[ "$dns" == "délai" ]]; then
        echo "    PTR : non vérifiable — délai dépassé (5 s) : le serveur DNS ne répond pas. La décision repose sur les"
        echo "          autres preuves ci-dessous."
    elif [[ "$dns" == "outil" ]]; then
        echo "    PTR : non vérifiable : aucun outil DNS (dig, host, getent) ; installer : $(requis_commande bind9-dnsutils)"
    elif [[ -z "$ptr" ]]; then
        echo "    PTR : ${C_MAL}aucun${C_RESET} — pas de nom inverse déclaré : fréquent pour les serveurs loués et les machines"
        echo "          compromises ; rare pour un fournisseur d'accès grand public ou un moteur de recherche."
        faible+=("aucun nom inverse (PTR) : ni fournisseur d'accès grand public ni moteur de recherche identifiable")
    else
        local retour
        retour=$(timeout --foreground 5 getent ahosts "$ptr" 2>/dev/null | awk '{print $1}' | sort -u) || retour=""
        if printf '%s\n' "$retour" | grep_q -xF "$ip"; then
            echo "    PTR : $ptr (confirmé : ce nom renvoie bien vers $ip)"
        else
            echo "    PTR : $ptr (${C_YELLOW}NON confirmé${C_RESET} : ce nom ne renvoie pas vers $ip — nom possiblement usurpé)"
        fi
        if printf '%s' "$ptr" | grep_q -Ei 'censys|shodan|internet-measurement|binaryedge|stretchoid|shadowserver|onyphe|criminalip|leakix|recyber|internettl|alphastrike|scanner|scan\.'; then
            echo "          ${C_MAL}Scanner Internet déclaré${C_RESET} : balaie tout Internet (ports, HTTP) pour des études ou des"
            echo "          moteurs de recherche de failles. Le bannir est sans effet négatif pour le site."
            pour+=("scanner Internet déclaré ($ptr)")
        elif printf '%s\n' "$retour" | grep_q -xF "$ip" && printf '%s' "$ptr" | grep_q -Ei 'googlebot\.com|google\.com|search\.msn\.com|crawl\.yahoo\.net|applebot\.apple\.com|yandex\.(ru|com|net)|baidu\.(com|jp)|duckduckgo\.com|petalsearch\.com|qwant\.com'; then
            contre+=("moteur de recherche AUTHENTIQUE ($ptr, confirmé) : le bannir retire le site de ses résultats")
        fi
    fi
    # --- Place (list of places): a shared or protected address is an argument AGAINST the ban ---
    local lieu_info lieu_lib lieu_opts lieu_plage
    lieu_info=$(lieu_de_ip "$ip")
    if [[ -n "$lieu_info" ]]; then
        IFS=$'\037' read -r lieu_lib lieu_opts lieu_plage <<< "$lieu_info"
        echo
        echo "  Lieu (/etc/default/nginx-tools-ip-location.conf)"
        echo "    $lieu_lib (plage $lieu_plage)${lieu_opts:+ — options : ${lieu_opts//,/, }}"
        if [[ "$lieu_opts" == *partagee* ]]; then contre+=("adresse PARTAGÉE ($lieu_lib) : la bannir bloquerait toutes les personnes de ce lieu"); fi
        if [[ "$lieu_opts" == *protegee* ]]; then contre+=("lieu PROTÉGÉ ($lieu_lib) : à ne bannir que pour une raison grave"); fi
    fi
    # --- Compte Odoo ---
    charger_logins
    local l_odoo
    l_odoo=$(logins_odoo "$ip")
    if [[ -n "$l_odoo" ]]; then
        echo
        echo "  Connexions à Odoo (journal et sessions, 100 jours)"
        printf '%s\n' "$l_odoo" | sed 's/^/    /'
        contre+=("connectée à Odoo avec un compte ($(printf '%s\n' "$l_odoo" | head -1 | cut -d' ' -f1)) : un bénévole ou un membre, pas un attaquant anonyme")
    fi
    # --- 2) Historique fail2ban ---
    echo
    echo "  Historique fail2ban (fail2ban.log et ses rotations)"
    local hist jails="" total_bans=0
    progres "Preuves pour $ip : historique fail2ban (fail2ban.log et ses rotations)"
    hist=$(lire_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"* \
           | { grep -E "\] (Ban|Found) $ipre( |$)" || true; } | awk '
        { if (match($0, /\[[^]]+\] (Ban|Found) /)) {
              s = substr($0, RSTART, RLENGTH); j = s; sub(/^\[/, "", j); sub(/\].*/, "", j); J[j] = 1
              if (s ~ /Ban $/) { b[j]++; if (!((j, $1) in vu)) { vu[j, $1] = 1; jours[j] = jours[j] (jours[j] ? ", " : "") $1 } }
              else fo[j]++ } }
        END { for (j in J) printf "%s\t%d\t%d\t%s\n", j, b[j] + 0, fo[j] + 0, jours[j] }')
    if [[ -z "$hist" ]]; then
        echo "    aucun bannissement ni détection dans les journaux de fail2ban conservés"
    else
        local jail nb nf dates
        while IFS=$'\t' read -r jail nb nf dates; do
            dates=$(printf '%s' "$dates" | tr ',' '\n' | sed 's/^ *//' | sort -u | paste -sd ',' | sed 's/,/, /g')
            echo "    Jail ${C_MAL}$jail${C_RESET} : $nb bannissements temporaires${dates:+ les $dates}, $nf détections"
            total_bans=$((total_bans + nb)); jails="$jails${jails:+, }$jail"
            [[ "$jail" == nginx-* ]] || JAILS_HORS_NGINX+=("$jail")
        done <<< "$hist"
        if (( total_bans >= 2 )); then
            faible+=("récidive : $total_bans bannissements temporaires par fail2ban ($jails) — les mêmes requêtes en sont la cause")
        elif (( total_bans == 1 )); then
            pour+=("déjà bannie une fois par fail2ban ($jails)")
        fi
    fi
    # --- 3) nginx : capteur catch-all et site ---
    echo
    echo "  Requêtes reçues par nginx (journaux et rotations)"
    local ca n_ca=0 jours_ca site n_site=0 n_sens=0 n_ok=0 n_sqli=0
    progres "Preuves pour $ip : journaux du capteur catch-all"
    ca=$(lire_chrono /var/log/nginx/*catchall*.log* | { grep -E "^$ipre " || true; })
    [[ -n "$ca" ]] && n_ca=$(printf '%s\n' "$ca" | wc -l)
    if (( n_ca > 0 )); then
        jours_ca=$(printf '%s\n' "$ca" | grep -oE '\[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}' | tr -d '[' | awk '!vu[$0]++' | paste -sd' ' | sed 's/ /, /g') || jours_ca=""
        echo "    Capteur catch-all : ${C_MAL}$n_ca requêtes${C_RESET} (jours : $jours_ca) — adresse IP brute ou domaine inconnu :"
        echo "      aucun visiteur légitime ne passe par là (il arrive par le nom du site). Exemples :"
        printf '%s\n' "$ca" | tail -n 3 | cut -c1-150 | sed 's/^/        /'
        pour+=("$n_ca requêtes au capteur catch-all (IP brute ou domaine inconnu), sur $(printf '%s' "$jours_ca" | awk -F', ' '{print NF}') jours")
    else
        echo "    Capteur catch-all : aucune requête"
    fi
    journaux_site_lister
    site=""
    progres "Preuves pour $ip : journaux du site (${#JOURNAUX_SITE[@]} fichiers et leurs rotations, un à la fois)"
    (( ${#JOURNAUX_SITE[@]} > 0 )) && site=$(lire_chrono "${JOURNAUX_SITE[@]}" | { grep -E "^$ipre " || true; })
    if [[ -n "$site" ]]; then
        n_site=$(printf '%s\n' "$site" | wc -l)
        n_sens=$(printf '%s\n' "$site" | CMD_RE="$SENSITIVE_CMD|$SENSITIVE_ASPNET" awk '$7 ~ /\.env|\.git\/|\/wp-|wp-login|\.php([?]|$)|cgi-bin|\.\.\/|%2e%2e|\.(bak|old|sql|swp)$/ || $7 ~ ENVIRON["CMD_RE"]' | wc -l)
        n_ok=$(printf '%s\n' "$site" | awk '$6 == "\"GET" && $9 ~ /^2/ && $7 !~ /\.env|\.git\/|\/wp-|\.php|cgi-bin|\.\.\//' | wc -l)
        echo "    Site : $n_site requêtes, dont ${C_MAL}$n_sens tentatives${C_RESET} d'accès à des fichiers sensibles ou à des failles et $n_ok pages servies"
        (( n_sens > 0 )) && pour+=("$n_sens tentatives d'accès à des fichiers sensibles ou à des failles sur le site")
        (( n_ok > 0 )) && contre+=("$n_ok pages du site servies avec succès : l'enquête ci-dessous dit s'il s'agit d'un robot légitime")
        # 2.69: an SQL injection in the site log is evidence FOR a ban (counted over all rotations, see the investigation)
        n_sqli=$(printf '%s\n' "$site" | grep -Eic -- "$SQLI_RE" || true)
        (( n_sqli > 0 )) && pour+=("$n_sqli requête(s) d'injection SQL dans le journal du site (UNION SELECT, EXTRACTVALUE...)")
    else
        echo "    Site : aucune requête (les requêtes REFUSÉES par nginx ne sont pas dans ces journaux : voir ci-dessous)"
    fi
    PREUVES_SITE=$n_site
    # --- 3b) Requests REFUSED by nginx: blocked-probes.log, what the nginx-blocked-probes jail reads ---
    local refus n_refus=0 jours_refus
    progres "Preuves pour $ip : requêtes refusées par nginx (blocked-probes.log)"
    refus=$(lire_chrono /var/log/nginx/blocked-probes.log* 2>/dev/null | { grep -E "^$ipre " || true; } | sans_decouverte)
    [[ -n "$refus" ]] && n_refus=$(printf '%s\n' "$refus" | wc -l)
    if (( n_refus > 0 )); then
        jours_refus=$(printf '%s\n' "$refus" | grep -oE '\[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}' | tr -d '[' | awk '!vu[$0]++' | paste -sd' ' | sed 's/ /, /g') || jours_refus=""
        echo "    Requêtes REFUSÉES par nginx : ${C_MAL}$n_refus requêtes${C_RESET} (jours : $jours_refus) — c'est ce que voit le jail nginx-blocked-probes."
        echo "      Pages demandées (fichiers sensibles, failles, outils d'attaque) :"
        urls_refusees "$ip" 8 | awk -F'\t' '{ printf "        %5d  %s\n", $1, $2 }'
        pour+=("$n_refus requêtes refusées par nginx (fichiers sensibles, failles, outils d'attaque), sur $(printf '%s' "$jours_refus" | awk -F', ' '{print NF}') jours")
    else
        echo "    Requêtes refusées par nginx (blocked-probes.log) : aucune dans les journaux conservés"
    fi
    # --- 4) System log (jails other than nginx: sshd, odoo-auth...) ---
    if (( ${#JAILS_HORS_NGINX[@]} > 0 )) && command -v journalctl >/dev/null 2>&1; then
        echo
        echo "  Journal système (jails hors nginx : ${JAILS_HORS_NGINX[*]})"
        local jn n_jn=0
        progres "Preuves pour $ip : journal systemd (100 jours, jusqu'à 30 s)"
        jn=$(timeout --foreground 30 journalctl -q --no-pager -o short-iso --since "-100 days" -g "$ipre" 2>/dev/null) || jn=""
        [[ -n "$jn" ]] && n_jn=$(printf '%s\n' "$jn" | wc -l)
        if (( n_jn > 0 )); then
            echo "    ${C_MAL}$n_jn lignes${C_RESET} mentionnent $ip. Exemples :"
            printf '%s\n' "$jn" | tail -n 3 | cut -c1-150 | sed 's/^/        /'
            pour+=("$n_jn lignes du journal système (${JAILS_HORS_NGINX[*]} : tentatives de connexion)")
        else
            echo "    aucune ligne (journal peut-être plus court que l'historique de fail2ban)"
        fi
    fi
    # --- 4a) 2.143: SSH attempts (sshd journal): ports, attempts, accounts, time range, successful logins ---
    if command -v journalctl >/dev/null 2>&1; then
        progres "Preuves pour $ip : tentatives SSH (journal sshd)"
        tentatives_ssh "$ip"
        # 2.184: said, not silent: the title of this step was followed by nothing (yuno, 2026-12-21). --investigate stays silent (batch runs).
        if (( SSH_ESSAIS + SSH_REUSSIES == 0 )); then
            echo
            echo "  Tentatives SSH (journal de sshd, 100 jours) : aucune depuis $ip sur cette machine"
        fi
    fi
    # --- 4b) 2.103: failed logins to Odoo, by account (information: never a reason alone, the score decides) ---
    # 2.182: Odoo only (YunoHost, BigBlueButton... have no Odoo journal)
    if [[ "${APP_NAME:-odoo}" == "odoo" ]] && command -v journalctl >/dev/null 2>&1; then
        charger_echecs                       # outside any sub-shell: the journal is read once
        local echecs_ip
        echecs_ip=$(echecs_odoo "$ip")
        echo
        echo "  Échecs de connexion à Odoo (journal d'Odoo, 100 jours)"
        if [[ -n "$echecs_ip" ]]; then
            printf '%s\n' "$echecs_ip" | sed 's/^/    /'
            local n_echecs
            n_echecs=$(printf '%s\n' "$echecs_ip" | awk '{ s += substr($0, index($0, "(") + 1) + 0 } END { print s + 0 }')
            echo "    Pas de bannissement automatique pour ces échecs (jail odoo-auth désactivé) : seul le score de l'enquête décide."
            (( n_echecs >= 1 )) && faible+=("$n_echecs échec(s) de connexion à Odoo dans le journal (à lire par compte : un seul compte, ou plusieurs personnes ?)")
        else
            echo "    aucun échec de connexion depuis cette adresse dans le journal"
        fi
    fi
    # --- 5) Synthese ---
    echo
    echo "  Synthèse"
    local r
    if (( ${#pour[@]} > 0 )); then
        echo "    Pour le bannissement :"
        for r in "${pour[@]}"; do echo "      + $r"; done
    fi
    if (( ${#faible[@]} > 0 )); then
        echo "    Indice faible (jamais suffisant seul) :"
        for r in "${faible[@]}"; do echo "      · $r"; done
    fi
    if (( ${#contre[@]} > 0 )); then
        echo "    Contre :"
        for r in "${contre[@]}"; do echo "      ${C_YELLOW}− $r${C_RESET}"; done
    fi
    # 2.69: verdict of the --ban gate. "justifie": evidence FOR and no strong reason AGAINST (the 2xx alone is not a strong reason).
    local contre_forts=${#contre[@]}
    (( n_ok > 0 )) && contre_forts=$((contre_forts - 1))
    if (( ${#pour[@]} == 0 )); then PREUVES_VERDICT="aucune"
    elif (( contre_forts == 0 )); then PREUVES_VERDICT="justifie"
    else PREUVES_VERDICT="examiner"; fi
    # Justification proposal for --ban (2.40): the "for" evidence, on one line.
    PREUVES_RESUME=""
    if (( ${#pour[@]} > 0 )); then PREUVES_RESUME=$(printf '%s ; ' "${pour[@]}"); PREUVES_RESUME="${PREUVES_RESUME% ; }"; fi
    if (( ${#pour[@]} == 0 && ${#contre[@]} > 0 )); then
        echo "    ${C_RED}Verdict : ne pas bannir${C_RESET} : aucune preuve pour le bannissement, et des éléments plaident contre."
    elif (( ${#pour[@]} == 0 )); then
        echo "    ${C_YELLOW}Aucune preuve dans les journaux conservés : ne pas bannir sans raison connue par ailleurs.${C_RESET}"
    elif (( ${#contre[@]} == 0 )); then
        echo "    ${C_GREEN}Preuves : pas de raison contraire trouvée${C_RESET} (le bannissement exige aussi un score de 3/7 dans l'enquête)."
    else
        echo "    ${C_YELLOW}Verdict : à examiner${C_RESET} — des éléments plaident contre (voir aussi l'enquête ci-dessous)."
    fi
    echo
}
JAILS_HORS_NGINX=()
PREUVES_RESUME=""
PROP_RAISON=""

# --- Bans of an IP (2.40): CURRENT state (firewall, fail2ban, CrowdSec list) and CHRONOLOGICAL HISTORY (ban log)
# bannissements manuels bans.tsv, fail2ban.log et rotations) avec la date, l'heure et la justification de chaque bannissement.
# Used by --investigate (even without any request to the site: an address banned by nginx-blocked-probes appears only in
# blocked-probes.log) et par --unban-check. $2 : indentation.
afficher_bannissements() {
    local ip="$1" ind="${2:-  }" ipre trouve=0 j quand n=0 d=""
    local -a jails_actuels=() jails_hist=()
    ETAT_PARE_FEU=0; ETAT_JAILS=(); ETAT_CROWDSEC=""; ETAT_F2B_BANS=0; ETAT_ECHEANCE=""; ETAT_LISIBLE=0; ETAT_PORTE_REFUS=0      # 2.78: for the advice of --investigate ; 2.150: ETAT_PORTE_REFUS
    ETAT_F2B_IP="$ip"           # 2.140: ETAT_F2B_BANS belongs to this address (read by the score of investigate_and_propose)
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    progres "Bannissements de $ip : pare-feu, fail2ban, liste CrowdSec, journal des bannissements manuels"
    echo "${ind}${C_BOLD}Bannissements de $ip${C_RESET} (quand, et pourquoi)"
    # --- 1) Current state ---
    echo "${ind}  État actuel :"
    if [[ "$EUID" -ne 0 ]]; then
        echo "${ind}    non lisible sans root (pare-feu, fail2ban, ipset) : relancer avec sudo"
    else
        local pf=""
        if [[ "$ip" == *:* ]]; then
            command -v ip6tables >/dev/null 2>&1 && run ip6tables -C INPUT -s "$ip" -j DROP 2>/dev/null && pf="règle ip6tables « DROP »"
        else
            command -v iptables >/dev/null 2>&1 && run iptables -C INPUT -s "$ip" -j DROP 2>/dev/null && pf="règle iptables « DROP »"
        fi
        if [[ -z "$pf" ]] && ufw_ban_present "$ip"; then pf="règle ufw « deny from »"; fi
        if [[ -n "$pf" ]]; then
            trouve=1
            local eb_debut eb_fin
            IFS=$'\t' read -r eb_debut eb_fin <<< "$(echeance_ban "$ip")"
            echo "${ind}    Pare-feu : ${C_MAL}BANNIE${C_RESET} — $pf (bannissement manuel, $(texte_echeance "$eb_fin") ; levée : nginx-log-audit.sh --unban $ip)"
            ETAT_PARE_FEU=1; ETAT_ECHEANCE="$eb_fin"
        else
            echo "${ind}    Pare-feu : pas de bannissement manuel"
        fi
        if command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1; then
            for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
                if run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | grep_q -xF -- "$ip"; then
                    jails_actuels+=("$j")
                    # fail2ban 0.11+: "IP  YYYY-MM-DD HH:MM:SS + duration = YYYY-MM-DD HH:MM:SS" (start and end of the ban)
                    quand=$(run fail2ban-client get "$j" banip --with-time 2>/dev/null | awk -v ip="$ip" '$1 == ip { $1 = ""; sub(/^[ \t]+/, ""); print; exit }') || quand=""
                    echo "${ind}    fail2ban : ${C_MAL}BANNIE${C_RESET} par le jail ${C_MAL}$j${C_RESET} — $(raison_jail "$j")"
                    if [[ -n "$quand" ]]; then echo "${ind}      début + durée = fin : $quand"; fi
                fi
            done
            if (( ${#jails_actuels[@]} == 0 )); then echo "${ind}    fail2ban : pas bannie actuellement"; else trouve=1; fi
            ETAT_JAILS=("${jails_actuels[@]}")
        else
            echo "${ind}    fail2ban : non installé ou arrêté"
        fi
        local s cs=""
        if command -v ipset >/dev/null 2>&1; then
            for s in crowdsec-blocklist-v4 crowdsec-blocklist-v6; do
                run ipset test "$s" "$ip" >/dev/null 2>&1 && cs="$s"
            done
        fi
        ETAT_LISIBLE=1; ETAT_CROWDSEC="$cs"
        if [[ -n "$cs" ]]; then
            trouve=1
            local maj liste="${SYNC_CROWDSEC_STATE_DIR:-/var/lib/sync-crowdsec-blocklist}/last-list.txt"
            maj=$(date -r "$liste" '+%Y-%m-%d %H:%M' 2>/dev/null) || maj=""
            echo "${ind}    Liste CrowdSec : ${C_MAL}BLOQUÉE${C_RESET} (ipset $cs) — adresse signalée comme agressive par d'autres serveurs du réseau"
            echo "${ind}      CrowdSec (liste communautaire, sync-crowdsec-blocklist.sh) : aucune justification locale${maj:+ ; liste mise à jour le $maj}"
        else
            echo "${ind}    Liste CrowdSec : absente"
        fi
    fi
    # --- 2) History: one line per event, from oldest to newest ---
    local hist="" f2b
    if [[ -r "$BAN_LOG" ]]; then
        hist=$(awk -F'\t' -v ip="$ip" '$3 == ip {
                   ev = ($2 == "banni") ? "BANNIE au pare-feu" : (($2 == "leve") ? "bannissement LEVÉ" : (($2 == "justifie") ? "justification ajoutée" : (($2 == "echeance") ? "échéance fixée" : $2)))
                   r = (NF >= 4 && $4 != "" && $4 != "-") ? "justification : " $4 : "justification : non enregistrée (avant la version 2.40)"
                   e = (NF >= 6 && $6 != "" && $6 != "-") ? (($6 == "jamais") ? " — sans expiration" : " — échéance " $6) (NF >= 7 && $7 != "-" ? " (" $7 ")" : "") : ""
                   printf "%s\t%s%s — %s%s\n", $1, ev, e, r, (NF >= 5 && $5 != "") ? " — par " $5 : "" }' "$BAN_LOG" 2>/dev/null) || hist=""
    fi
    f2b=$(lire_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"* | { grep -E "\] (Restore Ban|Ban|Unban) $ipre( |$)" || true; } | awk '
            { if (match($0, /\[[^]]+\] (Restore Ban|Ban|Unban) /)) {
                  s = substr($0, RSTART, RLENGTH); j = s; sub(/^\[/, "", j); sub(/\].*/, "", j)
                  a = s; sub(/^\[[^]]+\] /, "", a); sub(/ $/, "", a)
                  t = (a == "Unban") ? "fail2ban : bannissement levé par le jail " j " (fin de la durée, ou levée manuelle)" : ((a == "Ban") ? "fail2ban : BANNIE par le jail " j : "fail2ban : bannissement rétabli au redémarrage (jail " j ")")
                  printf "%s %s\t%s\t%s\n", $1, substr($2, 1, 8), t, j } }')
    if [[ -n "$f2b" ]]; then
        mapfile -t jails_hist < <(printf '%s\n' "$f2b" | awk -F'\t' '$2 ~ /BANNIE/ { print $3 }' | sort -u)
        ETAT_F2B_BANS=$(printf '%s\n' "$f2b" | grep -c 'BANNIE par le jail' || true)
        f2b=$(printf '%s\n' "$f2b" | cut -f1,2)
        hist="$hist${hist:+$'\n'}$f2b"
    fi
    # 2.150: a ban that the gate refused is listed by fail2ban (its jail list) but no firewall rule was applied: say so
    local refus_porte
    refus_porte=$(refus_porte_ip "$ip")
    if [[ -n "$refus_porte" ]]; then
        ETAT_PORTE_REFUS=$(printf '%s\n' "$refus_porte" | grep -c . || true)
        hist="$hist${hist:+$'\n'}$refus_porte"
    fi
    echo "${ind}  Historique (heure locale, du plus ancien au plus récent) :"
    if [[ -z "$hist" ]]; then
        echo "${ind}    aucun événement dans le journal des bannissements manuels ni dans les journaux de fail2ban conservés"
    else
        trouve=1
        n=$(printf '%s\n' "$hist" | grep -c .)
        (( n > 30 )) && echo "${ind}    ($((n - 30)) événements plus anciens non affichés)"
        printf '%s\n' "$hist" | sort -s -t"$(printf '\t')" -k1,1 | tail -n 30 | awk -F'\t' -v ind="$ind" -v m="$C_MAL" -v r="$C_RESET" '
            { t = $2; if (t ~ /BANNIE/) t = m t r; printf "%s    %-19s  %s\n", ind, $1, t }'
    fi
    # --- 3) Detailed reason of each fail2ban jail involved: what the address did ---
    local -A vus=()
    for j in "${jails_actuels[@]}" "${jails_hist[@]}"; do
        [[ -z "$j" || -n "${vus[$j]:-}" ]] && continue
        vus[$j]=1
        echo "${ind}  Pourquoi le jail $j l'a bannie : $(raison_jail "$j")"
        local found
        found=$(lire_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"* | { grep -E "\[$j\] Found $ipre( |$)" || true; } \
                | awk '{ n++; if (!p) p = $1 " " substr($2, 1, 8); d = $1 " " substr($2, 1, 8) } END { if (n) printf "%d\t%s\t%s\n", n, p, d }')
        if [[ -n "$found" ]]; then
            IFS=$'\t' read -r n quand d <<< "$found"
            echo "${ind}    $n détections par fail2ban (première : $quand, dernière : $d)"
        fi
        case "$j" in
            nginx-blocked-probes)
                local pages
                pages=$(urls_refusees "$ip" 8)
                if [[ -n "$pages" ]]; then
                    echo "${ind}    Pages demandées et refusées par nginx (blocked-probes.log) :"
                    printf '%s\n' "$pages" | awk -F'\t' -v ind="$ind" '{ printf "%s      %5d  %s\n", ind, $1, $2 }' | surligner
                else
                    echo "${ind}    (blocked-probes.log ne contient plus ces requêtes : journal tourné depuis)"
                fi ;;
            nginx-catchall)
                local ca
                ca=$(lire_chrono /var/log/nginx/*catchall*.log* | { grep -E "^$ipre " || true; } | tail -n 3 | cut -c1-150)
                if [[ -n "$ca" ]]; then echo "${ind}    Dernières requêtes au capteur catch-all :"; printf '%s\n' "$ca" | sed "s/^/${ind}      /"; fi ;;
            *)
                echo "${ind}    Détail : journalctl -g '$ipre' --since -100days   (journal du service surveillé par ce jail)" ;;
        esac
    done
    if (( trouve == 0 )); then
        echo "${ind}  ${C_GREEN}Aucun bannissement trouvé${C_RESET} sur ce serveur : ni pare-feu, ni fail2ban (journaux conservés), ni liste CrowdSec,"
        echo "${ind}  ni journal des bannissements manuels ($BAN_LOG). Si elle est signalée bannie ailleurs, vérifier sur l'autre serveur."
    fi
    echo
}

# SUCCESSFUL logins to Odoo (2.10), read ONCE per execution in the systemd journal (100 days): Odoo writes
# "Login successful for db:BASE login:ACCOUNT from IP". An IP that logged in with an account (volunteer, member)
# is never proposed for banning. load_logins is called outside the sub-shell (global cache); logins_odoo filters.
LOGINS_CHARGES=0
LOGINS_TABLE=""
charger_logins() {
    (( LOGINS_CHARGES )) && return 0
    LOGINS_CHARGES=1
    # 2.182: the logins come from the journal of Odoo: on another application (YunoHost, BigBlueButton...) there is none to read
    if [[ "${APP_NAME:-odoo}" != "odoo" ]]; then LOGINS_TABLE=""; return 0; fi
    # 2.88: table already read once by lot_preparer (--unban-recommended): no journalctl per address
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/logins.ok" ]]; then
        LOGINS_TABLE=$(cat -- "$NGINX_TOOLS_BATCH_CACHE/logins.tsv" 2>/dev/null) || LOGINS_TABLE=""
        return 0
    fi
    local unites=() u
    for u in ${SERVICES:-erplibre.service erplibre_erplibre.service odoo.service}; do
        [[ "$u" == postgresql* ]] || unites+=(-u "$u")
    done
    if command -v journalctl >/dev/null 2>&1; then
    progres "Lecture du journal systemd d'Odoo : connexions des 100 derniers jours (jusqu'à 60 s)"
    LOGINS_TABLE=$(timeout --foreground 60 journalctl "${unites[@]}" -q --no-pager -o short-iso --since "-100 days" \
                   -g "Login successful for" 2>/dev/null \
                   | sed -nE 's/^([0-9T:-]+).* login:([^ ]+) from ([0-9a-fA-F:.]+).*/\3 \2 \1/p') || LOGINS_TABLE=""
    fi
    # 2.210: the sessions that Odoo keeps in its database (address, user), added to the sign-ins of the journal. A webmaster stays signed in for
    # weeks: his last sign-in may come from another address, or be older than the journal (seen on 2026-12-28). Only Odoo writes them.
    local sessions=""
    if [[ -r "$SCRIPT_DIR/apps/_odoo_db.py" ]] && command -v python3 >/dev/null 2>&1; then
        sessions=$(timeout --foreground 40 python3 "$SCRIPT_DIR/apps/_odoo_db.py" --sessions 100 2>/dev/null) || sessions=""
        if [[ -n "$sessions" ]]; then LOGINS_TABLE="${LOGINS_TABLE:+$LOGINS_TABLE$'\n'}$sessions"; fi
    fi
    # 2.37 : comptes BANNIS par web-monitor.py --ban-odoo-user (registre apps/_odoo_users.py) : leurs connexions ne font plus d'une adresse
    # "a legitimate user" (otherwise --unban-check would propose lifting the ban of their addresses).
    local registre="${NGINX_TOOLS_ODOO_USERS:-/var/lib/nginx-tools/odoo-users.tsv}" bannis
    if [[ -n "$LOGINS_TABLE" && "$registre" != off && -r "$registre" ]]; then
        bannis=$(awk -F'\t' '$2 == "banned" { b[$5] = 1 } $2 == "unbanned" { delete b[$5] } END { for (l in b) print l }' "$registre" 2>/dev/null) || bannis=""
        if [[ -n "$bannis" ]]; then
            LOGINS_TABLE=$(printf '%s\n' "$LOGINS_TABLE" | awk 'NR == FNR { b[$0] = 1; next } !($2 in b)' <(printf '%s\n' "$bannis") -) || true
        fi
    fi
}
# comptes_surveilles : comptes Odoo SOUS SURVEILLANCE (web-monitor.py --watch-odoo-user), un par ligne.
comptes_surveilles() {
    local registre="${NGINX_TOOLS_ODOO_USERS:-/var/lib/nginx-tools/odoo-users.tsv}"
    [[ "$registre" != off && -r "$registre" ]] || return 0
    awk -F'\t' '$2 == "watched" { w[$5] = 1 } $2 == "unwatched" { delete w[$5] } END { for (l in w) print l }' "$registre" 2>/dev/null || true
}
logins_odoo() {       # "account (N login(s), last YYYY-MM-DDTHH:MM)" for each account logged in from the IP
    [[ -z "$LOGINS_TABLE" ]] && return 0
    printf '%s\n' "$LOGINS_TABLE" | awk -v ip="$1" '
        $1 == ip && $4 == "" { n[$2]++; if ($3 > d[$2]) d[$2] = $3; vu[$2] = 1 }
        $1 == ip && $4 != "" { s[$2] = $3; vu[$2] = 1; if ($4 == "internal") eq[$2] = 1 }     # 2.210: session kept by Odoo
        END { for (tour = 1; tour >= 0; tour--) for (l in vu) if ((l in eq) == tour) {       # the team first
                  t = (l in n) ? sprintf("%d connexions, dernière %s", n[l], substr(d[l], 1, 16)) : ""
                  if (l in s) t = t (t == "" ? "" : " ; ") "session ouverte, dernière activité " substr(s[l], 1, 16)
                  printf "%s (%s%s)\n", l, t, (l in eq) ? " ; utilisateur interne" : "" } }'
}

# 2.103: FAILED logins to Odoo ("Login failed for db:BASE login:ACCOUNT from IP"), read ONCE per execution (100 days).
# They replace the fail2ban odoo-auth jail as the signal: the jail is now disabled (no automatic ban for failed passwords).
ECHECS_CHARGES=0
ECHECS_TABLE=""
charger_echecs() {
    (( ECHECS_CHARGES )) && return 0
    ECHECS_CHARGES=1
    if [[ "${APP_NAME:-odoo}" != "odoo" ]]; then ECHECS_TABLE=""; return 0; fi     # 2.182: Odoo only
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/echecs.tsv" ]]; then        # 2.186: read once for the batch
        ECHECS_TABLE=$(cat -- "$NGINX_TOOLS_BATCH_CACHE/echecs.tsv" 2>/dev/null) || ECHECS_TABLE=""
        return 0
    fi
    local unites=() u
    for u in ${SERVICES:-erplibre.service erplibre_erplibre.service odoo.service}; do
        [[ "$u" == postgresql* ]] || unites+=(-u "$u")
    done
    command -v journalctl >/dev/null 2>&1 || return 0
    ECHECS_TABLE=$(timeout --foreground 60 journalctl "${unites[@]}" -q --no-pager -o short-iso --since "-100 days" \
                   -g "Login failed for" 2>/dev/null \
                   | sed -nE 's/^([0-9T:-]+).* login:([^ ]+) from ([0-9a-fA-F:.]+).*/\3 \2 \1/p') || ECHECS_TABLE=""
}
echecs_odoo() {       # "account (N échec(s), dernier YYYY-MM-DDTHH:MM)" for each account that failed to log in from the IP
    [[ -z "$ECHECS_TABLE" ]] && return 0
    printf '%s\n' "$ECHECS_TABLE" | awk -v ip="$1" '$1 == ip { n[$2]++; d[$2] = $3 }
        END { for (l in n) printf "%s (%d échec(s), dernier %s)\n", l, n[l], substr(d[l], 1, 16) }'
}

# 2.143: tentatives SSH of an address (journal of sshd, 100 days), for --investigate: the port attacked, the number of attempts,
# the accounts tried (an account that does not exist on the server is marked), the time range and the SUCCESSFUL logins.
# 2.144: an attempt is a connection: "Failed password" (account known or not) or "Invalid user" (account unknown, no password tried,
# the usual scan). The "Connection closed by invalid user" lines repeat the same port: they are not counted.
# Read-only. Prints nothing when the address made no connection attempt. Sets SSH_ESSAIS and SSH_REUSSIES (global counters).
SSH_ESSAIS=0
SSH_REUSSIES=0
SSH_IP=""                  # 2.145: the address the counters above belong to (read by the score of investigate_and_propose)
SSH_HOSTILES=0             # 2.191: refused attempts on an account that does not exist, or on root (never a member who forgot a password)
SSH_SEUIL_HOSTILE=10       # 2.191: such attempts from which the address is hostile (strong sign: never lifted)
SSH_SEUIL_SCORE=3          # 2.145: connections from which the SSH attempts add 1 to the score; a successful login adds 2
# port_ssh_attaque JOURNAL IP_RE (2.191): the port of THIS server that was attacked. The "port N" of "Failed password ... from IP port N" is the source
# port of the attacker, a new one for each connection: it was shown as "targeted". sshd writes its own port only with LogLevel VERBOSE
# ("Connection from IP port N on ADDRESS port 22"); otherwise the ports on which sshd listens now.
port_ssh_attaque() {
    local p
    p=$(printf '%s\n' "$1" | sed -nE "s/.* Connection from $2 port [0-9]+ on [^ ]+ port ([0-9]+).*/\1/p" | sort -n | uniq | paste -sd, - | sed 's/,/, /g') || p=""
    if [[ -n "$p" ]]; then echo "    Port attaqué : $p (journal de sshd)"; return 0; fi
    p=$({ sshd -T 2>/dev/null || true; } | awk '$1 == "port" { print $2 }' | sort -n | uniq | paste -sd, - | sed 's/,/, /g') || p=""
    if [[ -z "$p" ]]; then           # without root, sshd -T answers nothing: the sockets that listen (not the loopback: tunnels)
        p=$({ ss -Hltnp 2>/dev/null || true; } | awk '/"sshd"/ && $4 !~ /^(127\.|\[::1\])/ { n = split($4, a, ":"); print a[n] }' | sort -n | uniq | paste -sd, - | sed 's/,/, /g') || p=""
    fi
    if [[ -n "$p" ]]; then echo "    Port attaqué : $p (port d'écoute actuel de sshd sur ce serveur)"
    else echo "    Port attaqué : inconnu (configuration de sshd illisible : lancer en root)"; fi
}
tentatives_ssh() {
    local ip="$1" ipre brut tsv premier dernier nports comptes reussies
    SSH_IP="$ip"
    SSH_ESSAIS=0
    SSH_REUSSIES=0
    SSH_HOSTILES=0
    command -v journalctl >/dev/null 2>&1 || return 0
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    # One line per attempt: time, kind (Failed/Accepted), account, port, "invalid user " when the account does not exist.
    # "Invalid user X" (no password tried) is an attempt too: it is written as Failed with the flag set.
    brut=$(if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -r "$NGINX_TOOLS_BATCH_CACHE/ssh.sel" ]]; then grep -F -- "$ip" "$NGINX_TOOLS_BATCH_CACHE/ssh.sel" || true      # 2.186
          else timeout --foreground 30 journalctl -u ssh.service -u sshd.service -q --no-pager -o short-iso --since "-100 days" -g "$ipre" 2>/dev/null; fi) || true
    tsv=$(printf '%s\n' "$brut" \
          | sed -nE -e "s/^([^ ]+) .* (Failed [^ ]+|Accepted [^ ]+) for (invalid user )?([^ ]+) from ${ipre} port ([0-9]+).*/\1\t\2\t\4\t\5\t\3/p" \
                    -e "s/^([^ ]+) .* Invalid user ([^ ]+) from ${ipre} port ([0-9]+).*/\1\tFailed\t\2\t\3\tinvalid user /p") || tsv=""
    [[ -n "$tsv" ]] || return 0
    SSH_ESSAIS=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ { n++ } END { print n + 0 }')
    SSH_REUSSIES=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Accepted/ { n++ } END { print n + 0 }')
    SSH_HOSTILES=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ && ($5 != "" || $3 == "root") { n++ } END { print n + 0 }')
    (( SSH_ESSAIS + SSH_REUSSIES > 0 )) || return 0
    # Time range of the ATTEMPTS only (the journal is in chronological order): a successful login is shown on its own line below.
    premier=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ { print substr($1, 1, 19); exit }' | tr T ' ')
    dernier=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ { t = substr($1, 1, 19) } END { print t }' | tr T ' ')
    nports=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ { print $4 }' | sort -u | awk 'END { print NR + 0 }')
    comptes=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ { n[$3]++; if ($5 != "") inconnu[$3] = 1 }
        END { for (u in n) print n[u], u, (u in inconnu ? "inexistant" : "-") }' | sort -k1,1nr -k2,2 | head -n 8)
    echo
    echo "  Tentatives SSH (journal de sshd, 100 jours)"
    local inconnus
    inconnus=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Failed/ && $5 != "" { n++ } END { print n + 0 }')
    echo "    ${SSH_ESSAIS} tentative(s) de connexion SSH refusée(s), dont ${inconnus} sur un compte inconnu, du $premier au $dernier"
    if (( SSH_ESSAIS > 0 )); then
        port_ssh_attaque "$brut" "$ipre"
        echo "    Ports de départ de l'attaquant : ${nports} (un nouveau à chaque connexion)"
        echo "    Comptes essayés (les plus essayés) :"
        printf '%s\n' "$comptes" | awk '{ printf "      %5d essai(s)  %s%s\n", $1, $2, ($3 == "inexistant" ? "  (compte inexistant)" : "") }'
    fi
    if (( SSH_REUSSIES > 0 )); then
        reussies=$(printf '%s\n' "$tsv" | awk -F'\t' '$2 ~ /^Accepted/ { t = substr($1, 1, 19); gsub(/T/, " ", t); printf "%s  compte %s\n", t, $3 }')
        echo "    ${C_MAL}${SSH_REUSSIES} connexion(s) SSH RÉUSSIE(S) depuis cette adresse${C_RESET} :"
        printf '%s\n' "$reussies" | sed 's/^/      /' | surligner
    fi
}

# limites_debit_ip IP (2.65) : zones de limitation nginx ("limiting requests") qui ont refusé l'IP, lues dans error.log et ses rotations
# (.gz compris). Dit QUELLE règle a produit le 429 avant de conclure à une attaque.
limites_debit_ip() {
    local ip="$1"
    [[ -n "${ERROR_LOG:-}" ]] || return 0
    { if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/limites.sel" ]]; then cat -- "$NGINX_TOOLS_BATCH_CACHE/limites.sel"; else limites_lignes; fi; } \
         | grep -F "client: $ip," \
         | sed -nE 's/.*by zone "([^"]+)".*/\1/p' | sort | uniq -c | sort -rn \
         | awk '{ printf "%s refus par la zone %s\n", $1, $2 }' || true
}
journaux_erreurs() {    # 2.196: error.log and its rotations that can be read, one per line
    local f
    local -a fs=()
    # shellcheck disable=SC2206  # 2.106: the pattern of the profile (YunoHost) must be expanded
    if [[ -n "${ERROR_GLOB:-}" ]]; then fs=($ERROR_GLOB*); else fs=("$ERROR_LOG"*); fi
    for f in "${fs[@]}"; do if [[ -r "$f" ]]; then printf '%s\n' "$f"; fi; done
}
limites_lignes() {      # 2.186: the "limiting requests" lines of error.log and its rotations, every address
    local f
    journaux_erreurs | while IFS= read -r f; do
        lire_journal "$f" 2>/dev/null
    done | grep -F 'limiting requests' || true
}

# comptes_bd_ip IP (2.65, --investigate) : comptes Odoo ACTIFS pendant les requêtes de l'IP, lus dans la base PostgreSQL (lecture seule,
# root requis, module apps/_odoo_db.py --correlate). Odoo n'enregistre pas l'adresse IP de ses sessions : la correspondance se fait par
# l'HEURE des requêtes (marge de 2 h), donc c'est une piste à vérifier, pas une preuve.
comptes_bd_ip() {
    local ip="$1" lignes base login nom source quand
    if [[ ! -r "$APPS_DIR/_odoo_db.py" ]] || ! command -v python3 >/dev/null 2>&1; then
        echo "      [i] Comptes Odoo (base) : apps/_odoo_db.py ou python3 absent."
        echo
        return 0
    fi
    progres "Comptes Odoo actifs pendant les requêtes de $ip (base PostgreSQL, lecture seule)"
    lignes=$(grep -E "^${ip//./\\.} " "${INV_SRC:-/dev/null}" 2>/dev/null | awk -F'[][]' '{ print $2 }' \
             | timeout --foreground 90 python3 "$APPS_DIR/_odoo_db.py" --correlate 2>/dev/null) || lignes=""
    if [[ -z "$lignes" ]]; then
        echo "      [i] Comptes Odoo actifs pendant ces requêtes : aucun trouvé (ou base illisible : lancer en root sur le serveur)."
        echo
        return 0
    fi
    local n_comptes
    n_comptes=$(printf '%s\n' "$lignes" | grep -c .) || n_comptes=0
    if (( n_comptes > 5 )); then          # 2.91: a long list is a time coincidence (the server has many members), not a lead
        echo "      [i] Comptes Odoo actifs pendant les requêtes de cette IP (base, marge 2 h) : $n_comptes comptes, trop nombreux pour désigner quelqu'un"
        echo "          (Odoo ne note pas l'IP des sessions). La vérification fiable est la ligne « connectée DEPUIS cette adresse » (journal d'Odoo) ci-dessus."
        echo
        return 0
    fi
    echo "      ${C_GREEN}[i] Comptes Odoo ACTIFS pendant les requêtes de cette IP (base, marge 2 h) - à vérifier, Odoo ne note pas l'IP des sessions :${C_RESET}"
    printf '%s\n' "$lignes" | while IFS=$'\t' read -r base login nom source quand; do
        printf '            %s : %s (%s), %s, %s\n' "$base" "$login" "$nom" "$source" "$quand"
    done
    echo
}

# ip_dans IP ENTRY: true if ENTRY is the IP address itself, or an IPv4 range (a.b.c.d/n) that contains it.
ip_dans() {
    local ip="$1" e="$2" net bits a b c d x y
    [[ "$e" == */* ]] || { [[ "$e" == "$ip" ]]; return; }
    net=${e%/*}; bits=${e#*/}
    [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ && "$net" =~ ^[0-9]+(\.[0-9]+){3}$ && "$bits" =~ ^[0-9]+$ ]] || return 1
    (( bits >= 0 && bits <= 32 )) || return 1
    IFS=. read -r a b c d <<< "$ip"; x=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    IFS=. read -r a b c d <<< "$net"; y=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    (( bits == 0 || (x >> (32 - bits)) == (y >> (32 - bits)) ))
}

# lieu_de_ip IP: "LABEL<TAB>OPTIONS<TAB>RANGE" of the most precise place (longest prefix) that contains the address; nothing otherwise.
lieu_de_ip() {
    local ip="$1" adr lib opts _n best="" best_bits=-1 bits
    while IFS=$'\037' read -r adr lib opts _n; do
        [[ -z "$adr" ]] && continue
        if ip_dans "$ip" "$adr"; then
            bits=32; if [[ "$adr" == */* ]]; then bits=${adr#*/}; fi
            if (( bits >= best_bits )); then best_bits=$bits; best=$(printf '%s\037%s\037%s' "$lib" "$opts" "$adr"); fi
        fi
    done <<< "$LIEUX_LIGNES"
    if [[ -n "$best" ]]; then printf '%s\n' "$best"; fi
    return 0
}

TEAM_SESSIONS_FILE="${NGINX_TOOLS_TEAM_FILE:-/var/lib/nginx-tools/team-addresses.tsv}"
protected_ip_reason() {
    local ip="$1" a lieu lib opts plage
    case "$ip" in
        127.*|::1) printf '%s\n%s\n' "adresse de boucle locale : le serveur lui-même (app-health-check.py --target local, tests curl)" refus; return 0 ;;
        10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|[fF][cCdD]*:*|[fF][eE]80:*) printf '%s\n%s\n' "réseau privé : trafic interne, jamais une attaque venue d'Internet" refus; return 0 ;;
    esac
    for a in $(hostname -I 2>/dev/null) $(cat "$PUBLIC_IP_CACHE" 2>/dev/null); do
        if [[ "$a" == "$ip" ]]; then
            printf '%s\n%s\n' "adresse de CE serveur (ex. app-health-check.py --target external, qui teste aussi le blocage des robots)" refus; return 0
        fi
    done
    for a in $TEAM_IPS; do
        if ip_dans "$ip" "$a"; then printf '%s\n%s\n' "IP de l'équipe$([[ "$a" == */* ]] && echo " (plage $a)")" avertissement; return 0; fi
    done
    # 2.211: the team signed in to Odoo on ANOTHER server of the Proxmox host (list of pve-ban-sync.py --team-from: address, expiry). Not a white
    # list: it gives no access, and each address expires by itself.
    if [[ -r "$TEAM_SESSIONS_FILE" ]] && awk -F'\t' -v ip="$ip" -v now="$(date +%s)" '$1 == ip && $2 + 0 > now + 0 { f = 1 } END { exit !f }' "$TEAM_SESSIONS_FILE" 2>/dev/null; then
        printf '%s\n%s\n' "adresse d'une personne de l'équipe, connectée à Odoo (liste de pve-ban-sync.py)" avertissement; return 0
    fi
    lieu=$(lieu_de_ip "$ip")
    if [[ -n "$lieu" ]]; then
        IFS=$'\037' read -r lib opts plage <<< "$lieu"
        if [[ "$opts" == *protegee* ]]; then printf '%s\n%s\n' "lieu protégé : $lib (plage $plage)" avertissement; return 0; fi
    fi
    if [[ "$ALLOWED_IPS_LOADED" == "0" ]]; then
        ALLOWED_IPS_LOADED=1
        if command -v nginx >/dev/null 2>&1; then
            ALLOWED_IPS_CACHE=$(run nginx -T 2>/dev/null | grep -oE 'allow [0-9a-fA-F:./]+;' | awk '{print $2}' | tr -d ';' | sort -u) || true
        fi
    fi
    for a in $ALLOWED_IPS_CACHE; do                        # adresses exactes et plages (ex. cellulaire, adresse dynamique)
        if ip_dans "$ip" "$a"; then
            printf '%s\n%s\n' "IP présente dans une règle « allow » de la config nginx active (liste blanche$([[ "$a" == */* ]] && echo ", plage $a"))" avertissement; return 0
        fi
    done
    return 1
}

# journal_rotations LOG (2.196): this log and its rotations, one per line, in the order in which merge_all_rotations reads them.
journal_rotations() {
    local dir base_name
    dir=$(dirname "$1")
    base_name=$(basename "$1")
    shopt -s nullglob
    local raw_files=("$dir/$base_name" "$dir/$base_name".[0-9]* "$dir/$base_name".[0-9]*.gz "$dir/$base_name".[0-9]*.xz)
    if [[ "$base_name" == *[*?]* ]]; then       # 2.106: a pattern of the profile (YunoHost: one log per domain)
        # shellcheck disable=SC2206  # the pattern must be expanded
        raw_files=($dir/$base_name $dir/$base_name.[0-9]* $dir/$base_name.[0-9]*.gz $dir/$base_name.[0-9]*.xz)
    fi
    shopt -u nullglob
    if (( ${#raw_files[@]} > 0 )); then printf '%s\n' "${raw_files[@]}" | sort -u; fi
}

# Fusionne un fichier de log et toutes ses rotations (actif + .N + .N.gz) dans $2, decompressant les .gz a la
# volee. Affiche sur stdout la liste des fichiers effectivement traites (un par ligne), pour affichage par
# the caller - the merge itself is silent. Used by --history-all to analyze the WHOLE history
# disponible d'un coup, pas seulement le fichier actif.
# 2.136: optional third argument IP: only the lines of this address are kept (--investigate reads 6 months of logs, rotations and
# archives included; it used to copy every line of every address, then filter them several times).
merge_all_rotations() {
    local base="$1" out="$2" seule_ip="${3:-}" f gz ipre=""
    if [[ -n "$seule_ip" ]]; then ipre=$(printf '%s' "$seule_ip" | sed 's/[.]/\\./g'); fi
    local files=()
    mapfile -t files < <(journal_rotations "$base")
    : > "$out"
    local n_f=0 total_f=${#files[@]}
    if (( total_f > 0 )); then progres "Lecture des journaux"; fi
    for f in "${files[@]}"; do
        [[ -f "$f" ]] || continue
        n_f=$((n_f + 1))
        gz=""; if [[ "$f" == *.gz || "$f" == *.xz ]]; then gz=", compressé"; fi
        progres_detail "Lecture du journal $n_f/$total_f : $(basename "$f") ($(taille_lisible "$f")$gz)"
        if [[ -n "$ipre" ]]; then
            lire_journal "$f" 2>/dev/null | { LC_ALL=C grep -E "^$ipre " || true; } >> "$out" || true
        else
            lire_journal "$f" >> "$out" 2>/dev/null || true
        fi
        progres_point "$n_f"
        printf '%s\n' "$f"
    done
    progres_fin_points "$n_f"
}

# --- Rough validation of IPv4/IPv6, shared by --ban and --unban ---
looks_like_ip() {
    local ip="$1"
    [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] && return 0
    [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ ]] && return 0
    return 1
}

# --- --evidence IP: the evidence and verdict of --ban, WITHOUT question nor ban (read-only; used by app-log-live.py) ---
if [[ -n "$EVIDENCE_IP" ]]; then
    if ! looks_like_ip "$EVIDENCE_IP"; then
        echo "ERREUR: '$EVIDENCE_IP' ne ressemble pas à une adresse IP valide." >&2
        exit 1
    fi
    if prot=$(protected_ip_reason "$EVIDENCE_IP"); then
        echo "Adresse protégée : $(printf '%s\n' "$prot" | head -1) — jamais proposée au bannissement."
        exit 0
    fi
    # 2.184: the profile of the application is loaded further down; --evidence stops before. Without it, YunoHost was read as Odoo
    # ("Lecture du journal systemd d'Odoo", "Échecs de connexion à Odoo" on yuno, 2026-12-21).
    if [[ -r "$SCRIPT_DIR/apps/_profile.sh" ]]; then
        # shellcheck source=/dev/null  # library apps/_profile.sh, shipped next to the program
        . "$SCRIPT_DIR/apps/_profile.sh"
        charger_profil_app "$SCRIPT_DIR/apps" "$APP_FORCE" >/dev/null || exit 1
    fi
    preuves_ip "$EVIDENCE_IP"
    exit 0
fi

# --- --ban-history: log of manual bans and lifts (2.40): date, time, IP, justification, origin ---
if ! [[ "$CACHE_HEURES" =~ ^[0-9]+$ ]]; then echo "ERREUR: --cache-hours attend un nombre d'heures (reçu : $CACHE_HEURES)." >&2; exit 2; fi
if [[ "$DO_TABLE" == "1" ]]; then
    # 2.117: reads the table of the last result per address (no log is read, so it is instant). Options: --sort, --reverse, --format, --verdict, --min-score.
    if [[ ! -r "$RESULTATS_PY" ]]; then echo "ERREUR: $RESULTATS_PY absent." >&2; exit 1; fi
    case "$TABLE_SORT" in score|date|ip|verdict) ;; *) echo "ERREUR: --sort attend score, date, ip ou verdict (reçu : $TABLE_SORT)." >&2; exit 2 ;; esac
    case "$TABLE_FORMAT" in texte) TABLE_FORMAT=text ;; esac          # 2.133: option values in English; "texte" stays accepted
    case "$TABLE_FORMAT" in text|csv) ;; *) echo "ERREUR: --format attend text ou csv (reçu : $TABLE_FORMAT)." >&2; exit 2 ;; esac
    tab_args=(--table --sort "$TABLE_SORT" --format "$TABLE_FORMAT" --threshold "$BAN_THRESHOLD")
    [[ "$TABLE_REVERSE" == "1" ]] && tab_args+=(--reverse)
    [[ -n "$TABLE_VERDICT" ]] && tab_args+=(--verdict "$TABLE_VERDICT")
    [[ -n "$TABLE_MIN" ]] && tab_args+=(--min-score "$TABLE_MIN")
    # 2.121: in a terminal, each line is cut to the number of columns ($COLUMNS, else tput); a redirected output is never cut.
    if [[ -t 1 ]]; then
        tab_cols="${COLUMNS:-}"
        [[ "$tab_cols" =~ ^[0-9]+$ ]] || tab_cols=$(tput cols 2>/dev/null || echo 0)
        tab_args+=(--largeur "${tab_cols:-0}")
    fi
    python3 "$RESULTATS_PY" "${tab_args[@]}"
    exit $?
fi
if [[ "$DO_BAN_HISTORY" == "1" ]]; then
    echo "=============================================================="
    echo " JOURNAL DES BANNISSEMENTS MANUELS ($BAN_LOG)"
    echo "=============================================================="
    if [[ ! -s "$BAN_LOG" ]]; then
        echo "Aucun bannissement manuel enregistré (journal absent ou vide)."
        [[ "$EUID" -ne 0 ]] && echo "Le journal est dans le dossier du compte qui bannit (root) : relancer avec sudo."
        exit 0
    fi
    echo "Du plus ancien au plus récent (heure locale) — bannissements de fail2ban et liste CrowdSec : nginx-log-audit.sh --investigate IP"
    echo
    awk -F'\t' -v m="$C_MAL" -v g="$C_GREEN" -v r="$C_RESET" -v b="$C_BOLD" '
        BEGIN { printf "%s%-16s  %-8s  %-15s  %s%s\n", b, "Date", "Action", "IP", "Justification — origine", r }
        NF >= 3 {
            if ($2 == "banni") { a = m "banni" r "   " } else if ($2 == "leve") { a = g "levé" r "    " } else if ($2 == "justifie") { a = "justifié" } else if ($2 == "echeance") { a = "échéance" } else { a = sprintf("%-8s", $2) }
            j = (NF >= 4 && $4 != "" && $4 != "-") ? $4 : "(non enregistrée : avant la version 2.40)"
            e = (NF >= 6 && $6 != "" && $6 != "-") ? (($6 == "jamais") ? " — sans expiration" : " — échéance " $6) (NF >= 7 && $7 != "-" ? " (" $7 ")" : "") : ""
            printf "%-16s  %s  %-15s  %s%s%s\n", $1, a, $3, j, e, (NF >= 5 && $5 != "") ? " — " $5 : "" }' "$BAN_LOG"
    exit 0
fi

# --- --ban IP : bannissement manuel via pare-feu (ufw ou iptables, meme logique que nginx-hardening.sh) ---------
# Choix delibere de NE PAS passer par les jails fail2ban existants : aucun d'eux ne surveille le capteur
# catch-all (d'ou vient typiquement la justification d'un bannissement manuel par volume), et injecter une IP
# dans le cycle de vie d'un jail dont le filtre ne l'a pas elle-meme detectee rendrait son expiration
# imprevisible. Le pare-feu direct est simple, universel, et sa duree est entierement sous votre controle.
if [[ -n "$BAN_IP" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --ban nécessite root (sudo)." >&2
        exit 1
    fi
    if ! looks_like_ip "$BAN_IP"; then
        echo "ERREUR: '$BAN_IP' ne ressemble pas à une adresse IP valide." >&2
        exit 1
    fi

    echo "=============================================================="
    echo " BANNISSEMENT MANUEL : $BAN_IP"
    echo "=============================================================="
    BAN_PROTECTED_WARNING=""
    if prot=$(protected_ip_reason "$BAN_IP"); then
        prot_reason=$(printf '%s\n' "$prot" | head -1); prot_kind=$(printf '%s\n' "$prot" | tail -1)
        if [[ "$prot_kind" == "refus" ]]; then
            echo "${C_RED}REFUSÉ : $BAN_IP — $prot_reason.${C_RESET}" >&2
            echo "${C_RED}Ce trafic vient du serveur lui-même ou d'un réseau interne, jamais d'Internet : ce script ne la bannit jamais.${C_RESET}" >&2
            note_gate_refusal "$BAN_IP" "adresse protégée : $prot_reason"
            exit 1
        fi
        BAN_PROTECTED_WARNING="$prot_reason"
    fi
    # 2.151: the whitelist check was silent when nothing matched; now the result is always printed.
    if [[ -z "$BAN_PROTECTED_WARNING" ]]; then
        echo "${C_GREEN}Liste blanche : aucune correspondance${C_RESET} (règles allow de nginx, IP de l'équipe, lieux protégés, adresses du serveur)"
    fi
    # 2.134: several jails often ask for the same address within seconds; once the first request has blocked it, no new investigation.
    if [[ -n "$GATE_JAIL" ]] && iptables -C INPUT -s "$BAN_IP" -j DROP 2>/dev/null; then
        echo "${C_GREEN}$BAN_IP : déjà banni (iptables). Rien à faire : aucune modification.${C_RESET}"
        exit 0
    fi
    # 2.175: the same with ufw (BigBlueButton). The investigation says "déjà banni (ufw)", which the gate read as a refusal. The rule must also
    # be at the right place: a misplaced one is moved first.
    if ufw_ban_present "$BAN_IP"; then
        verrou_pare_feu
        ufw_bans_reordonner
        if ! ufw_bans_mal_places | cut -f1 | grep_q -xF -- "$BAN_IP"; then
            echo "${C_GREEN}$BAN_IP : déjà banni (ufw).${C_RESET}"
            [[ -z "$GATE_JAIL" ]] && ajouter_justification "$BAN_IP"
            exit 0
        fi
        echo "${C_RED}$BAN_IP : la règle ufw existe mais ne bloque rien (placée après une autorisation).${C_RESET}" >&2
        exit 1
    fi

    # The application is known here too: without it, BigBlueButton and YunoHost read the journal of Odoo (as --evidence before 2.184).
    # In a subshell: only its name is needed, the choice of the firewall below does not change.
    if [[ -r "$SCRIPT_DIR/apps/_profile.sh" ]]; then
        # shellcheck source=/dev/null  # library apps/_profile.sh, shipped next to the program
        ban_app=$( . "$SCRIPT_DIR/apps/_profile.sh"; charger_profil_app "$SCRIPT_DIR/apps" "$APP_FORCE" >/dev/null 2>&1 && printf '%s' "$APP_NAME") || ban_app=""
        if [[ -n "$ban_app" ]]; then APP_NAME="$ban_app"; fi
    fi
    if [[ -n "$SHARED_EVIDENCE" ]]; then
        # 2.201: ban decided on another server. Never an exception: a protected address, a CDN node or a score below the threshold is refused.
        partage_score="${SHARED_EVIDENCE##*:}"; partage_score="${partage_score%/7}"; partage_refus=""
        provenance_ip "$BAN_IP"
        if [[ -n "$BAN_PROTECTED_WARNING" ]]; then partage_refus="adresse protégée : $BAN_PROTECTED_WARNING"
        elif (( partage_score < BAN_THRESHOLD )); then partage_refus="score partagé $partage_score/7 sous $BAN_THRESHOLD/7"
        elif adresse_cdn "$BAN_IP" || [[ "${RESEAU_LABEL,,} ${PROV_TEXTE,,}" =~ (cloudflare|akamai|fastly|incapsula|imperva|bunnycdn|b-cdn) ]]; then partage_refus="adresse d'un CDN : plusieurs visiteurs derrière elle"
        elif charger_logins; [[ -n "$(logins_odoo "$BAN_IP")" ]]; then partage_refus="connectée à Odoo avec un compte sur ce serveur"      # 2.210
        elif [[ -n "$BAN_UNTIL" && ! "$BAN_UNTIL" > "$(date '+%Y-%m-%d %H:%M')" ]]; then partage_refus="échéance déjà passée ($BAN_UNTIL)"
        fi
        if [[ -n "$partage_refus" ]]; then
            echo "${C_RED}REFUSÉ : $BAN_IP : $partage_refus.${C_RESET}" >&2
            note_gate_refusal "$BAN_IP" "$partage_refus"
            exit 1
        fi
        BAN_REASON="$PARTAGE_MARQUE ${SHARED_EVIDENCE%%:*}, score $partage_score/7${BAN_REASON:+ ; $BAN_REASON}"
        PREUVES_VERDICT="justifie"; BAN_OVERRIDE=0
        echo "Preuve établie sur ${SHARED_EVIDENCE%%:*} : score $partage_score/7 (aucune enquête ici : cette adresse peut être inconnue de ce serveur)."
    else
    if [[ -n "$GATE_JAIL" ]]; then      # 2.204
        GATE_SIGNS=$(gate_signs "$BAN_IP")
        if gate_same_refusal "$BAN_IP"; then
            echo "Refusé : $BAN_IP a déjà été refusée il y a $GATE_AGE s, sans signe nouveau depuis (enquête non refaite)." >&2
            note_gate_refusal "$BAN_IP" "déjà refusée il y a $GATE_AGE s, sans signe nouveau : enquête non refaite"
            exit "$GATE_REPEAT_CODE"
        fi
    fi
    echo
    # Preuves de TOUTES les sources avant la confirmation (demande interactive seulement : avec --yes, l'appel vient
    # of a question that already presented the IPs - and the DNS queries would slow down a group ban).
    # 2.69: always, even with --yes: a group ban or a caller's question never skips the verification.
    # 2.196: the investigation runs first (it is displayed after the evidence, as before) and leaves the extracts of its single read of the logs in
    # ban_lot: the evidence reads them instead of reading 6 months of logs again. A shared read made less than LOT_FRAIS_S seconds ago
    # by the caller for this address (enqueter_suspectes) is used as it is.
    ban_lot=""
    if ! lot_frais "${NGINX_TOOLS_BATCH_CACHE:-}" "$BAN_IP"; then
        unset NGINX_TOOLS_BATCH_CACHE
        ban_lot=$(mktemp -d "${TMPDIR:-/tmp}/nginx-log-audit-lot.XXXXXX") || ban_lot=""
        if [[ -n "$ban_lot" ]]; then
            # The trap of the gate of fail2ban (gate_trace_failure) must still run: the folder is removed after it.
            if [[ -n "$GATE_JAIL" ]]; then
                trap 'gate_ec=$?; if (( gate_ec != 0 )); then gate_trace_failure "contrôle en échec (code $gate_ec) après $SECONDS s : adresse NON bloquée"; fi; rm -rf "$ban_lot"; exit "$gate_ec"' EXIT
            else
                # shellcheck disable=SC2154  # ban_ec is set inside the trap text
                trap 'ban_ec=$?; rm -rf "$ban_lot"; exit "$ban_ec"' EXIT
            fi
        fi
    fi
    progres "Enquête sur $BAN_IP (nginx-log-audit.sh --investigate)"
    # 2.170: the output is captured (no terminal), so the colours of the investigation were off. REPORT_ERR_COULEUR=1 turns them
    # on for the displayed copy; the checks below read the same text without the colour codes.
    enquete_coul=$(REPORT_ERR_COULEUR="${C_RESET:+1}" NGINX_TOOLS_LOT_DIR="$ban_lot" bash "$SELF_PATH" --investigate "$BAN_IP" --no-prompt ${APP_FORCE:+--app "$APP_FORCE"} 2>&1 \
              | sed -n '/▶/,$p' | grep -v '^=====') || enquete_coul=""
    if [[ -n "$ban_lot" && -e "$ban_lot/lot.ok" ]]; then export NGINX_TOOLS_BATCH_CACHE="$ban_lot"; scan_lister "$ban_lot"; fi
    LOT_IP="$BAN_IP"
    preuves_ip "$BAN_IP"
    if [[ -n "$BAN_PROTECTED_WARNING" ]]; then
        echo "${C_RED}ATTENTION : $BAN_IP — $BAN_PROTECTED_WARNING. La bannir est très probablement une erreur.${C_RESET}"
    fi
    # Raisonnement AVANT la confirmation (demande interactive seulement : avec --yes, l'appel vient d'une question du
    # rapport ou de --unban-check, qui ont deja affiche l'enquete) : enquete complete sur tout l'historique, avec la
    # current logic - requested URLs, clues, signs of hostility, verdict.
    if true; then
        echo "Enquête détaillée sur les requêtes au site (même logique que --investigate) :"
        echo
        enquete=$(printf '%s\n' "$enquete_coul" | sed -E $'s/\x1b\\[[0-9;]*m//g')
        if (( PREUVES_SITE == 0 )); then
            echo "  (aucune requête au site : l'enquête détaillée porte sur les journaux du site — les preuves ci-dessus"
            echo "   couvrent le capteur catch-all, fail2ban et le journal système)"
            echo
        elif [[ -n "$enquete" ]]; then
            printf '%s\n' "$enquete_coul"
            if printf '%s\n' "$enquete" | grep_q "Signes d'hostilité : 0"; then
                echo "${C_YELLOW}ATTENTION : aucun signe d'hostilité (rafale, fichiers sensibles, erreurs en masse, faux moteur, catch-all) —${C_RESET}"
                echo "${C_YELLOW}bannir $BAN_IP n'est probablement pas justifié, sauf raison connue hors de ces journaux.${C_RESET}"
                echo
            fi
        else
            echo "  (enquête indisponible : aucune requête de $BAN_IP dans l'historique des journaux)"
            echo
        fi
    fi
    # 2.69: the gate accepts the investigation's recommendation (score, rule of CLAUDE.md) OR evidence judged "justifie".
    BAN_RECOMMANDE=0
    if printf '%s\n' "${enquete:-}" | grep_q "Score [0-9]/7 : bannissement recommandé"; then BAN_RECOMMANDE=1; fi
    # 2.203: the gate announced a check of the CDN and never made it (104.28.219.137 and 104.28.251.137 banned 24 h in December 2026). Many visitors
    # share a CDN node: never banned automatically, whatever the score; a person can still decide (exception below).
    # 2.208: no exception any more for an address seen by the catch-all sensor only: a sweep of the sensor can now reach the threshold.
    # 2.212: the investigation names the CDN itself and recommends nothing: its line leads to the same refusal, with the same reason.
    BAN_CDN=""
    if [[ "$BAN_RECOMMANDE" == "1" ]] || printf '%s\n' "${enquete:-}" | grep_q -F "/7 - adresse d'un CDN ("; then
        reseau_lire "$BAN_IP" || true
        ban_ptr=$(dns_inverse "$BAN_IP")
        BAN_CDN=$(cdn_noeud "$BAN_IP" "${ban_ptr%% *}" "$RESEAU_ORG" "$RESEAU_NET")
        if [[ -n "$BAN_CDN" ]]; then BAN_RECOMMANDE=0; fi
    fi
    BAN_OVERRIDE=0
    if [[ "$BAN_RECOMMANDE" != "1" ]]; then
        # 2.113: an address already blocked in iptables has nothing to add, so the gate must not refuse it. The investigation
        # ends then with "déjà banni ... aucune action" (no "bannissement recommandé" line), which was read as a refusal.
        if iptables -C INPUT -s "$BAN_IP" -j DROP 2>/dev/null; then
            echo
            echo "${C_GREEN}$BAN_IP : déjà banni (iptables). Rien à faire : aucune modification.${C_RESET}"
            exit 0
        fi
        # 2.113: the score shown is the investigation's own (it was a fixed "below 3/7" before, even when the score was 5/7).
        score_enq=$(printf '%s\n' "${enquete:-}" | grep -oE 'Score [0-9]/7' | head -1 || true)
        echo
        if [[ -n "$BAN_CDN" ]]; then
            echo "${C_RED}ADRESSE D'UN CDN ($BAN_CDN) : plusieurs visiteurs derrière elle, jamais bannie automatiquement (enquête : ${score_enq:-score inconnu}).${C_RESET}"
        else
            echo "${C_RED}LES PREUVES NE JUSTIFIENT PAS CE BANNISSEMENT (verdict des preuves : ${PREUVES_VERDICT:-inconnu} ; enquête : ${score_enq:-score inconnu}, bannissement non recommandé).${C_RESET}"
        fi
        if [[ -z "$BAN_REASON" ]]; then
            echo "Refusé. Pour une exception : --reason TEXTE, puis taper BANNIR dans un terminal (--yes ne suffit pas)." >&2
            exit 1
        fi
        if [[ ! -t 0 ]]; then
            echo "Refusé : une exception exige un terminal (taper BANNIR à la main)." >&2
            if [[ -n "$BAN_CDN" ]]; then note_gate_refusal "$BAN_IP" "adresse d'un CDN ($BAN_CDN) : plusieurs visiteurs derrière elle ; enquête : ${score_enq:-score inconnu}"
            else note_gate_refusal "$BAN_IP" "score de l'enquête sous $BAN_THRESHOLD/7 (preuves : ${PREUVES_VERDICT:-inconnu})"; fi
            gate_remember "$BAN_IP"
            exit 1
        fi
        echo "Exception demandée (justification : $BAN_REASON). Tapez exactement BANNIR en majuscules pour bannir malgré tout."
        tty_ligne; read -e -r -p "> " confirmation_exception || confirmation_exception=""
        if [[ "$confirmation_exception" != "BANNIR" ]]; then echo "Annulé : aucune adresse bannie."; exit 0; fi
        BAN_OVERRIDE=1
    fi
    fi   # 2.201: end of the investigation, not made for a shared ban
    # 2.73: the duration depends on the origin of the address (an address changes hands); the expiry is written in bans.tsv.
    provenance_ip "$BAN_IP"
    BAN_JOURS=$(duree_ban_jours "$PROV_TYPE")
    BAN_ECHEANCE=$(echeance_calcul "$(date '+%Y-%m-%d %H:%M')" "$BAN_JOURS")
    if [[ -n "$SHARED_EVIDENCE" && -n "$BAN_UNTIL" ]]; then BAN_ECHEANCE="$BAN_UNTIL"; fi
    echo "Ceci va bloquer TOUT le trafic depuis $BAN_IP au niveau du pare-feu (toutes routes, tous ports gérés"
    if [[ "$BAN_ECHEANCE" == "jamais" ]]; then
        echo "par ce pare-feu), immédiatement et sans expiration ($(cle_duree "$PROV_TYPE")=0) — jusqu'à un --unban explicite."
    elif [[ -n "$BAN_UNTIL" ]]; then
        echo "par ce pare-feu), immédiatement, jusqu'au $BAN_ECHEANCE (échéance d'origine) ou un --unban explicite."
    else
        echo "par ce pare-feu), immédiatement, jusqu'au $BAN_ECHEANCE ($BAN_JOURS jours, $(cle_duree "$PROV_TYPE")) ou un --unban explicite."
    fi
    echo "Provenance : $PROV_TEXTE."
    echo "Un vrai visiteur derrière cette IP (rare mais possible si l'IP a changé de main entre-temps) serait bloqué"
    echo "exactement pareil qu'un attaquant."

    if [[ "$ASSUME_YES" != "1" && "$BAN_OVERRIDE" != "1" ]]; then
        echo
        if ! demander_oui "Confirmer le bannissement de $BAN_IP ? [o/N] "; then echo "Annulé."; exit 0; fi
    fi
    # 2.185: the number of days can be changed here; not asked with --ban-days (already chosen) or --yes.
    if [[ "$ASSUME_YES" != "1" && -z "$BAN_DAYS" ]]; then
        echo
        demander_duree "" "$BAN_JOURS"
        if [[ "$DUREE_CHOISIE" != "$BAN_JOURS" ]]; then
            BAN_JOURS="$DUREE_CHOISIE"
            BAN_ECHEANCE=$(echeance_calcul "$(date '+%Y-%m-%d %H:%M')" "$BAN_JOURS")
        fi
    fi
    # Justification (2.40), recorded with the date and time in the ban log (--investigate, --unban-check and
    # --ban-history l'affichent) : au clavier (proposition modifiable : --reason, sinon les preuves), --reason avec --yes, sinon automatique.
    if [[ "$ASSUME_YES" != "1" ]]; then
        echo
        echo "Justification du bannissement (enregistrée avec la date et l'heure ; Entrée accepte la proposition) :"
        # 2.156: the proposal names the investigation's reasons first (rafale, balayage, énumération...), then the evidence.
        PROPOSITION_BAN=$(proposition_depuis_enquete "${enquete:-}")
        if [[ -n "$PREUVES_RESUME" ]]; then PROPOSITION_BAN="${PROPOSITION_BAN:+$PROPOSITION_BAN ; }preuves : $PREUVES_RESUME"; fi
        BAN_REASON=$(demander_texte "> " "${BAN_REASON:-$PROPOSITION_BAN}")
    fi
    BAN_REASON=$(nettoyer_texte "$BAN_REASON")
    [[ -z "$BAN_REASON" ]] && BAN_REASON="automatique : aucune justification fournie"
    [[ "$BAN_OVERRIDE" == "1" ]] && BAN_REASON="EXCEPTION (verdict $PREUVES_VERDICT) : $BAN_REASON"

    verrou_pare_feu
    # 2.187: several jails can investigate the same address at the same time: the first one has blocked it meanwhile.
    if [[ -n "$GATE_JAIL" ]] && { iptables -C INPUT -s "$BAN_IP" -j DROP 2>/dev/null || ufw_ban_present "$BAN_IP"; }; then
        echo "${C_GREEN}$BAN_IP : déjà banni par une autre jail pendant l'enquête. Rien à faire.${C_RESET}"
        exit 0
    fi
    if ufw_active; then
        # 2.175: before the rules that let everyone in (it was added at the end, where it blocked nothing), then checked.
        # The bans already there are moved too.
        ufw_bans_reordonner
        if ! ufw_ban_en_tete "$BAN_IP" || ! ufw_ban_present "$BAN_IP" || ufw_bans_mal_places | cut -f1 | grep_q -xF -- "$BAN_IP"; then
            echo "${C_RED}[FAIL] $BAN_IP : règle ufw non appliquée ou sans effet (ufw status numbered).${C_RESET}" >&2
            exit 1
        fi
        echo "${C_GREEN}Règle ufw ajoutée en tête : deny from $BAN_IP${C_RESET}"
        note_ban banni "$BAN_IP" "$BAN_ECHEANCE" "$PROV_TEXTE"
        echo "Justification enregistrée ($(date '+%Y-%m-%d %H:%M')) : $BAN_REASON"
        echo "Bannissement : $(texte_echeance "$BAN_ECHEANCE")."
        persist_firewall
        cron_echeances_installer
    elif command -v iptables >/dev/null 2>&1; then
        if run iptables -C INPUT -s "$BAN_IP" -j DROP 2>/dev/null; then
            echo "${C_YELLOW}Déjà présent dans iptables pour $BAN_IP — règle inchangée.${C_RESET}"
            ajouter_justification "$BAN_IP"
            # Sauvegarde quand meme : c'est le moyen de rendre permanent un bannissement pose AVANT l'installation de
            # netfilter-persistent (le conseil affiche en fin de persist_firewall est de relancer --ban).
            persist_firewall
        else
            run iptables -I INPUT -s "$BAN_IP" -j DROP
            echo "${C_GREEN}Règle iptables ajoutée : DROP depuis $BAN_IP${C_RESET}"
            note_ban banni "$BAN_IP" "$BAN_ECHEANCE" "$PROV_TEXTE"
            echo "Justification enregistrée ($(date '+%Y-%m-%d %H:%M')) : $BAN_REASON"
            echo "Bannissement : $(texte_echeance "$BAN_ECHEANCE")."
            persist_firewall
            cron_echeances_installer
        fi
    else
        echo "ERREUR: ni ufw ni iptables trouvés — bannissement impossible." >&2
        exit 1
    fi
    exit 0
fi

# --- --unban IP: lifts EVERY ban of the address (2.74): manual firewall rule (ufw or iptables), fail2ban jails (each jail found by itself),
# CrowdSec community list (ipset; the address is added to the exception file of sync-crowdsec-blocklist.sh, otherwise the next synchronisation
# would block it again). NGINX_LOG_AUDIT_UNBAN_SCOPE=manual (set by --unban-check and --unban-expired, which judge the manual ban only): the manual
# rule alone, as before 2.74.
CROWDSEC_ALLOW_FILE="${SYNC_CROWDSEC_ALLOW_FILE:-/etc/default/sync-crowdsec-blocklist.allow}"
if [[ -n "$UNBAN_IP" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --unban nécessite root (sudo)." >&2
        exit 1
    fi
    if ! looks_like_ip "$UNBAN_IP"; then
        echo "ERREUR: '$UNBAN_IP' ne ressemble pas à une adresse IP valide." >&2
        exit 1
    fi
    unban_manuel_seul=0
    [[ "${NGINX_LOG_AUDIT_UNBAN_SCOPE:-}" == manual ]] && unban_manuel_seul=1

    echo "=============================================================="
    if (( unban_manuel_seul )); then
        echo " LEVÉE DE BANNISSEMENT MANUEL : $UNBAN_IP"
    else
        echo " LEVÉE DE TOUS LES BANNISSEMENTS : $UNBAN_IP"
    fi
    echo "=============================================================="

    # What bans the address: manual rule, fail2ban jails, CrowdSec sets.
    manuel_present=0
    if ufw_ban_present "$UNBAN_IP"; then manuel_present=1; fi
    if command -v iptables >/dev/null 2>&1 && run iptables -C INPUT -s "$UNBAN_IP" -j DROP 2>/dev/null; then manuel_present=1; fi
    # 2.112: after a reboot the iptables rule is gone, but the address is still in the nftables file of the manual bans
    if [[ "$UNBAN_IP" != *:* ]] && nft_bans_lire | grep -qxF -- "$UNBAN_IP"; then manuel_present=1; fi
    if command -v ip6tables >/dev/null 2>&1 && [[ "$UNBAN_IP" == *:* ]] && run ip6tables -C INPUT -s "$UNBAN_IP" -j DROP 2>/dev/null; then manuel_present=1; fi
    UNBAN_JAILS=(); UNBAN_SETS=()
    if (( ! unban_manuel_seul )); then
        if command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1; then
            for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
                if run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | grep_q -xF -- "$UNBAN_IP"; then
                    UNBAN_JAILS+=("$j")
                fi
            done
        fi
        if command -v ipset >/dev/null 2>&1; then
            for set_cs in crowdsec-blocklist-v4 crowdsec-blocklist-v6; do
                run ipset test "$set_cs" "$UNBAN_IP" >/dev/null 2>&1 && UNBAN_SETS+=("$set_cs")
            done
        fi
    fi
    if (( manuel_present == 0 && ${#UNBAN_JAILS[@]} == 0 && ${#UNBAN_SETS[@]} == 0 )); then
        if (( unban_manuel_seul )); then
            echo "${C_YELLOW}Aucune règle de bannissement manuel (ufw/iptables) trouvée pour $UNBAN_IP — rien à lever.${C_RESET}"
        else
            echo "${C_YELLOW}Aucun bannissement trouvé pour $UNBAN_IP (pare-feu manuel, jails fail2ban, liste CrowdSec) — rien à lever.${C_RESET}"
        fi
        exit 0
    fi
    echo "Bannissements trouvés pour $UNBAN_IP :"
    (( manuel_present )) && echo "  - pare-feu : règle manuelle (ufw ou iptables)"
    for j in "${UNBAN_JAILS[@]}"; do echo "  - fail2ban : jail $j — $(raison_jail "$j")"; done
    for set_cs in "${UNBAN_SETS[@]}"; do echo "  - liste CrowdSec : ipset $set_cs (l'adresse sera ajoutée à $CROWDSEC_ALLOW_FILE pour ne pas être rebloquée)"; done
    echo
    echo "Ceci va retirer ces blocages pour $UNBAN_IP — le trafic de cette IP redeviendra possible"
    echo "immédiatement. Ne faites ça que si vous êtes sûr que ce bannissement était une erreur (IP mal notée,"
    echo "IP réattribuée à un usage légitime depuis). Un jail fail2ban peut la bannir de nouveau si elle"
    echo "recommence ce qui l'a fait bannir."

    if [[ "$ASSUME_YES" != "1" ]]; then
        echo
        if ! demander_oui "Confirmer la levée des bannissements de $UNBAN_IP ? [o/N] "; then echo "Annulé."; exit 0; fi
        echo
        echo "Justification de la levée (enregistrée avec la date et l'heure ; Entrée accepte la proposition) :"
        BAN_REASON=$(demander_texte "> " "$BAN_REASON")
    fi
    BAN_REASON=$(nettoyer_texte "$BAN_REASON")
    [[ -z "$BAN_REASON" ]] && BAN_REASON="automatique : aucune justification fournie"

    verrou_pare_feu
    removed=0; leves=(); echecs=0
    if (( manuel_present )); then
        if ufw_ban_present "$UNBAN_IP"; then
            run ufw delete deny from "$UNBAN_IP" >/dev/null 2>&1 && { echo "${C_GREEN}Règle ufw retirée pour $UNBAN_IP.${C_RESET}"; removed=1; }
        fi
        for ipt in iptables ip6tables; do
            command -v "$ipt" >/dev/null 2>&1 || continue
            attempts=0
            while run "$ipt" -C INPUT -s "$UNBAN_IP" -j DROP 2>/dev/null; do
                if run "$ipt" -D INPUT -s "$UNBAN_IP" -j DROP 2>/dev/null; then
                    echo "${C_GREEN}Règle $ipt retirée pour $UNBAN_IP.${C_RESET}"
                    removed=1
                else
                    echo "${C_RED}Échec lors du retrait de la règle $ipt pour $UNBAN_IP.${C_RESET}" >&2
                    break
                fi
                attempts=$((attempts + 1))
                if (( attempts >= 20 )); then
                    echo "${C_YELLOW}Arrêt de sécurité après 20 tentatives (répétitions inattendues).${C_RESET}" >&2
                    break
                fi
            done
        done
        if [[ "$UNBAN_IP" != *:* ]] && nft_bans_lire | grep -qxF -- "$UNBAN_IP"; then removed=1; fi
        if (( removed )); then leves+=("pare-feu"); else
            echo "${C_RED}Une règle manuelle avait été détectée pour $UNBAN_IP mais son retrait a échoué — vérifiez manuellement.${C_RESET}" >&2
            echecs=$((echecs + 1))
        fi
        nft_bans_ecrire "$UNBAN_IP"
    fi
    for j in "${UNBAN_JAILS[@]}"; do
        if run fail2ban-client set "$j" unbanip "$UNBAN_IP" >/dev/null 2>&1; then
            echo "${C_GREEN}fail2ban : $UNBAN_IP levée du jail $j.${C_RESET}"; leves+=("fail2ban $j")
        else
            echo "${C_RED}fail2ban : échec de la levée de $UNBAN_IP dans le jail $j (fail2ban-client set $j unbanip $UNBAN_IP).${C_RESET}" >&2
            echecs=$((echecs + 1))
        fi
    done
    if (( ${#UNBAN_SETS[@]} > 0 )); then
        # Exception first: without it, the next synchronisation of the community list blocks the address again.
        if ! grep -qsxF -- "$UNBAN_IP" <(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$CROWDSEC_ALLOW_FILE" 2>/dev/null); then
            if printf '%s  # %s nginx-log-audit.sh --unban : %s\n' "$UNBAN_IP" "$(date '+%Y-%m-%d %H:%M')" "$BAN_REASON" >> "$CROWDSEC_ALLOW_FILE" 2>/dev/null; then
                echo "${C_GREEN}Liste CrowdSec : $UNBAN_IP ajoutée aux exceptions ($CROWDSEC_ALLOW_FILE) : jamais rebloquée par la synchronisation.${C_RESET}"
            else
                echo "${C_RED}Liste CrowdSec : impossible d'écrire $CROWDSEC_ALLOW_FILE — la prochaine synchronisation rebloquera $UNBAN_IP.${C_RESET}" >&2
                echecs=$((echecs + 1))
            fi
        fi
        for set_cs in "${UNBAN_SETS[@]}"; do
            if run ipset del "$set_cs" "$UNBAN_IP" >/dev/null 2>&1; then
                echo "${C_GREEN}Liste CrowdSec : $UNBAN_IP retirée de l'ipset $set_cs.${C_RESET}"; leves+=("CrowdSec $set_cs")
            else
                echo "${C_RED}Liste CrowdSec : échec du retrait de $UNBAN_IP de l'ipset $set_cs.${C_RESET}" >&2
                echecs=$((echecs + 1))
            fi
        done
    fi
    if (( ${#leves[@]} > 0 )); then
        # One line in the journal; the sources lifted come first in the justification (the manual-ban history and web-monitor.py read "leve").
        BAN_NOTE="levé : $(printf '%s, ' "${leves[@]}" | sed 's/, $//')" note_ban leve "$UNBAN_IP"
        echo "Justification enregistrée ($(date '+%Y-%m-%d %H:%M')) : $BAN_REASON"
        # Without saving again, the persistent backup would still contain the rule or the ipset entry removed: the address would be
        # banned again at the next reboot. (fail2ban chains are excluded from that backup.)
        if (( removed )) || (( ${#UNBAN_SETS[@]} > 0 )); then persist_firewall; fi
    fi
    if (( echecs > 0 )); then
        echo "${C_RED}$UNBAN_IP : $echecs levée(s) en échec — voir ci-dessus.${C_RESET}" >&2
        exit 1
    fi
    echo "${C_GREEN}$UNBAN_IP n'est plus bannie : $(printf '%s, ' "${leves[@]}" | sed 's/, $//').${C_RESET}"
    exit 0
fi

# --- --export-bans [FICHIER] : bannissements MANUELS en place, pour les importer sur un autre serveur ------------------
# Format: lines "IP<TAB>ban date<TAB>origin server", preceded by a comment header.
# Without file (or "-"): standard output, for a direct pipe between servers:
#   ssh autre-serveur nginx-log-audit.sh --export-bans | nginx-log-audit.sh --import-bans -
if [[ -n "$EXPORT_BANS" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --export-bans nécessite root (lecture des règles du pare-feu)." >&2
        exit 1
    fi
    mapfile -t EXP < <(list_manual_bans)
    {
        echo "# nginx-tools — bannissements manuels exportés de $(hostname) le $(date "+%Y-%m-%d %H:%M $(zone_locale 2>/dev/null || date +%Z)") (${#EXP[@]} IP)"
        echo "# Import : nginx-log-audit.sh --import-bans FICHIER   (IP<TAB>date du bannissement<TAB>serveur d'origine)"
        for ip in "${EXP[@]}"; do
            quand=$(awk -F'\t' -v ip="$ip" '$3 == ip && $2 == "banni" { d = $1 } END { print d }' "$BAN_LOG" 2>/dev/null) || quand=""
            printf '%s\t%s\t%s\n' "$ip" "${quand:-inconnue}" "$(hostname)"
        done
    } > "$( [[ "$EXPORT_BANS" == "-" ]] && echo /dev/stdout || echo "$EXPORT_BANS")"
    [[ "$EXPORT_BANS" != "-" ]] && echo "${#EXP[@]} bannissements manuels exportés dans $EXPORT_BANS" >&2
    exit 0
fi

# --- --import-bans FICHIER|- : bannit sur CE serveur les IP d'un export --------------------------------------------------
# Apercu classe AVANT toute action (a bannir, deja bannies, protegees ici, invalides), puis UNE confirmation (--yes pour
# un usage scripte). Jamais importees : les IP protegees sur CE serveur (ses adresses, reseaux prives, equipe, liste
# local nginx white list) - they may differ from those of the origin server.
if [[ -n "$IMPORT_BANS" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --import-bans nécessite root (pare-feu)." >&2
        exit 1
    fi
    if [[ "$IMPORT_BANS" != "-" && ! -r "$IMPORT_BANS" ]]; then
        echo "ERREUR: fichier d'import illisible : $IMPORT_BANS" >&2
        exit 1
    fi
    if [[ "$IMPORT_BANS" == "-" ]]; then
        CONTENU=$(cat)
        # La confirmation se lit au clavier : l'entree standard (le tube) est epuisee. Ouverture testee d'abord dans un
        # sub-shell: without a control terminal (cron, ssh without -t), an "exec < /dev/tty" that fails ENDS the script.
        if [[ "$ASSUME_YES" != "1" ]] && (exec < /dev/tty) 2>/dev/null; then exec < /dev/tty; fi
    else
        CONTENU=$(cat "$IMPORT_BANS")
    fi
    mapfile -t DEJA < <(list_manual_bans)
    A_BANNIR=(); n_deja=0; n_prot=0; n_inval=0; ORIGINE=""
    echo "=============================================================="
    echo " IMPORT DE BANNISSEMENTS${IMPORT_BANS:+ ($([[ "$IMPORT_BANS" == "-" ]] && echo "entrée standard" || echo "$IMPORT_BANS"))}"
    echo "=============================================================="
    while IFS=$'\t' read -r ip quand origine _; do
        ip="${ip%%[[:space:]]*}"
        [[ -z "$ip" || "$ip" == \#* ]] && continue
        [[ -n "${origine:-}" && -z "$ORIGINE" ]] && ORIGINE="$origine"
        if ! [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$ip" =~ ^[0-9a-fA-F:]+:[0-9a-fA-F:]*$ ]]; then
            echo "  ${C_YELLOW}[invalide]${C_RESET} $ip"; n_inval=$((n_inval + 1)); continue
        fi
        if prot=$(protected_ip_reason "$ip"); then
            echo "  ${C_GREEN}[protégée ici]${C_RESET} $ip — $(printf '%s\n' "$prot" | head -1) : jamais importée"; n_prot=$((n_prot + 1)); continue
        fi
        if printf '%s\n' "${DEJA[@]}" | grep_q -xF "$ip"; then
            n_deja=$((n_deja + 1)); continue
        fi
        case " ${A_BANNIR[*]} " in *" $ip "*) continue ;; esac            # doublon dans le fichier
        A_BANNIR+=("$ip")
        echo "  ${C_MAL}[à bannir]${C_RESET} $ip  (banni ${quand:-date inconnue}${origine:+ sur $origine})"
    done <<< "$CONTENU"
    echo
    echo "  ${#A_BANNIR[@]} à bannir, $n_deja déjà bannies ici, $n_prot protégées ici (ignorées), $n_inval invalides."
    if (( ${#A_BANNIR[@]} == 0 )); then
        echo "  Rien à faire."
        exit 0
    fi
    if [[ "$ASSUME_YES" != "1" ]]; then
        echo
        if ! demander_oui "Bannir ces ${#A_BANNIR[@]} IP au pare-feu de $(hostname) (réversible par --unban) ? [o/N] "; then
            echo "Annulé."; exit 0
        fi
    fi
    n_ok=0
    for ip in "${A_BANNIR[@]}"; do
        if BAN_NOTE="importé${ORIGINE:+ de $ORIGINE}" bash "$SELF_PATH" --ban "$ip" --yes >/dev/null 2>&1; then
            n_ok=$((n_ok + 1))
        else
            echo "  ${C_RED}ÉCHEC du bannissement de $ip${C_RESET} (relancer : nginx-log-audit.sh --ban $ip)"
        fi
    done
    echo "  ${C_GREEN}$n_ok IP bannies sur $(hostname).${C_RESET}"
    exit 0
fi


# --- Light check of the initial setup (directories, firewall) if nginx-hardening.sh is present next to it ---
# Silent if all is in order, so as not to clutter a normal report - displays something only if
# a step is missing. If nginx-hardening.sh is not deployed next to this script, ignored without error.
# 2.95: run ONCE per report. Skipped for --investigate / --evidence (one address: about 20 s of nginx-hardening.sh --check for nothing),
# in the copies of this script that it launches itself (one --investigate per repeat offender: 3 offenders = 3 more --check runs every hour)
# and when the caller already ran it (web-monitor.py: app-health-check.py runs nginx-hardening.sh --check in the same pass).
# 2.176: never for --repair-bans. Step 9d of nginx-hardening.sh --check runs --repair-bans: each one started the other, without end
# (1450 processes on 2026-12-19).
SETUP_SCRIPT="$SCRIPT_DIR/nginx-hardening.sh"
if [[ -x "$SETUP_SCRIPT" && -z "$INVESTIGATE_IP" && -z "$EVIDENCE_IP" && -z "$BOT_EXEMPT_IP" && "$DO_VERIFY_BOTS" != "1" && "$DO_REPAIR_BANS" != "1" && "${NGINX_LOG_AUDIT_SKIP_SETUP_CHECK:-0}" != "1" ]]; then
    SETUP_CHECK_OUT=$(env -u NGINX_TOOLS_I18N "$SETUP_SCRIPT" --check --lang "${NGINX_TOOLS_I18N_LANGUE:-fr}" 2>/dev/null) || true
    if printf '%s\n' "$SETUP_CHECK_OUT" | grep_q '\[FAIL\]'; then
        echo
        echo "${C_YELLOW}ATTENTION : le setup initial semble incomplet — étapes en échec :${C_RESET}"
        printf '%s\n' "$SETUP_CHECK_OUT" | grep '\[FAIL\]'
        echo "${C_YELLOW}Voir : nginx-hardening.sh --check (ou --update pour corriger).${C_RESET}"
        echo
    fi
fi
export NGINX_LOG_AUDIT_SKIP_SETUP_CHECK=1      # 2.95: the copies launched below (--investigate of each repeat offender...) do not run it again

# --- Application derriere nginx : profil apps/<nom>.conf, detecte ou force (--app=NOM, ou variable APP_PROFILE) ------
APPS_DIR="$SCRIPT_DIR/apps"
if [[ -r "$APPS_DIR/_profile.sh" ]]; then
    # shellcheck source=/dev/null  # bibliotheque apps/_profile.sh, livree a cote du programme
    . "$APPS_DIR/_profile.sh"
    charger_profil_app "$APPS_DIR" "$APP_FORCE" || exit 1
else
    APP_NAME="odoo"; APP_LABEL="Odoo"; ACCESS_LOGS="*-access.log"; ERROR_LOGS="*-error.log"
    CATCHALL_LOG="odoo-catchall-444.log"; APP_DETECTION="par défaut (dossier apps/ absent à côté du programme)"
fi
PROFIL_CATCHALL="$CATCHALL_LOG"          # nom de fichier du profil (le chemin complet est calcule plus bas)
log "Application : $APP_LABEL ($APP_DETECTION)"

# --- Auto-detection of the environment (Odoo: prod/dev according to the logs present) if not specified as argument ---
if [[ "$APP_NAME" != "odoo" ]]; then
    ENV="$APP_NAME"
elif [[ -z "$ENV" ]]; then
    # 2.110: a journal that exists but that this user cannot read is named as such (it was reported as "not found", which
    # sent the operator looking for the prod file on a dev server).
    TROUVES=()
    ILLISIBLES=()
    for env_candidat in prod dev lab; do
        journal_candidat="/var/log/nginx/rencontres_linux_quebec_${env_candidat}-access.log"
        if [[ -r "$journal_candidat" ]]; then
            TROUVES+=("$env_candidat")
        elif [[ -e "$journal_candidat" ]]; then
            ILLISIBLES+=("$journal_candidat")
        fi
    done
    if (( ${#TROUVES[@]} == 1 )); then
        ENV="${TROUVES[0]}"
    elif (( ${#TROUVES[@]} > 1 )); then
        echo "ERREUR: plusieurs jeux de logs (${TROUVES[*]}) sont présents sur ce serveur — précisez explicitement" >&2
        echo "        '$0 ${TROUVES[0]}' ou '$0 ${TROUVES[1]}', l'auto-détection ne peut pas choisir pour vous." >&2
        exit 1
    elif (( ${#ILLISIBLES[@]} > 0 )); then
        echo "ERREUR: journal présent mais illisible pour l'utilisateur $(id -un) : ${ILLISIBLES[*]}" >&2
        echo "        lancer avec sudo ou corriger les droits de lecture." >&2
        exit 1
    else
        echo "ERREUR: aucun fichier /var/log/nginx/rencontres_linux_quebec_{prod,dev,lab}-access.log trouvé." >&2
        exit 1
    fi
    log "Environnement auto-detecte : $ENV (fichier trouvé dans /var/log/nginx/)"
fi

if [[ "$APP_NAME" == "odoo" ]]; then
    ACCESS_LOG="/var/log/nginx/rencontres_linux_quebec_${ENV}-access.log"
    ERROR_LOG="/var/log/nginx/rencontres_linux_quebec_${ENV}-error.log"
else
    # Autres applications : journaux du profil (premier motif ; ex. BBB : bigbluebutton.access.log, error.log).
    ACCESS_LOG="/var/log/nginx/${ACCESS_LOGS%% *}"
    ERROR_LOG="/var/log/nginx/${ERROR_LOGS%% *}"
fi
# Capteur catch-all : seulement si le profil en declare un (configuration nginx-odoo) ; vide sinon (ex. BBB).
if [[ -n "$PROFIL_CATCHALL" ]]; then CATCHALL_LOG="/var/log/nginx/$PROFIL_CATCHALL"; else CATCHALL_LOG=""; fi
STATE_DIR="${NGINX_LOG_AUDIT_STATE_DIR:-$HOME/.local/state/nginx-log-audit}"
mkdir -p "$STATE_DIR"
# purger_temporaires_orphelins (2.179): the temporary files of the section [9] (.fail2ban_file_N.PID, .fail2ban_JAIL_merged.PID, older
# .fail2ban_part.PID) and [10] (.suspects.PID) are removed by the EXIT trap only. A run killed by SIGKILL (time limit of a service, oom) left
# them: 696 MB on PROD on 2026-12-19, copied into every collection. Removed here when their process is gone, or after 24 hours.
purger_temporaires_orphelins() {
    local f pid n=0 octets=0 taille
    for f in "$STATE_DIR"/.fail2ban_* "$STATE_DIR"/.suspects.*; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        pid="${f##*.}"
        if [[ ! "$pid" =~ ^[0-9]+$ ]] || (( pid == $$ )); then continue; fi    # only the files named by a process number (2.180: SC2015)
        if kill -0 "$pid" 2>/dev/null && [[ -z "$(find "$f" -maxdepth 0 -mmin +1440 2>/dev/null)" ]]; then
            continue                                       # a run in progress
        fi
        taille=$(stat -c %s "$f" 2>/dev/null) || taille=0
        if rm -f "$f" 2>/dev/null; then
            n=$((n + 1)); octets=$((octets + taille))
        fi
    done
    if (( n > 0 )); then
        echo "Fichiers temporaires d'une exécution interrompue supprimés : $n ($((octets / 1048576)) Mo)"
    fi
    return 0
}
purger_temporaires_orphelins

# 2.106: a profile pattern with a wildcard (YunoHost: one log per domain, "*-access.log", "*-error.log") was taken as a file
# name ("ERREUR: impossible de lire /var/log/nginx/*-access.log"). The matching active logs are now read: ACCESS_LOG and
# ERROR_LOG become a snapshot of them in STATE_DIR (access sorted by time), the new lines are tracked per file, and the
# rotations (--history-all, investigations) are read through the pattern (ACCESS_GLOB, ERROR_GLOB).
ACCESS_GLOB=""; ERROR_GLOB=""
MULTI_ACCESS=(); MULTI_ERROR=()
# journaux_combines OUT FILE...: the access lines of FILE... sorted by their nginx time ([dd/Mon/yyyy:HH:MM:SS]), stable.
journaux_combines() {
    local out="$1"; shift
    awk 'BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " "); for (i = 1; i <= 12; i++) mo[m[i]] = sprintf("%02d", i) }
        { k = "00000000000000"
          if (match($0, /\[[0-9][0-9]\/[A-Za-z][A-Za-z][A-Za-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) {
              s = substr($0, RSTART + 1, 20)
              k = substr(s, 8, 4) mo[substr(s, 4, 3)] substr(s, 1, 2) substr(s, 13, 2) substr(s, 16, 2) substr(s, 19, 2) }
          print k "\t" $0 }' "$@" 2>/dev/null | sort -s -t "$(printf '\t')" -k1,1 | cut -f2- > "$out"
}
if [[ "$APP_NAME" != "odoo" && "$ACCESS_LOG" == *[*?]* ]]; then
    ACCESS_GLOB="$ACCESS_LOG"
    shopt -s nullglob
    # shellcheck disable=SC2206  # the pattern of the profile must be expanded
    MULTI_ACCESS=($ACCESS_GLOB)
    shopt -u nullglob
    if (( ${#MULTI_ACCESS[@]} == 0 )); then
        echo "ERREUR: aucun journal ne correspond à $ACCESS_GLOB" >&2
        exit 1
    fi
    ACCESS_LOG="$STATE_DIR/${ENV}-access.combined"
    journaux_combines "$ACCESS_LOG" "${MULTI_ACCESS[@]}"
    log "Journaux d'accès lus (${#MULTI_ACCESS[@]}) : ${MULTI_ACCESS[*]}"
fi
if [[ "$APP_NAME" != "odoo" && "$ERROR_LOG" == *[*?]* ]]; then
    ERROR_GLOB="$ERROR_LOG"
    shopt -s nullglob
    # shellcheck disable=SC2206  # the pattern of the profile must be expanded
    MULTI_ERROR=($ERROR_GLOB)
    shopt -u nullglob
    ERROR_LOG="$STATE_DIR/${ENV}-error.combined"
    if (( ${#MULTI_ERROR[@]} > 0 )); then cat "${MULTI_ERROR[@]}" > "$ERROR_LOG" 2>/dev/null || : > "$ERROR_LOG"; else : > "$ERROR_LOG"; fi
fi

if [[ ! -r "$ACCESS_LOG" ]]; then
    echo "ERREUR: impossible de lire $ACCESS_LOG" >&2
    exit 1
fi
# 2.111: the files read are always named (on stderr, so that the report on stdout is unchanged): with a profile pattern (YunoHost:
# one log per domain), each file matched by the pattern, otherwise the one log of the environment.
if [[ -n "$ACCESS_GLOB" ]]; then
    echo "Journaux d'accès lus :" >&2
    printf '  - %s\n' "${MULTI_ACCESS[@]}" >&2
else
    echo "Journal d'accès lu : $ACCESS_LOG" | entete_aligner >&2
fi
if [[ -n "$ERROR_GLOB" ]]; then
    echo "Journaux d'erreur lus :" >&2
    if (( ${#MULTI_ERROR[@]} > 0 )); then printf '  - %s\n' "${MULTI_ERROR[@]}" >&2; else echo "  (aucun ne correspond à $ERROR_GLOB)" >&2; fi
else
    echo "Journal d'erreur lu : $ERROR_LOG" | entete_aligner >&2
fi

# --- --history-all : remplace les 3 logs (access/error/catchall) par la fusion de TOUTES leurs rotations connues
# (active + .N + .N.gz, decompressed on the fly) - the rest of the script then processes this merge exactly like
# le fichier actif normal, sans distinction. Force le comportement "fichier complet" (comme --history-active) : la position
# incrementale normale n'a pas de sens contre un fichier temporaire regenere a chaque appel.
# --ban-sqli (2.53) : adresses ayant envoyé une injection SQL (UNION SELECT, EXTRACTVALUE, ORDER BY n, etc.) dans le journal
# d'accès. Chaque adresse passe par --ban (mêmes protections : adresses de l'équipe, serveur, journal des bannissements).
# Signature volontairement précise : un tri légitime (order=website_sequence asc) ne doit jamais correspondre.
# ip_deja_bannie IP : affiche où l'adresse est déjà bannie (pare-feu iptables, ufw, jails fail2ban) et retourne 0 ; sinon retourne 1.
ip_deja_bannie() {
    local ip="$1" ou=() j
    if [[ "$ip" != *:* ]] && command -v iptables >/dev/null 2>&1 && run iptables -C INPUT -s "$ip" -j DROP 2>/dev/null; then ou+=("pare-feu iptables"); fi
    if ufw_ban_present "$ip"; then ou+=("pare-feu ufw"); fi
    if command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1; then
        for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
            if run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | grep_q -xF -- "$ip"; then ou+=("fail2ban $j"); fi
        done
    fi
    (( ${#ou[@]} == 0 )) && return 1
    local IFS=', '
    echo "${ou[*]}"
    return 0
}

# --- --ban-sqli (2.60) : contexte par adresse, pour ne pas bannir un internaute qui travaille normalement dans Odoo ---
# pays_nom CODE (2.209): "RU (Russie)", full name from apps/_countries.py in the language of the program; the code alone when the module or
# python3 is missing or the code is unknown. Investigations run in batch are written in French, then translated: they keep the language asked for.
export NGINX_LOG_AUDIT_COUNTRY_LANG="${NGINX_LOG_AUDIT_COUNTRY_LANG:-${NGINX_TOOLS_I18N_LANGUE:-fr}}"
pays_nom() {
    local nom=""
    if [[ "$1" =~ ^[A-Za-z][A-Za-z]$ && -r "$APPS_DIR/_countries.py" ]]; then
        nom=$(python3 -c 'import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); import _countries; print(_countries.label(sys.argv[2], sys.argv[3]))' \
              "$APPS_DIR" "$1" "$NGINX_LOG_AUDIT_COUNTRY_LANG" 2>/dev/null) || nom=""
    fi
    echo "${nom:-$1}"
}
# proprietaire_ip IP : titulaire du bloc d'adresses et pays (RDAP via apps/_reseau.py) : souvent le fournisseur d'accès, pas toujours.
proprietaire_ip() {
    local ip="$1" ligne="" org="" net="" pays="" t
    if [[ ! -r "$APPS_DIR/_reseau.py" ]] || ! command -v python3 >/dev/null 2>&1; then
        echo "inconnu (python3 ou _reseau.py absent)"
        return 0
    fi
    ligne=$(run timeout --foreground 20 python3 "$APPS_DIR/_reseau.py" --raw "$ip" 2>/dev/null) || ligne=""
    if [[ -z "$ligne" ]]; then
        echo "inconnu (RDAP injoignable)"
        return 0
    fi
    IFS=$'\037' read -r org net _ pays _ _ _ <<< "$ligne" || true
    t="${org:-${net:-inconnu}}"
    if [[ -n "$pays" ]]; then t="$t, pays $(pays_nom "$pays")"; fi
    echo "$t"
}
# sqli_contexte IPS CONTEXTE BRUT FICHIER... : une ligne par adresse dans CONTEXTE, champs séparés par 0x1F :
# adresse, nom inverse, propriétaire (pays), comptes Odoo connectés (journal systemd), actions panier / commande / paiement
# sur le site, URL les plus demandées, et 1 si l'adresse a une activité Odoo normale (connexion ou commande) : jamais bannie en lot.
sqli_contexte() {
    local ips="$1" ctx="$2" brut="$3" ip ptr own logins ligne_t ncmd pc dc cmds urls normal
    shift 3
    # Un seul passage dans les journaux, pour les adresses retenues seulement.
    lire_chrono "$@" 2>/dev/null | awk -v liste="$ips" '
        BEGIN {
            FS = "\""
            while ((getline l < liste) > 0) voulue[l] = 1
        }
        {
            ip = $1; sub(/ .*/, "", ip)
            if (!(ip in voulue)) next
            split($2, r, " "); met = r[1]; u = r[2]; sub(/\?.*/, "", u)
            split($3, b, " "); st = b[1]
            d = ""; if (match($0, /\[[^]]*\]/)) d = substr($0, RSTART + 1, RLENGTH - 2)
            if (st ~ /^[23]/ && ((met == "POST" && u ~ /\/(shop\/(cart|checkout|address|payment|confirm)|payment\/)/) || u ~ /\/shop\/confirmation/)) {
                nc[ip]++
                if (!(ip in pc)) pc[ip] = d
                dc[ip] = d
            }
            k = ip SUBSEP u
            nu[k]++
            if (index(cod[k], st) == 0) cod[k] = cod[k] (cod[k] == "" ? "" : ",") st
            if (!(k in vu)) { vu[k] = 1; ordre[++n] = k }
        }
        END {
            for (ip in voulue) printf "T\037%s\037%d\037%s\037%s\n", ip, nc[ip] + 0, pc[ip], dc[ip]
            for (i = 1; i <= n; i++) { k = ordre[i]; split(k, p, SUBSEP); printf "U\037%s\037%d\037%s\037%s\n", p[1], nu[k], cod[k], p[2] }
        }' > "$brut" || true
    : > "$ctx"
    while IFS= read -r ip; do
        looks_like_ip "$ip" || continue
        if (( NO_LOOKUP )); then
            ptr="non vérifié (--no-lookup)"; own="non vérifié (--no-lookup)"
        else
            progres "Contexte de $ip : DNS inverse, propriétaire du bloc d'adresses (RDAP)"
            ptr=$(dns_inverse "$ip") || ptr="erreur"
            own=$(proprietaire_ip "$ip") || own="erreur"
        fi
        logins=$(logins_odoo "$ip" | paste -sd';' - | sed 's/;/ ; /g') || logins=""
        ligne_t=$(awk -F'\037' -v ip="$ip" '$1 == "T" && $2 == ip' "$brut") || ligne_t=""
        ncmd=""; pc=""; dc=""
        IFS=$'\037' read -r _ _ ncmd pc dc <<< "$ligne_t" || true
        ncmd=${ncmd:-0}
        cmds=""
        if (( ncmd > 0 )); then cmds="$ncmd requêtes, première : $pc, dernière : $dc"; fi
        urls=$(awk -F'\037' -v ip="$ip" '$1 == "U" && $2 == ip { print $3 "\037" $5 "\037" $4 }' "$brut" \
            | sort -t$'\037' -k1,1nr | awk -F'\037' 'NR <= 5 { s = s (s == "" ? "" : " ; ") $1 "× " $2 " (" $3 ")" } END { print s }') || urls=""
        normal=0
        if [[ -n "$logins" ]] || (( ncmd > 0 )); then normal=1; fi
        printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\n' "$ip" "$ptr" "$own" "$logins" "$cmds" "$urls" "$normal" >> "$ctx"
    done < "$ips"
}
# champ_ctx IP N : le champ N (2 = nom inverse ... 7 = activité normale) de la ligne de l'adresse IP dans CONTEXTE.
champ_ctx() {
    awk -F'\037' -v ip="$1" -v n="$2" '$1 == ip { print $n; exit }' "$sqli_ctx" 2>/dev/null || true
}

# --- --scan-http429 (2.154): one pass over ALL the access logs (rotations and .gz), merged in RAM under /dev/shm; the addresses with many
# 429 or many combinations of filters are then investigated in full (--investigate, --no-prompt). Never bans, never asks a question.
if [[ "$DO_SCAN_HTTP429" == "1" ]]; then
    scan_dir=""
    free_shm=$(df -B1 --output=avail /dev/shm 2>/dev/null | tail -1 | tr -d ' ')
    if [[ -d /dev/shm && "$free_shm" =~ ^[0-9]+$ ]] && (( free_shm > 536870912 )); then
        scan_dir=$(mktemp -d /dev/shm/nginx-log-audit-scan.XXXXXX)
    else
        echo "Avertissement : moins de 512 Mo libres dans /dev/shm, fichiers temporaires sur le disque." >&2
        scan_dir=$(mktemp -d)
    fi
    scan_merged="$scan_dir/access.merged"
    scan_cands="$scan_dir/candidates.tsv"
    echo "=============================================================="
    echo " SCAN HTTP 429 : tous les journaux d'accès (rotations et .gz compris)"
    echo "=============================================================="
    merge_all_rotations "${ACCESS_GLOB:-$ACCESS_LOG}" "$scan_merged"
    awk -F'"' -v seuil_429="$SCAN_HTTP429_MIN" -v seuil_facette="$FACET_SWEEP_N" '
        NF < 3 { next }
        {
            split($1, a, " "); ip = a[1]
            split($2, r, " "); split($3, s, " ")
            tot[ip]++
            if (s[1] == "429") n429[ip]++
            if (r[1] == "GET" && (r[2] ~ /\/blog\/tag\/[^\/?]+(,|%2[Cc])/ || r[2] ~ /[?&]tags=(\[|%5[Bb])[^&]*(,|%2[Cc])/)) nfacet[ip]++
        }
        END {
            for (ip in tot)
                if (n429[ip] + 0 >= seuil_429 || nfacet[ip] + 0 >= seuil_facette)
                    printf "%d\t%s\t%d\t%d\t%d\n", n429[ip] + nfacet[ip], ip, tot[ip], n429[ip] + 0, nfacet[ip] + 0
        }' "$scan_merged" | sort -t "$(printf '\t')" -k1,1nr > "$scan_cands"
    n_cands=$(wc -l < "$scan_cands" | tr -d ' ')
    echo
    echo "Adresses au-dessus des seuils : $n_cands (429 : $SCAN_HTTP429_MIN ; combinaisons de filtres : $FACET_SWEEP_N ; enquête : $SCAN_HTTP429_MAX au plus)"
    printf '  %-40s %12s %8s %14s  %s\n' "IP" "requêtes" "429" "combinaisons" "statut"
    cands=()
    while IFS=$'\t' read -r _score ip tot n429 nfac; do
        [[ -n "$ip" ]] || continue
        if (( ${#cands[@]} >= SCAN_HTTP429_MAX )); then
            printf '  %-40s %12s %8s %14s  %s\n' "$ip" "$tot" "$n429" "$nfac" "au-delà du plafond ($SCAN_HTTP429_MAX)"
            continue
        fi
        prot=$(protected_ip_reason "$ip" 2>/dev/null | head -1) || true
        if [[ -n "$prot" ]]; then
            printf '  %-40s %12s %8s %14s  %s\n' "$ip" "$tot" "$n429" "$nfac" "protégée : $prot"
        else
            cands+=("$ip")
            printf '  %-40s %12s %8s %14s  %s\n' "$ip" "$tot" "$n429" "$nfac" "enquêtée"
        fi
    done < "$scan_cands"
    if (( ${#cands[@]} == 0 )); then
        rm -rf "$scan_dir"
        echo
        echo "Aucune adresse à enquêter."
        exit 0
    fi
    echo
    # 2.155: each candidate is investigated in turn (--investigate, --no-prompt: the investigation itself never asks or bans); the verdict
    # of each is read from its output (ANSI colours removed); then the BANNIR verdicts are offered one by one, each with the --ban confirmation.
    verdicts="$scan_dir/verdicts.tsv"
    : > "$verdicts"
    n_inv=${#cands[@]}; i_inv=0
    for ip in "${cands[@]}"; do
        i_inv=$((i_inv + 1))
        echo
        echo "Enquête $i_inv/$n_inv : $ip (--investigate, sans question ni bannissement)"
        inv_args=(--investigate "$ip" --no-prompt)
        [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && inv_args=("$ENV" "${inv_args[@]}")
        [[ -n "$APP_FORCE" ]] && inv_args+=(--app "$APP_FORCE")
        [[ "$VERBOSE" == "1" ]] && inv_args+=(--verbose)
        bash "$SELF_PATH" "${inv_args[@]}" 2>&1 | tee "$scan_dir/$ip.txt" > /dev/null || true
        verdict=$(sed 's/\x1b\[[0-9;]*m//g' "$scan_dir/$ip.txt" | sed -n 's/^  Verdict : //p' | head -1)
        printf '%s\t%s\n' "$ip" "${verdict:-(enquête incomplète)}" >> "$verdicts"
    done
    echo
    echo "=============================================================="
    echo " SYNTHÈSE DES $n_inv ADRESSES ENQUÊTÉES (scan --scan-http429)"
    echo "=============================================================="
    printf '  %-40s %s\n' "IP" "Verdict"
    while IFS=$'\t' read -r ip verdict; do printf '  %-40s %s\n' "$ip" "$verdict"; done < "$verdicts"
    ban_list=$(awk -F'\t' '$2 == "BANNIR" { print $1 }' "$verdicts")
    if [[ -z "$ban_list" ]]; then
        rm -rf "$scan_dir"
        echo
        echo "Aucun bannissement recommandé."
        exit 0
    fi
    echo
    if [[ -t 0 && "$NO_PROMPT" != "1" ]]; then
        # one address at a time: --ban checks the white list and the gate again, and asks its own [o/N] question
        n_ban=$(printf '%s\n' "$ban_list" | grep -c . || true); i_ban=0
        while IFS= read -r ban_ip <&3; do
            i_ban=$((i_ban + 1))
            echo "Bannissement $i_ban/$n_ban : nginx-log-audit.sh --ban $ban_ip (demande de confirmation ci-dessous)"
            # 2.156: the justification is the investigation's verdict reasons (kept in the candidate's output), not a fixed text
            why_ban=$(proposition_depuis_enquete "$(cat "$scan_dir/$ban_ip.txt" 2>/dev/null || true)")
            ban_args=(--ban "$ban_ip" --reason "${why_ban:-scan --scan-http429}")
            [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && ban_args=("$ENV" "${ban_args[@]}")
            bash "$SELF_PATH" "${ban_args[@]}" || true
            echo
        done 3<<< "$ban_list"
    else
        echo "Commandes à lancer, une par une (chacune vérifie de nouveau et demande confirmation) :"
        while IFS= read -r ban_ip; do printf '  nginx-log-audit.sh --ban %s\n' "$ban_ip"; done <<< "$ban_list"
    fi
    rm -rf "$scan_dir"
    exit 0
fi
# --- --scan-coordination (2.168): one pass over ALL the access logs (rotations and .gz). An attacker that spreads its work over several
# addresses sends few requests from each one, so no address reaches a threshold alone. The requests of a script tool (a HTTP library,
# not a browser) are grouped by User-Agent and by time window (COORDINATION_WINDOW seconds, fixed buckets); a group is reported when at
# least COORDINATION_IPS addresses that are not protected sent it. Reports only: never bans, never asks a question, never changes a score.
if [[ "$DO_SCAN_COORDINATION" == "1" ]]; then
    coord_dir=$(mktemp -d "${TMPDIR:-/tmp}/scan-coordination.XXXXXX") || { echo "ERREUR: dossier temporaire impossible." >&2; exit 1; }
    echo "=============================================================="
    echo " SCAN DE COORDINATION : tous les journaux d'accès (rotations et .gz compris)"
    echo "=============================================================="
    merge_all_rotations "${ACCESS_GLOB:-$ACCESS_LOG}" "$coord_dir/access.merged"
    awk -F'"' -v ips="$COORDINATION_IPS" -v win="$COORDINATION_WINDOW" '
        BEGIN {
            split("0 31 59 90 120 151 181 212 243 273 304 334", cum, " ")   # days before each month (leap years ignored: same offset for all)
            split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mo, " ")
            for (i = 1; i <= 12; i++) mois[mo[i]] = i
        }
        NF < 6 { next }
        {
            l = tolower($6)
            if (l !~ /^(curl|wget|python-requests|python-httpx|python-urllib|go-http-client|aiohttp|scrapy|okhttp|libwww-perl|node-fetch|axios|java\/|php\/|ruby|httpclient|apache-httpclient)/ && l !~ /(^| )python\/[0-9]/) next
            if (!match($1, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) next
            s = substr($1, RSTART + 1, RLENGTH - 1)          # 17/Dec/2026:02:46:20
            m = mois[substr(s, 4, 3)]
            if (m == "") next
            split($1, a, " "); ip = a[1]
            split($2, r, " ")
            jour = (substr(s, 8, 4) - 2000) * 366 + cum[m] + substr(s, 1, 2) + 0
            t = jour * 86400 + substr(s, 13, 2) * 3600 + substr(s, 16, 2) * 60 + substr(s, 19, 2)
            cle = $6 SUBSEP int(t / win)
            nreq[cle]++
            if (!((cle SUBSEP ip) in vip)) { vip[cle SUBSEP ip] = 1; nip[cle]++; ips_cle[cle] = ips_cle[cle] (ips_cle[cle] == "" ? "" : ",") ip }
            if (!((cle SUBSEP r[2]) in vpath)) { vpath[cle SUBSEP r[2]] = 1; npath[cle]++; if (npath[cle] <= 3) ech[cle] = ech[cle] (ech[cle] == "" ? "" : " ; ") r[2] }
            if (!(cle in tmin) || t < tmin[cle]) { tmin[cle] = t; heure[cle] = s }
            if (!(cle in tmax) || t > tmax[cle]) tmax[cle] = t
        }
        END {
            for (cle in nreq) {
                if (nip[cle] < ips) continue
                split(cle, p, SUBSEP)
                printf "%d\t%d\t%d\t%s\t%d\t%s\t%s\t%s\n", nip[cle], nreq[cle], npath[cle], heure[cle], tmax[cle] - tmin[cle], p[1], ips_cle[cle], ech[cle]
            }
        }' "$coord_dir/access.merged" | sort -t "$(printf '\t')" -k2,2nr > "$coord_dir/groupes.tsv" || true
    echo
    echo "Seuil : $COORDINATION_IPS adresses distinctes avec le même outil dans une fenêtre de $COORDINATION_WINDOW s (adresses protégées exclues)"
    n_groupes=0
    while IFS=$'\t' read -r n_ip n_req n_pages premiere duree ua liste exemples; do
        [[ -n "$liste" ]] || continue
        IFS=',' read -r -a candidates <<< "$liste"
        retenues=()
        for ip in "${candidates[@]}"; do
            prot=$(protected_ip_reason "$ip" 2>/dev/null | head -1) || true
            if [[ -z "$prot" ]]; then retenues+=("$ip"); fi
        done
        if (( ${#retenues[@]} < COORDINATION_IPS )); then continue; fi
        n_groupes=$((n_groupes + 1))
        echo
        echo "Groupe $n_groupes : ${#retenues[@]} adresses non protégées (sur $n_ip)"
        printf '  Outil (User-Agent) : %s\n' "$ua"
        printf '  Première requête : %s ; durée : %s s ; %s requêtes ; %s pages distinctes\n' "$premiere" "$duree" "$n_req" "$n_pages"
        printf '  Pages (exemples) : %s\n' "$exemples"
        printf '  Adresses : %s\n' "${retenues[*]}"
    done < "$coord_dir/groupes.tsv"
    echo
    if (( n_groupes == 0 )); then
        echo "Aucune coordination détectée."
    else
        echo "Verdict : $n_groupes groupe(s) de coordination probable. Aucun bannissement n'a été fait : enquêter chaque adresse avec --investigate ADRESSE, puis décider."
    fi
    rm -rf "$coord_dir"
    exit 0
fi
if [[ "$DO_BAN_SQLI" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --ban-sqli nécessite root (sudo)." >&2
        exit 1
    fi
    echo "=============================================================="
    echo " BANNISSEMENT DES SOURCES D'INJECTION SQL : $ACCESS_LOG (+ blocked-probes.log, access.log)"
    echo "=============================================================="
    echo "Recherche des requêtes d'injection SQL (lecture seule)..."
    sqli_dir=$(mktemp -d "${TMPDIR:-/tmp}/ban-sqli.XXXXXX") || { echo "ERREUR: dossier temporaire impossible." >&2; exit 1; }
    sqli_detail="$sqli_dir/detail.tsv"; sqli_sum="$sqli_dir/summary.txt"
    # Sources : le journal du site, puis les refus des règles nginx (blocked-probes.log) et access.log, lus par la jail nginx-sqli.
    sqli_files=("$ACCESS_LOG")
    for f in /var/log/nginx/blocked-probes.log /var/log/nginx/access.log; do
        [[ -r "$f" && "$f" != "$ACCESS_LOG" ]] && sqli_files+=("$f")
    done
    # Une ligne par requête d'injection : adresse, date, statut, source, agent, motif SQL trouvé, requête (tabulations).
    for f in "${sqli_files[@]}"; do
        grep -Ei -- "$SQLI_RE" "$f" 2>/dev/null | awk -F'"' -v src="$(basename "$f")" -v re="$SQLI_RE" '
            BEGIN { OFS = "\t" }
            {
                ip = $1; sub(/ .*/, "", ip)
                date = ""; if (match($0, /\[[^]]*\]/)) date = substr($0, RSTART + 1, RLENGTH - 2)
                split($3, b, " "); st = b[1]
                req = $2; ua = $6; tok = ""
                if (match(tolower(req), re)) tok = substr(req, RSTART, RLENGTH)
                print ip, date, st, src, ua, tok, req
            }' >> "$sqli_detail" || true
    done
    if [[ ! -s "$sqli_detail" ]]; then
        echo "${C_GREEN}Aucune injection SQL trouvée dans $ACCESS_LOG : rien à bannir.${C_RESET}"
        rm -rf "$sqli_dir"
        exit 0
    fi
    # Une ligne par adresse, la plus active en premier : compte, premiere et derniere date, statuts, sources, motifs, agents, exemple.
    # Séparateur 0x1F (et non tabulation : read traiterait les champs vides comme des espaces).
    awk -F'\t' '
        BEGIN { OFS = "\037" }
        function ajouter(tab, cle_ip, v,   cle) {
            cle = cle_ip SUBSEP v
            if (v == "" || (cle in vu)) return
            vu[cle] = 1
            if (cle_ip in tab) tab[cle_ip] = tab[cle_ip] ", " v
            else tab[cle_ip] = v
        }
        {
            ip = $1; n[ip]++
            if (!(ip in premiere)) { premiere[ip] = $2; exemple[ip] = substr($7, 1, 200) }
            derniere[ip] = $2
            ajouter(sts, ip, $3); ajouter(srcs, ip, $4); ajouter(toks, ip, $6); ajouter(uas, ip, substr($5, 1, 90))
        }
        END {
            for (ip in n) print n[ip], ip, premiere[ip], derniere[ip], sts[ip], srcs[ip], toks[ip], uas[ip], exemple[ip]
        }' "$sqli_detail" | sort -t$'\037' -k1,1nr > "$sqli_sum"
    # Contexte par adresse (2.60) : nom inverse, propriétaire (pays), comptes Odoo connectés, commandes, URL demandées.
    charger_logins
    awk -F'\037' '{ print $2 }' "$sqli_sum" > "$sqli_dir/ips.txt"
    sqli_ctx="$sqli_dir/contexte.txt"
    ctx_fichiers=()
    for f in "${sqli_files[@]}"; do
        for g in "$f"*; do [[ -r "$g" ]] && ctx_fichiers+=("$g"); done
    done
    if (( NO_LOOKUP )); then
        echo "Contexte : comptes Odoo et URL lus dans les journaux ; DNS et propriétaire NON vérifiés (--no-lookup)."
    else
        echo "Contexte : DNS inverse, propriétaire du bloc d'adresses (RDAP), comptes Odoo connectés, commandes, URL demandées."
    fi
    sqli_contexte "$sqli_dir/ips.txt" "$sqli_ctx" "$sqli_dir/brut.txt" "${ctx_fichiers[@]}"
    echo
    echo "Adresses ayant tenté une injection SQL : $(wc -l < "$sqli_sum") adresses, $(wc -l < "$sqli_detail") requêtes."
    echo
    # Rouge : la requête a reçu une réponse 2xx, donc elle a atteint Odoo (les refus nginx en 404 restent en magenta).
    RE_REUSSI='(^|, )2[0-9][0-9]($|,)'
    while IFS=$'\037' read -r nb ip premiere derniere sts srcs toks uas ex; do
        if ! looks_like_ip "$ip"; then
            printf '  %s   (ignorée : pas une adresse IP)\n' "$ip"
            continue
        fi
        # reussi=1 (et non « couleur == C_RED ») : hors terminal, les couleurs sont vides et la comparaison serait toujours vraie.
        couleur="$C_MAL"; reussi=0
        if [[ "$sts" =~ $RE_REUSSI ]]; then couleur="$C_RED"; reussi=1; fi
        printf '  %s%s%s   %s requêtes\n' "$couleur" "$ip" "$C_RESET" "$nb"
        if (( reussi )); then printf '      %s!! réponse 2xx : la requête a atteint Odoo%s\n' "$C_RED" "$C_RESET"; fi
        printf '      première : %s\t\tdernière : %s\n' "$premiere" "$derniere"
        printf '      statuts : %s%s%s   sources : %s\n' "$couleur" "$sts" "$C_RESET" "$srcs"
        printf '      motifs SQL : %s%s%s\n' "$C_BOLD" "$toks" "$C_RESET"
        printf '      agents : %s\n' "$uas"
        printf '      requête : %s\n' "$ex"
        printf '      DNS inverse : %s\n' "$(champ_ctx "$ip" 2)"
        printf '      propriétaire du bloc (≈ fournisseur Internet) : %s\n' "$(champ_ctx "$ip" 3)"
        logins=$(champ_ctx "$ip" 4)
        if [[ -n "$logins" ]]; then printf '      %scomptes Odoo connectés : %s%s\n' "$C_YELLOW" "$logins" "$C_RESET"
        else printf '      comptes Odoo connectés : aucun dans le journal Odoo (100 derniers jours)\n'; fi
        cmds=$(champ_ctx "$ip" 5)
        if [[ -n "$cmds" ]]; then printf '      %spanier, commande ou paiement : %s%s\n' "$C_YELLOW" "$cmds" "$C_RESET"
        else printf '      panier, commande ou paiement : aucun\n'; fi
        printf '      URL les plus demandées : %s\n' "$(champ_ctx "$ip" 6)"
        if [[ "$(champ_ctx "$ip" 7)" == "1" ]]; then
            printf '      %s!! activité Odoo normale : jamais bannie en lot (nginx-log-audit.sh --ban %s pour le faire à la main)%s\n' "$C_YELLOW" "$ip" "$C_RESET"
        fi
        if deja=$(ip_deja_bannie "$ip"); then printf '      %sdéjà bannie : %s%s\n' "$C_BOLD" "$deja" "$C_RESET"; fi
    done < "$sqli_sum"
    echo
    n_reussi=$(awk -F'\037' -v re="$RE_REUSSI" '$5 ~ re' "$sqli_sum" | wc -l)
    if (( n_reussi > 0 )); then
        echo "${C_RED}ATTENTION : $n_reussi adresses ont reçu une réponse 2xx : ces requêtes ont atteint Odoo (lignes en rouge).${C_RESET}"
        echo
    fi
    n_normal_pre=$(awk -F'\037' '$7 == "1"' "$sqli_ctx" | wc -l)
    if (( n_normal_pre > 0 )); then
        echo "${C_YELLOW}ATTENTION : $n_normal_pre adresses ont une activité Odoo normale (connexion ou commande) : elles ne seront PAS bannies en lot.${C_RESET}"
        echo
    fi
    # 2.69: no bulk question. Each address is verified and confirmed one by one, by --ban, in the terminal.
    if [[ "$ASSUME_YES" == "1" ]]; then
        echo "ERREUR: --ban-sqli n'accepte pas --yes : chaque adresse est vérifiée et confirmée une à une (--ban IP pour une seule)." >&2
        rm -rf "$sqli_dir"; exit 1
    fi
    if [[ ! -t 0 ]]; then
        echo "Aucune adresse bannie : --ban-sqli demande une confirmation par adresse, dans un terminal."
        rm -rf "$sqli_dir"; exit 0
    fi
    n_ok=0; n_ko=0; n_deja=0; n_normal=0
    while IFS=$'\037' read -r nb ip _; do
        looks_like_ip "$ip" || continue
        if deja=$(ip_deja_bannie "$ip"); then
            echo "${C_BOLD}[DÉJÀ]${C_RESET} $ip déjà bannie ($deja) : rien à faire"
            n_deja=$((n_deja+1))
            continue
        fi
        if [[ "$(champ_ctx "$ip" 7)" == "1" ]]; then
            echo "${C_YELLOW}[NORMAL]${C_RESET} $ip non banni : activité Odoo normale (connexion ou commande). Bannissement à la main seulement : nginx-log-audit.sh --ban $ip"
            n_normal=$((n_normal+1))
            continue
        fi
        why="injection SQL (--ban-sqli) : $nb requêtes dans $(basename "$ACCESS_LOG")"
        echo "${C_BOLD}-- $ip : vérification et question individuelle (--ban) --${C_RESET}"
        if bash "$SELF_PATH" --ban "$ip" --reason "$why" ${APP_FORCE:+--app "$APP_FORCE"} < /dev/tty; then
            n_ok=$((n_ok+1))
        else
            echo "${C_YELLOW}[NON BANNIE]${C_RESET} $ip : non banni (preuves insuffisantes, refus, ou réponse négative)."
            n_ko=$((n_ko+1))
        fi
    done < "$sqli_sum"
    rm -rf "$sqli_dir"
    echo
    echo "$n_ok adresses bannies maintenant, $n_deja déjà bannies (ignorées), $n_normal avec activité Odoo normale (non bannies), $n_ko non bannies. Levée : nginx-log-audit.sh --unban IP"
    exit 0
fi
ORIG_ACCESS_LOG="${ACCESS_GLOB:-$ACCESS_LOG}"          # 2.106: the pattern of the profile when there is one (rotations)
INIT_ALL_TMP_FILES=()
if [[ "$DO_INIT_ALL" == "1" ]]; then
    echo "--history-all : fusion de tous les fichiers de log disponibles (actifs + tournés + compressés) —"
    echo "peut prendre quelques secondes selon le volume d'historique présent sur ce serveur."
    echo

    MERGED_ACCESS="$STATE_DIR/.init-all-access.$$"
    mapfile -t ACCESS_FILES_USED < <(merge_all_rotations "$ORIG_ACCESS_LOG" "$MERGED_ACCESS")
    INIT_ALL_TMP_FILES+=("$MERGED_ACCESS")
    if [[ ${#ACCESS_FILES_USED[@]} -eq 0 ]]; then
        echo "ERREUR: aucun fichier access log trouvé pour $ENV (même pas le fichier actif attendu)." >&2
        exit 1
    fi
    echo "Access log — ${#ACCESS_FILES_USED[@]} fichiers fusionnés :"
    printf '  - %s\n' "${ACCESS_FILES_USED[@]}"
    ACCESS_LOG="$MERGED_ACCESS"

    if [[ -r "$ERROR_LOG" || -r "$ERROR_LOG.1" ]]; then
        MERGED_ERROR="$STATE_DIR/.init-all-error.$$"
        mapfile -t ERROR_FILES_USED < <(merge_all_rotations "${ERROR_GLOB:-$ERROR_LOG}" "$MERGED_ERROR")
        INIT_ALL_TMP_FILES+=("$MERGED_ERROR")
        if [[ ${#ERROR_FILES_USED[@]} -gt 0 ]]; then
            echo "Error log — ${#ERROR_FILES_USED[@]} fichiers fusionnés :"
            printf '  - %s\n' "${ERROR_FILES_USED[@]}"
            ERROR_LOG="$MERGED_ERROR"
        fi
    fi

    if [[ -r "$CATCHALL_LOG" || -r "$CATCHALL_LOG.1" ]]; then
        MERGED_CATCHALL="$STATE_DIR/.init-all-catchall.$$"
        mapfile -t CATCHALL_FILES_USED < <(merge_all_rotations "$CATCHALL_LOG" "$MERGED_CATCHALL")
        INIT_ALL_TMP_FILES+=("$MERGED_CATCHALL")
        if [[ ${#CATCHALL_FILES_USED[@]} -gt 0 ]]; then
            echo "Catch-all log — ${#CATCHALL_FILES_USED[@]} fichiers fusionnés :"
            printf '  - %s\n' "${CATCHALL_FILES_USED[@]}"
            CATCHALL_LOG="$MERGED_CATCHALL"
        fi
    fi
    echo

    trap 'rm -f "${INIT_ALL_TMP_FILES[@]}"' EXIT
    DO_INIT=1
fi

# --- Enquete sur les IP suspectes (section [10] et --investigate) -----------------------------------------------
# Rassemble automatiquement les preuves qu'on collectait a la main (rafale, outil de script, double identite, DNS
# inverse d'hebergeur, faux moteur de recherche, fichiers sensibles, erreurs), les affiche une par une avec la commande
# equivalente, puis PROPOSE le bannissement (confirmation obligatoire, jamais automatique).
# Relance ce programme pour --ban ou --unban (questions de la section [10], des recidivistes et de --unban-check) :
# ALWAYS through "bash", so as not to depend on the file's execute permission (launched with "bash nginx-log-audit.sh"
# on a non-executable file, the direct call failed - "Permission denied" swallowed by the display filter -
# et l'echec arretait tout le rapport). En cas d'echec, la sortie complete est affichee.
relancer_action() {
    local out rc=0
    out=$(bash "$SELF_PATH" "$@" 2>&1) || rc=$?
    if (( rc == 0 )); then
        printf '%s\n' "$out" | sed -n '/Règle\|Déjà\|REFUSÉ\|Justification\|sauvegard\|mémoire\|permanente/p' | sed 's/^/      /'
    else
        echo "      ${C_RED}ÉCHEC de « $* » (code $rc) — sortie complète :${C_RESET}"
        printf '%s\n' "$out" | sed 's/^/        /'
    fi
    return 0
}
# Exclus du compte des pages (rafale) : fichiers statiques, et appels internes qu'une page DEJA ouverte fait d'elle-meme
# (Odoo back office: /web/dataset, /mail, /bus... - dozens per page, without the user changing page).
STATIC_RE='^/web/(assets|image|static|content|binary|dataset|action|webclient|bundle)/|/static/|/websocket|/longpolling|^/(mail|discuss|bus|html_editor|web_editor|hr_attendance|partner_autocomplete|calendar)/|^/website/(translations|snippet)|^/web/(manifest.webmanifest|service-worker.js)|\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map)(\?|$)'
# Sensitive on an Odoo site ONLY: /wp, /wordpress, xmlrpc.php... are normal pages under WordPress (same rule as apps/_profile.py cms():
# NGINX_TOOLS_CMS, /etc/default/nginx-tools-cms.conf "CMS=odoo|wordpress|auto", then a wp-config.php under /var/www, /srv, /usr/share/nginx or /opt).
cms_wordpress() {
    local choix="${NGINX_TOOLS_CMS:-}" fichier="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/nginx-tools-cms.conf" base
    choix="${choix,,}"
    if [[ "$choix" != odoo && "$choix" != wordpress && -r "$fichier" ]]; then
        choix=$(sed -n 's/^[[:space:]]*CMS[[:space:]]*=[[:space:]]*["'"'"']\{0,1\}\([A-Za-z]*\).*/\1/p' "$fichier" | tail -1)
        choix="${choix,,}"
    fi
    [[ "$choix" == wordpress ]] && return 0
    [[ "$choix" == odoo ]] && return 1
    for base in /var/www /srv /usr/share/nginx /opt; do
        [[ -d "${APP_DETECT_ROOT:-}$base" ]] && [[ -n "$(find "${APP_DETECT_ROOT:-}$base" -maxdepth 4 -name wp-config.php -print -quit 2>/dev/null)" ]] && return 0
    done
    return 1
}
# 2.108: /.well-known/security is no longer in this list: security.txt (RFC 9116) is the address to report a security flaw, a public
# file that crawlers read; it counted as a sensitive-file probe.
SENSITIVE_BASE='\.env|\.git/|phpmyadmin|\.aws/|\.ssh/|\.(bak|old|sql|swp)(\?|$)|/config\.(php|json|yml)|/server-status|/_ignition|/debug/default'
SENSITIVE_BASE="$SENSITIVE_BASE|$SENSITIVE_CMD|$SENSITIVE_ASPNET"       # 2.184, 2.189: shell commands and ASP.NET code in the URL (defined at the top: --evidence uses them too)
SENSITIVE_WP='/wp-|wp-login|xmlrpc\.php|/wp(/|\?|$)|/wordpress(/|\?|$)'
# 2.99: Odoo runs no PHP, ASP, JSP or CGI script: asking for one is a probe (167.172.73.52 on 2026-11-20: //images/images/cache.php,
# //cgi-bin/cgi-bin/cache.php... scored 0 sensitive requests). Not used when a WordPress is installed on the server (its .php are real pages).
SENSITIVE_SCRIPTS='\.(php|phtml|phar|asp|aspx|jsp|cgi)(\?|$)|/cgi-bin/'
SENSITIVE_CMS_BBB='/administrator(/|$)|/joomla|/drupal|/sites/default|/typo3|/magento|/prestashop|/bitrix|/umbraco|/ghost/|/user/login|/node/[0-9]+|/components/com_|/index\.php|\.(asp|aspx|jsp|cgi|php)(\?|$)|/admin/login|/wp-json|/typo3conf'
if [[ "$APP_NAME" == "bbb" ]]; then SENSITIVE_RE="$SENSITIVE_BASE|$SENSITIVE_WP|$SENSITIVE_CMS_BBB"      # BigBlueButton hosts no CMS: anything that falls under it is sensitive
elif cms_wordpress; then SENSITIVE_RE="$SENSITIVE_BASE"; else SENSITIVE_RE="$SENSITIVE_BASE|$SENSITIVE_WP|$SENSITIVE_SCRIPTS"; fi

# Field separator: ASCII character 31 (\037), NOT the tab - with IFS=$'\t', "read" merges the
# tabulations consecutives (la tabulation est un espace pour lui) et un champ vide ferait glisser tous les suivants.
# Une ligne par IP retenue : score_preliminaire, ip, total, max_pages_10s, fenetre, n_script, n_navigateur,
# n_familles, familles, n_erreurs, n_sensibles, codes, user-agents, exemples_sensibles. only_ip = ne traiter qu'elle.
scan_ips() {
    local file="$1" only_ip="${2:-}" min_prelim="${3:-2}"
    # Expressions regulieres passees par l'ENVIRONNEMENT, pas par -v : awk interprete les barres obliques inverses
    # of a -v value (gawk turns "\." into "." with a warning, silently widening the pattern).
    STATIC_RE="$STATIC_RE" SENSITIVE_RE="$SENSITIVE_RE" \
    awk -F'"' -v only="$only_ip" -v minp="$min_prelim" -v pb="$PAGE_BURST" '
    function family(ua,   l, t) {
        l = tolower(ua); gsub(/\+?https?:\/\/[^ ;)]*/, "", l)
        if (l ~ /googlebot|googleother|google-inspectiontool|google-extended|adsbot-google|mediapartners-google|storebot-google|apis-google/) return "Google"
        if (l ~ /gptbot|chatgpt-user|oai-searchbot/) return "OpenAI"
        if (l ~ /meta-externalagent|facebookexternalhit|facebookbot|meta-externalfetcher/) return "Meta"
        if (l ~ /bingbot|bingpreview|adidxbot|msnbot/) return "Microsoft"
        if (l ~ /perplexitybot|perplexity-user/) return "Perplexity"
        if (l ~ /claudebot|claude-user|claude-searchbot/) return "Anthropic"
        if (l ~ /applebot/) return "Apple"
        if (l ~ /yandex[a-z]*bot/) return "Yandex"
        if (match(l, /[a-z0-9_.-]*(bot|crawler|spider)[a-z0-9_-]*/)) { t = substr(l, RSTART, RLENGTH); if (t != "bot" && t != "bots" && t != "robot" && t != "robots") return t }
        return ""
    }
    function is_script(l) {
        return (l ~ /^(curl|wget|python-requests|python-httpx|python-urllib|go-http-client|aiohttp|scrapy|okhttp|libwww-perl|node-fetch|axios|java\/|php\/|ruby|httpclient|apache-httpclient)/ || l ~ /(^| )python\/[0-9]/)
    }
    # 2.173: step of a LINK PREVIEW WALK (same rule as app-log-live.py 1.206): a person erases or types a link in a message (LinkedIn, Telegram...) and
    # the preview robot asks every intermediate URL, several per second, nearly all in 404. True when one of the last 3 URLs of the same address, less than
    # 10 s before, differs only by its last 1 or 2 characters. Not a "/" alone, nor digits added (/page-1, /page-10: an enumeration). Never for a secret file.
    function preview_step(ip, p, sec,   i, o, s, g, x) {
        for (i = pvn[ip]; i > pvn[ip] - 3 && i > 0; i--) {
            if (sec - pvs[ip SUBSEP i] > 10 || sec < pvs[ip SUBSEP i]) continue
            o = pvp[ip SUBSEP i]
            if (length(o) < length(p)) { s = o; g = p } else { s = p; g = o }
            x = substr(g, length(s) + 1)
            if (x != "" && length(x) <= 2 && x !~ /^\/+$/ && !(length(p) > length(o) && x ~ /^[0-9]+$/) && substr(g, 1, length(s)) == s) return 1
        }
        return 0
    }
    BEGIN { static_re = ENVIRON["STATIC_RE"]; sens_re = ENVIRON["SENSITIVE_RE"] }
    {
        split($1, a, " "); ip = a[1]
        if (only != "" && ip != only) next
        if (!match($1, /\[[^]]+\]/)) next
        t = substr($1, RSTART + 1, RLENGTH - 2); bucket = substr(t, 1, 19)
        split($2, r, " "); path = r[2]
        split($3, st, " "); code = st[1]
        ua = $6; l = tolower(ua)
        total[ip]++; sc[ip SUBSEP code]++; uac[ip SUBSEP ua]++
        # 2.189: the list is grouped by the first 100 characters; urld counts the DIFFERENT full URLs of a group (32 URLs were shown as one)
        court = substr(path, 1, 100); urlc[ip SUBSEP court]++
        if (length(path) > 100 && !((ip SUBSEP path) in vuurl)) { vuurl[ip SUBSEP path] = 1; urld[ip SUBSEP court]++ }
        pvq = path; sub(/[?#].*$/, "", pvq); pvt = substr(t, 13, 2) * 3600 + substr(t, 16, 2) * 60 + substr(t, 19, 2)      # 2.173
        walk = (code == 404 && path !~ sens_re && preview_step(ip, pvq, pvt))
        if (walk) npv[ip]++
        pvn[ip]++; pvp[ip SUBSEP pvn[ip]] = pvq; pvs[ip SUBSEP pvn[ip]] = pvt
        if (pvn[ip] > 3) { delete pvp[ip SUBSEP (pvn[ip] - 3)]; delete pvs[ip SUBSEP (pvn[ip] - 3)] }
        # 2.52: a page prefetched by the service worker (Referer ".../service-worker.js") is not a human reading
        # pages one after the other: it does not count toward the burst (the requests still count in the totals).
        if (!walk && path !~ static_re && $4 !~ /\/service-worker\.js(\?|$)/) {
            k = ip SUBSEP bucket SUBSEP path
            if (!(k in seenp)) { seenp[k] = 1; kb = ip SUBSEP bucket; pc[kb]++
                if (pc[kb] > maxp[ip]) { maxp[ip] = pc[kb]; maxb[ip] = bucket } }
        }
        f = family(ua)
        if (is_script(l)) nscript[ip]++
        else if (f == "" && l ~ /mozilla\/5\.0/) nbrowser[ip]++
        if (f != "" && index("|" fams[ip] "|", "|" f "|") == 0) { fams[ip] = (fams[ip] == "" ? f : fams[ip] "|" f); nf[ip]++ }
        # 2.100: a 404 on a static file of Odoo (icon of a module listed in Apps but missing on the disk, deleted image, old bundle) is what a
        # browser gets in normal use (2026-11-22: an internal user opening Apps, 40 icons in 404 in 2 s): not an error of the visitor
        # 2.194: maintenance page (Odoo stopped): a visitor who reloads the site during a stop is not hostile
        panne = ($0 ~ ENVIRON["MAINTENANCE_RE"])
        if (!walk && !panne && code ~ /^[45]/ && !(code == 404 && path ~ static_re && path !~ /\.\.|\/\./)) nerr[ip]++
        # 2.171: errors on malformed URLs (encoded quotes, HTML in the path): produced by a robot or a broken link, not counted as hostility
        if (!walk && !panne && code ~ /^[45]/ && code != 429 && path ~ /%22|%3[cC]|%3[eE]|http:\//) nmal[ip]++
        if (path ~ sens_re && tolower(path) !~ ("^" ENVIRON["PLAN_SITE_RE"] "([?]|$)")) { nprobe[ip]++
            # 2.189: a long URL is cut, and written once: these examples go to the justification of the ban
            ex = length(path) > 100 ? court "[...]" : path
            if (nprobe[ip] <= 3 && !(length(path) > 100 && index(probes[ip], ex) > 0)) probes[ip] = probes[ip] (probes[ip] == "" ? "" : ", ") ex }
        # 2.102: SENDINGS of the account forms (password reset, sign-up: each one makes Odoo write an e-mail or create an account; the display
        # in GET is not counted) and combinations of the filters of a listing (/event?tags=[7,+3], /blog/tag/a,b: Odoo computes each one).
        if (r[1] == "POST" && path ~ /^\/([a-z][a-z](_[A-Z][A-Z])?\/)?web\/(reset_password|signup)([?]|$)/) nform[ip]++
        if (r[1] == "GET" && (path ~ /\/blog\/tag\/[^\/?]+(,|%2[Cc])/ || path ~ /[?&]tags=(\[|%5[Bb])[^&]*(,|%2[Cc])/)) nfacet[ip]++
    }
    END {
        for (k in sc)  { split(k, p, SUBSEP); codes[p[1]] = codes[p[1]] (codes[p[1]] == "" ? "" : ", ") sc[k] "x" p[2] }
        for (k in uac) { split(k, p, SUBSEP); uas[p[1]] = uas[p[1]] "\001" uac[k] "x " p[2] }
        for (k in urlc) { split(k, p, SUBSEP)
            urls[p[1]] = urls[p[1]] "\001" urlc[k] "x " p[2] (urld[k] > 1 ? " [...] (" urld[k] " URL différentes)" : (urld[k] == 1 ? " [...]" : "")) }
        for (ip in total) {
            s = 0
            if (maxp[ip] >= pb) s++
            if (nscript[ip] > 0) s++
            if ((nscript[ip] > 0 && nbrowser[ip] > 0) || nf[ip] >= 2) s++
            if (nprobe[ip] >= 3) s++
            if (nerr[ip] >= 20 && nerr[ip] * 2 >= total[ip]) s++
            if (only == "" && s < minp) continue
            printf "%d\037%s\037%d\037%d\037%s\037%d\037%d\037%d\037%s\037%d\037%d\037%s\037%s\037%s\037%s\037%d\037%d\037%d\037%d\n", s, ip, total[ip], maxp[ip] + 0, maxb[ip],
                nscript[ip] + 0, nbrowser[ip] + 0, nf[ip] + 0, fams[ip], nerr[ip] + 0, nprobe[ip] + 0, codes[ip], uas[ip], probes[ip], urls[ip],
                nform[ip] + 0, nfacet[ip] + 0, nmal[ip] + 0, npv[ip] + 0
        }
    }' "$file" | sort -t$'\037' -k1,1nr -k3,3nr
}

ip_already_blocked() {
    local ip="$1"
    if command -v iptables >/dev/null 2>&1 && iptables -C INPUT -s "$ip" -j DROP 2>/dev/null; then echo "déjà banni (iptables)"; return 0; fi
    if ufw_ban_present "$ip"; then echo "déjà banni (ufw)"; return 0; fi
    if command -v ipset >/dev/null 2>&1; then
        local s
        for s in crowdsec-blocklist-v4 crowdsec-blocklist-v6; do
            if ipset test "$s" "$ip" >/dev/null 2>&1; then echo "déjà bloqué (liste CrowdSec)"; return 0; fi
        done
    fi
    return 1
}

# Affiche l'enquete complete d'une IP (preuves + commandes equivalentes), calcule le score final, puis propose le
# bannissement. $1 = ligne produite par scan_ips ; $2 = fichier analyse (pour les commandes equivalentes affichees).
# --- Owner of the address block of an IP (--investigate) ---
# apps/_reseau.py (shared with app-log-live.py): RDAP via https://rdap.org (which redirects to the right registry),
# otherwise the whois command. Only the investigated address is sent, and only with --investigate.
infos_reseau() {
    local ip="$1" org net plage pays abus registre source
    if ! reseau_lire "$ip"; then
        echo "      Propriétaire du bloc d'adresses : inconnu (ni rdap.org joignable par curl/wget, ni commande whois)"
        return 0
    fi
    org="$RESEAU_ORG"; net="$RESEAU_NET"; plage="$RESEAU_PLAGE"; pays="$RESEAU_PAYS"; abus="$RESEAU_ABUS"; registre="$RESEAU_REGISTRE"; source="$RESEAU_SOURCE"
    if [[ -n "$pays" ]]; then pays=$(pays_nom "$pays"); fi
    local genre="nom du réseau"
    if [[ -n "$org" && "$RESEAU_LABEL" == "$org" ]]; then genre="organisation"
    elif [[ -n "$org" ]]; then genre="nom du réseau ; organisation RDAP « $org », sans information"; fi      # 2.77
    echo "      Propriétaire du bloc d'adresses : ${C_YELLOW}${RESEAU_LABEL:-$net}${C_RESET} ($genre ; pas forcément un fournisseur d'accès)${pays:+ — pays $pays}"
    echo "        réseau ${net:-?}${plage:+ ($plage)} — source $source${registre:+ ($registre)}"
    if [[ -n "$abus" ]]; then echo "        signalement d'abus : $abus"; fi
}

# 2.52: comptes des requetes du capteur catch-all pour une IP, sous la forme "hostiles icones".
# Les icones demandees d'elles-memes par un navigateur (apple-touch-icon, favicon.ico) ne sont pas un signe
# d'hostilite : un iPhone ou un Mac les demande des qu'une page est enregistree, vers un ancien nom de serveur.
# Elles sont comptees a part et ne comptent ni dans le score ni dans les signes d'hostilite.
# 2.208: two more numbers: the requests for sensitive files, and how many DIFFERENT sensitive files (the query string left out).
compter_catchall() {
    SENSITIVE_RE="${SENSITIVE_RE:-}" awk -v ip="$1" 'BEGIN { sens = ENVIRON["SENSITIVE_RE"] }
    $1 == ip {
        if ($0 ~ /"(GET|HEAD) \/(apple-touch-icon[^ ?]*|favicon\.ico)[ ?]/) i++; else h++
        if (sens != "" && match($0, /"[A-Z]+ [^ "]+/)) {
            u = substr($0, RSTART + 1, RLENGTH - 1); sub(/^[A-Z]+ /, "", u)
            if (u ~ sens) { s++; sub(/\?.*/, "", u); if (!(u in vu)) { vu[u] = 1; d++ } }
        }
    } END { print h + 0, i + 0, s + 0, d + 0 }' "$CATCHALL_MERGED" 2>/dev/null || true
}
# 2.208: the sensor gave one point whatever the volume: 91.202.233.192 asked odoo-dev for 640 different secret files in 25 minutes (2026-12-26) and
# stayed below the threshold. One more point from CATCHALL_SENS_MIN requests for sensitive files (same limit as on the site), and one from
# CATCHALL_SWEEP_MIN different files (four scanners: 98 to 640 files; every other address of the sensor: 5 at most).
readonly CATCHALL_SENS_MIN=3 CATCHALL_SWEEP_MIN=50

# 2.216: a slow robot. 200.59.70.206 asked the four servers for the same page of a router (/boaform/...) from 2 to 5 times an hour, 14 hours in a row
# (2026-12-30): one file only, never a burst, so 1/7 or 2/7, and the gate lifted the ban of fail2ban. From PERSIST_REQUESTS refused requests for
# sensitive files, spread over PERSIST_HOURS different hours of the clock: two points. Nobody does this by mistake; a sweep of a few minutes, or a
# broken link followed a few times, does not count here. In the logs of the four servers of 2026-12-29 to 31, this address was the only one.
readonly PERSIST_REQUESTS=20 PERSIST_HOURS=6
# persistent_probes IP: "requests hours" of the refused requests (any status but 2xx) for sensitive files: site, refusals of nginx, catch-all sensor
persistent_probes() {
    local -a files=()
    if [[ -r "${INV_SRC:-}" ]]; then files+=("$INV_SRC"); elif [[ -r "${ACCESS_LOG:-}" ]]; then files+=("$ACCESS_LOG"); fi
    if [[ -r "${CATCHALL_MERGED:-}" ]]; then files+=("$CATCHALL_MERGED"); fi
    if (( ${#files[@]} == 0 )) || [[ -z "${SENSITIVE_RE:-}" ]]; then echo "0 0"; return 0; fi
    SENSITIVE_RE="$SENSITIVE_RE" awk -v ip="$1" 'BEGIN { sens = ENVIRON["SENSITIVE_RE"] }
    $1 == ip && split($0, q, "\"") >= 3 {
        split(q[2], rq, " "); split(q[3], st, " ")
        if (rq[2] !~ sens || st[1] ~ /^2/ || !match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9][0-9]/)) next
        n++; h = substr($0, RSTART, RLENGTH); if (!(h in seen)) { seen[h] = 1; d++ }
    } END { print n + 0, d + 0 }' "${files[@]}" 2>/dev/null || echo "0 0"
}
# sensor_details IP (2.216): what the address asked the catch-all sensor for. --investigate gave only a number ("43 attempts"): the lines are not in
# the log of the site. Prints nothing without a request.
sensor_details() {
    local facts kind a b
    [[ -r "${CATCHALL_MERGED:-}" ]] || return 0
    facts=$(awk -v ip="$1" '
        BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); for (i = 1; i <= 12; i++) month[M[i]] = sprintf("%02d", i) }
        $1 == ip && match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+/) {
            s = substr($0, RSTART + 1, RLENGTH - 1)
            t = substr(s, 8, 4) "-" month[substr(s, 4, 3)] "-" substr(s, 1, 2) " " substr(s, 13, 8)
            n++; if (n == 1 || t < first) first = t; if (t > last) last = t
            hour[substr(t, 1, 13)]++
            split($0, q, "\""); split(q[3], st, " "); u = q[2]; sub(/ HTTP\/[0-9.]+$/, "", u); if (u == "") u = "-"
            url[substr(u, 1, 160) " (" st[1] ")"]++
            a = "-"; if (match($0, /ua="[^"]*"/)) a = substr($0, RSTART + 4, RLENGTH - 5); ua[substr(a, 1, 160)]++
        }
        END {
            if (n == 0) exit
            printf "P\t%s\t%s\n", first, last
            for (k in url) printf "U\t%d\t%s\n", url[k], k
            for (k in ua) printf "A\t%d\t%s\n", ua[k], k
            for (k in hour) printf "H\t%s\t%d\n", k, hour[k]
        }' "$CATCHALL_MERGED" 2>/dev/null) || facts=""
    [[ -n "$facts" ]] || return 0
    while IFS=$'\t' read -r kind a b; do
        if [[ "$kind" == P ]]; then echo "      Requêtes au capteur catch-all (adresse IP du serveur ou nom inconnu), du $a au $b :"; fi
    done <<< "$facts"
    printf '%s\n' "$facts" | awk -F'\t' '$1 == "U"' | sort -t$'\t' -k2,2nr -k3,3 | awk -F'\t' 'NR <= 15 { print "        " $2 "x " $3 }' | surligner
    a=$(printf '%s\n' "$facts" | grep -c '^U') || a=0
    if (( a > 15 )); then echo "        (+$((a - 15)) autres adresses demandées)"; fi
    echo "      User-Agents au capteur catch-all :"
    printf '%s\n' "$facts" | awk -F'\t' '$1 == "A"' | sort -t$'\t' -k2,2nr -k3,3 | awk -F'\t' 'NR <= 5 { print "        " $2 "x " $3 }'
    echo "      Requêtes au capteur catch-all par heure (les 48 dernières heures actives) :"
    printf '%s\n' "$facts" | awk -F'\t' '$1 == "H"' | sort -t$'\t' -k2,2 | tail -n 48 | awk -F'\t' '
        { d = substr($2, 1, 10); if (d != day) { if (day != "") print line; day = d; line = "        " d " :" } line = line " " substr($2, 12, 2) "h=" $3 }
        END { if (day != "") print line }'
}

# 2.123: the other addresses of the same /24 block (x.y.z.0/24) that request .env files, over the whole history (site and catch-all
# logs, rotations included). Used by --investigate only. 2.125: from BLOC_ENV_MIN such addresses the block is HOSTILE, which is a strong
# sign for the investigated address (no lift, see recommander). Sets BLOC_ENV_N (addresses counted) and BLOC_ENV_PREFIXE; $2 and $3 are
# the marks of the caller (OK / no). The score is changed by the caller, not here.
bloc_env_check() {
    local ip="$1" ok_mark="${2:-}" no_mark="${3:-}" prefixe resume="" n_autres=0 n_env=0 marque fin
    BLOC_ENV_N=0; BLOC_ENV_PREFIXE=""
    if [[ ! "$ip" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+$ ]]; then
        echo "      Autres adresses du même bloc : non vérifié (seules les adresses IPv4 ont un bloc /24)"
        return 0
    fi
    prefixe="${BASH_REMATCH[1]}"; BLOC_ENV_PREFIXE="$prefixe"
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -r "$NGINX_TOOLS_BATCH_CACHE/bloc.tsv" ]]; then
        # 2.136: batch (--unban-check, --unban-recommended): the counts per address of the /24 blocks were made ONCE by lot_preparer
        resume=$(awk -F'\t' -v pre="$prefixe." -v ip="$ip" 'index($1, pre) == 1 && $1 != ip' "$NGINX_TOOLS_BATCH_CACHE/bloc.tsv" 2>/dev/null \
            | sort -t$'\t' -k3,3nr -k2,2nr) || resume=""
    else
    resume=$(lire_chrono /var/log/nginx/*access.log* /var/log/nginx/*catchall*.log* | awk -v pre="$prefixe." -v ip="$ip" '
        index($1, pre) == 1 && $1 != ip && $1 ~ /^[0-9.]+$/ {
            tot[$1]++
            if (index(tolower($7), "/.env") > 0) env[$1]++
        }
        END { for (a in tot) printf "%s\t%d\t%d\n", a, tot[a], env[a] + 0 }' 2>/dev/null | sort -t$'\t' -k3,3nr -k2,2nr) || resume=""
    fi
    if [[ -n "$resume" ]]; then
        n_autres=$(printf '%s\n' "$resume" | wc -l)
        n_env=$(printf '%s\n' "$resume" | awk -F'\t' '$3 > 0' | wc -l)
    fi
    BLOC_ENV_N=$n_env
    if (( n_env >= BLOC_ENV_MIN )); then
        marque="$ok_mark"; fin="(seuil : $BLOC_ENV_MIN) : bloc hostile, un indice de plus"
    else
        marque="$no_mark"; fin="(seuil : $BLOC_ENV_MIN) : pas d'indice"
    fi
    local c_env=""; if (( n_env > 0 )); then c_env="$C_MAL"; fi      # 2.174: 0 is not shown as malicious
    echo "      ${marque:+$marque }Autres adresses du bloc ${prefixe}.0/24 : $n_autres vue(s), dont $c_env$n_env avec des requêtes .env${c_env:+$C_RESET} $fin"
    printf '%s\n' "$resume" | awk -F'\t' '$3 > 0 { print }' | head -n 10 | while IFS=$'\t' read -r a t e; do
        [[ -n "$a" ]] || continue
        echo "        $a : $e requête(s) .env sur $t requête(s) au total"
    done || true
}

# 2.159: first and last request of an address in the logs (site and catch-all, rotations included) and the number of distinct
# days with a request, for --investigate: a visit of one day and an activity lasting for weeks do not call for the same decision.
# Prints "debut<TAB>fin<TAB>jours<TAB>requetes" (dates as the logs write them), or nothing when the address has no request.
periode_activite() {
    local ip="$1" lot="${NGINX_TOOLS_BATCH_CACHE:-${LOT_DIR:-}}"
    { if [[ -n "$lot" && -e "$lot/periode.sel" ]]; then lot_extrait "$lot" periode.sel "$ip"; else lire_chrono /var/log/nginx/*access.log* /var/log/nginx/*catchall*.log* 2>/dev/null; fi; } | awk -v ip="$ip" '
        BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); for (i = 1; i <= 12; i++) mois[M[i]] = sprintf("%02d", i) }
        $1 == ip && match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+/) {
            s = substr($0, RSTART + 1, RLENGTH - 1)
            if (!(substr(s, 4, 3) in mois)) next
            cle = substr(s, 8, 4) mois[substr(s, 4, 3)] substr(s, 1, 2) substr(s, 13, 2) substr(s, 16, 2) substr(s, 19, 2)
            n++
            if (n == 1 || cle < premier) premier = cle
            if (cle > dernier) dernier = cle
            jours[substr(cle, 1, 8)] = 1
            split($0, q, "\""); split(q[3], st, " ")        # 2.209: status read after the request: a request without HTTP/1.1 (414, 400) shifts the fields
            statuts[substr(cle, 1, 8) "|" st[1]]++
        }
        function fmt(c) { return substr(c, 1, 4) "-" substr(c, 5, 2) "-" substr(c, 7, 2) " " substr(c, 9, 2) ":" substr(c, 11, 2) ":" substr(c, 13, 2) }
        function jour(d) { return substr(d, 1, 4) "-" substr(d, 5, 2) "-" substr(d, 7, 2) }
        END {
            if (n == 0) exit
            nj = 0; for (j in jours) nj++
            printf "S\t%s\t%s\t%d\t%d\n", fmt(premier), fmt(dernier), nj, n
            for (k in statuts) { split(k, a, "|"); printf "J\t%s\t%s\t%d\n", jour(a[1]), a[2], statuts[k] }
        }'
}

# indices_complementaires IP DEBUT FIN (2.164): information outside the score, read by --investigate (and so by --scan-http429):
# the same User-Agent on other addresses in the period (coordination), the Chrome version against the newest one seen in the logs,
# robots.txt, the 429 refusals by kind of page, and the 5xx and 429 of the whole site in the same period (load on the server).
# DEBUT and FIN are "YYYY-MM-DD HH:MM:SS" (first and last request of the address). Prints key=value lines.
indices_complementaires() {
    local ip="$1" debut="$2" fin="$3" kd kf
    [[ -n "$debut" && -n "$fin" ]] || return 0
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/indices.ok" ]]; then        # 2.186: computed once for the batch (lot_indices)
        cat -- "$NGINX_TOOLS_BATCH_CACHE/indices.$ip" 2>/dev/null || true
        return 0
    fi
    kd=$(printf '%s' "$debut" | tr -dc '0-9'); kf=$(printf '%s' "$fin" | tr -dc '0-9')
    lire_chrono /var/log/nginx/*access.log* 2>/dev/null | indices_calcul "$ip" "$kd" "$kf"
}
indices_calcul() {      # indices_calcul IP KD KF < lines of the site logs (KD, KF: YYYYMMDDHHMMSS)
    local ip="$1" kd="$2" kf="$3"
    IP="$ip" KD="$kd" KF="$kf" STATIC_RE="$STATIC_RE" awk '
        BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); for (i = 1; i <= 12; i++) mois[M[i]] = sprintf("%02d", i); sr = ENVIRON["STATIC_RE"]; ipv = ENVIRON["IP"]; kd = ENVIRON["KD"]; kf = ENVIRON["KF"] }
        match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+/) {
            s = substr($0, RSTART + 1, RLENGTH - 1)
            if (!(substr(s, 4, 3) in mois)) next
            cle = substr(s, 8, 4) mois[substr(s, 4, 3)] substr(s, 1, 2) substr(s, 13, 2) substr(s, 16, 2) substr(s, 19, 2)
            n = split($0, q, "\"")
            ua = (n >= 6) ? q[6] : ""
            split($0, f, " "); lip = f[1]; code = f[9] + 0
            split(q[2], rq, " "); chemin = rq[2]
            if (match(ua, /Chrome\/[0-9]+/)) {
                maj = substr(ua, RSTART + 7, RLENGTH - 7) + 0
                if (maj > chrome_max) chrome_max = maj
                if (lip == ipv) chrome_ip = maj
            }
            if (cle >= kd && cle <= kf) {
                ua_cnt[ua SUBSEP lip]++
                if (code >= 500) f5++
                if (code == 429) f429++
            }
            if (lip == ipv) {
                n_ip++; ip_ua[ua]++
                if (chemin ~ /^\/robots\.txt/) rob++
                if (code == 429) {
                    if (sr != "" && chemin ~ sr) r_asset++
                    else if (chemin ~ /\?|\/tag\//) r_facette++
                    else r_page++
                }
            }
        }
        END {
            if (n_ip == 0) exit
            best = ""; bn = 0
            for (u in ip_ua) if (ip_ua[u] > bn || (ip_ua[u] == bn && u < best)) { bn = ip_ua[u]; best = u }      # equal counts: alphabetical order
            for (k in ua_cnt) {
                split(k, a, SUBSEP)
                if (a[1] == best && a[2] != ipv) { autres[a[2]] = 1; autres_req += ua_cnt[k] }
            }
            na = 0; for (x in autres) na++
            printf "ua_autres_ip=%d\nua_autres_req=%d\nchrome_ip=%d\nchrome_max=%d\nrobots=%d\nr429_asset=%d\nr429_facette=%d\nr429_page=%d\nfenetre_5xx=%d\nfenetre_429=%d\nua=%s\n",
                na, autres_req, chrome_ip, chrome_max, rob, r_asset, r_facette, r_page, f5, f429, best
        }'
}
# 2.172: plan du site (sitemap.xml) lu une seule fois par passage : le site liste-t-il des URL mal formées ? Le domaine vient de nginx -T
# (premier server_name réel, même règle que nginx-hardening.sh). Résultat dans PLAN_SITE_ETAT (ok, ou la raison), PLAN_SITE_TOTAL, PLAN_SITE_BAD.
plan_site_lire() {
    if [[ -n "${PLAN_SITE_ETAT+x}" ]]; then return 0; fi
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -r "$NGINX_TOOLS_BATCH_CACHE/plan_site" ]]; then        # 2.186: read once for the batch
        { read -r PLAN_SITE_TOTAL; read -r PLAN_SITE_BAD; IFS= read -r PLAN_SITE_ETAT; } < "$NGINX_TOOLS_BATCH_CACHE/plan_site" || true
        return 0
    fi
    local dom corps locs
    PLAN_SITE_TOTAL=0; PLAN_SITE_BAD=0
    dom=$(nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}\([^;_*~ ][^; ]*\).*/\1/p' | head -1) || dom=""
    if [[ -z "$dom" ]]; then PLAN_SITE_ETAT="pas de nom de domaine"; return 0; fi
    corps=$(curl -sf --max-time 10 "https://$dom/sitemap.xml" 2>/dev/null) || { PLAN_SITE_ETAT="injoignable"; return 0; }
    locs=$(printf '%s' "$corps" | grep -o '<loc>[^<]*</loc>') || locs=""
    if [[ -z "$locs" ]]; then PLAN_SITE_ETAT="pas de balise <loc>"; return 0; fi
    PLAN_SITE_TOTAL=$(printf '%s\n' "$locs" | grep -c '<loc>') || PLAN_SITE_TOTAL=0
    PLAN_SITE_BAD=$(printf '%s\n' "$locs" | grep -cE '%22|%3[cCeE]|http:/') || PLAN_SITE_BAD=0
    PLAN_SITE_ETAT="ok"
}
investigate_and_propose() {
    local rec="$1" src="$2" scope="${3:-dans la fenêtre analysée}"
    local ip total maxp maxb urls hostile=0 n_url nscript nbrowser nf fams nerr nprobe codes uas probes nform nfacet nmal npreview
    IFS=$'\037' read -r _ ip total maxp maxb nscript nbrowser nf fams nerr nprobe codes uas probes urls nform nfacet nmal npreview <<< "$rec"
    nform=${nform:-0}; nfacet=${nfacet:-0}; nmal=${nmal:-0}
    # The address investigated is remembered: every check below must still work on it (see the coherence check before the
    # DNS lines at the end of this function).
    local ip_depart="$ip"
    ENQUETE_INCOHERENTE=0
    SIGNE_FORT=0
    local etapes="DNS inverse, connexions Odoo, capteur catch-all"
    if [[ -n "$INVESTIGATE_IP" ]]; then etapes="$etapes, propriétaire du bloc d'adresses"; fi
    progres "Enquête sur $ip : $etapes"
    local score=0 score_brut=0 ok="[✓]" no="[ ]" verified_engine=0 ptr fwd engines
    local -a motifs=()                 # clues retained: justification proposed if the ban is accepted (2.40)
    echo
    echo "  ▶ ${C_YELLOW}$ip${C_RESET} — $total requêtes $scope"
    if [[ -n "$INVESTIGATE_IP" ]]; then
        infos_reseau "$ip"
        # 2.159: period of activity (first and last request, days with a request) in the logs read by the investigation
        local per p_debut p_fin p_jours p_req
        per=$(periode_activite "$ip" || true)
        if [[ -n "$per" ]]; then
            # 2.160: one line per day with a request, and the HTTP status codes of that day (count of each code)
            IFS=$'\t' read -r p_debut p_fin p_jours p_req <<< "$(printf '%s\n' "$per" | awk -F'\t' '$1 == "S" { print $2 "\t" $3 "\t" $4 "\t" $5 }')"
            echo "      Période d'activité : du $p_debut au $p_fin (heure des journaux) : $p_jours jour(s) avec des requêtes, $p_req requête(s)"
            printf '%s\n' "$per" | awk -F'\t' '$1 == "J" { print $2 "\t" $3 "\t" $4 }' | sort -t$'\t' -k1,1 -k2,2 \
                | awk -F'\t' '
                    function vider() { if (jour != "") printf "        %s : %d requête(s) (%s)\n", jour, total, codes }
                    $1 != jour { vider(); jour = $1; total = 0; codes = "" }
                    { total += $3; codes = codes (codes == "" ? "" : ", ") $2 " = " $3 }
                    END { vider() }'
        else
            echo "      Période d'activité : aucune requête dans les journaux conservés"
        fi
        # 2.164: complementary indices (information, outside the score): see indices_complementaires
        local ind ua_n chrome_a chrome_b robs ra rf rp f5 f429
        ind=$(indices_complementaires "$ip" "${p_debut:-}" "${p_fin:-}") || ind=""
        if [[ -n "$ind" ]]; then
            ua_n=$(printf '%s\n' "$ind" | sed -n 's/^ua_autres_ip=//p'); ua_req=$(printf '%s\n' "$ind" | sed -n 's/^ua_autres_req=//p')
            chrome_a=$(printf '%s\n' "$ind" | sed -n 's/^chrome_ip=//p'); chrome_b=$(printf '%s\n' "$ind" | sed -n 's/^chrome_max=//p')
            robs=$(printf '%s\n' "$ind" | sed -n 's/^robots=//p')
            ra=$(printf '%s\n' "$ind" | sed -n 's/^r429_asset=//p'); rf=$(printf '%s\n' "$ind" | sed -n 's/^r429_facette=//p'); rp=$(printf '%s\n' "$ind" | sed -n 's/^r429_page=//p')
            f5=$(printf '%s\n' "$ind" | sed -n 's/^fenetre_5xx=//p'); f429=$(printf '%s\n' "$ind" | sed -n 's/^fenetre_429=//p')
            if (( ${ua_n:-0} > 0 )); then
                echo "      [i] Même User-Agent chez d'autres adresses : ${ua_n} adresse(s), ${ua_req} requête(s) de coordination possible"
            else
                echo "      [i] Aucune autre adresse avec ce User-Agent pendant la période."
            fi
            if (( ${chrome_a:-0} > 0 )); then
                echo "      [i] Navigateur : Chrome ${chrome_a}, le plus récent vu dans les journaux est ${chrome_b}$( (( chrome_b - chrome_a >= 3 )) && printf ' (ancien : indice de robot)')"
            else
                echo "      [i] Navigateur Chrome : non (User-Agent sans Chrome)"
            fi
            if (( ${robs:-0} > 0 )); then
                echo "      [i] robots.txt demandé : ${robs} requête(s) de robots.txt"
            else
                echo "      [i] Aucune requête vers robots.txt."
            fi
            echo "      [i] Refus 429 = $(( ${ra:-0} + ${rf:-0} + ${rp:-0} )) : assets = ${ra:-0}, facettes = ${rf:-0}, autres pages = ${rp:-0}"
            echo "      [i] Pendant la période, tout le site : 5xx = ${f5:-0}, 429 = ${f429:-0} (toutes adresses)"
        fi
        vpn_lire "$ip"                                   # 2.75, 2.76: VPN, Tor, relay or hosting provider (information, outside the score)
        case "$VPN_TYPE" in
            Tor)     echo "      Type d'adresse : ${C_YELLOW}sortie Tor${C_RESET} (liste officielle du projet Tor${VPN_TOR_DATE:+ du $VPN_TOR_DATE}) — partagée par de nombreux utilisateurs anonymes" ;;
            VPN)     echo "      Type d'adresse : ${C_YELLOW}VPN${C_RESET} ($VPN_NOM) — l'adresse réelle de la personne est cachée ; partagée par les clients du VPN" ;;
            Relay)   echo "      Type d'adresse : ${C_YELLOW}relais${C_RESET} ($VPN_NOM : iCloud Private Relay, Cloudflare WARP...) — l'adresse réelle est cachée ; partagée" ;;
            Hosting) echo "      Type d'adresse : hébergeur ($VPN_NOM) — serveur loué, ou sortie d'un VPN ou d'un proxy (impossible de distinguer)" ;;
            *)       echo "      Type d'adresse : aucun indice de VPN, de Tor ni d'hébergeur (fournisseur d'accès, entreprise, établissement...)${VPN_TOR_DATE:+ ; pas une sortie Tor (liste du $VPN_TOR_DATE)}" ;;
        esac
    fi
    echo "      Codes HTTP : $codes" | surligner
    echo "      User-Agents :"
    # Rapport normal : les 5 plus frequents (+ le nombre de ceux masques) ; --investigate : tous.
    local n_ua ua_max=5
    [[ -n "$INVESTIGATE_IP" ]] && ua_max=100000
    { printf '%s\n' "$uas" | tr '\001' '\n' | sed '/^$/d' | sort -t x -k1,1nr | awk -v n="$ua_max" 'NR <= n' | sed 's/^/        /'; } || true
    n_ua=$(printf '%s\n' "$uas" | tr '\001' '\n' | grep -c . || true)
    if (( n_ua > ua_max )); then echo "        (+$((n_ua - ua_max)) autres User-Agents — tous visibles avec : nginx-log-audit.sh --investigate $ip)"; fi
    # requested URLs: what the IP really did, to judge at a glance (e.g. "3x /events": nothing hostile).
    echo "      URL demandées :"
    { printf '%s\n' "$urls" | tr '\001' '\n' | sed '/^$/d' | sort -t x -k1,1nr | awk -v n="$ua_max" 'NR <= n' | sed 's/^/        /' | surligner; } || true
    n_url=$(printf '%s\n' "$urls" | tr '\001' '\n' | grep -c . || true)
    if (( n_url > ua_max )); then echo "        (+$((n_url - ua_max)) autres URL — toutes visibles avec : nginx-log-audit.sh --investigate $ip)"; fi
    if [[ -n "$INVESTIGATE_IP" ]]; then sensor_details "$ip"; fi      # 2.216

    echo
    echo "      ${C_BOLD}Indices :${C_RESET}"
    # 2.93: a burst ALONE is an automation sign (a robot reads fast), not a sign of hostility: it becomes hostile only with another strong
    # sign (sensitive files, errors, fake engine, catch-all, sweep). Before, one burst of 15 pages recommended a 365-day ban.
    # 2.189: "20/Dec/2026:19:37:2" (time of the log, cut at the ten seconds) is shown as "20 Dec 2026 19:37:2"
    local maxb_lisible="${maxb%%:*} ${maxb#*:}"
    maxb_lisible="${maxb_lisible//\// }"
    if (( maxp >= PAGE_BURST )); then score=$((score+1)); motifs+=("rafale de $maxp pages en 10 s"); indice "$ok Rafale : $maxp pages distinctes en 10 s ($maxb_lisible""x) - un humain lit une page à la fois (assets exclus du compte)"
    else echo "      $no Rafale : au plus $maxp pages distinctes en 10 s (seuil : $PAGE_BURST)"; fi
    if (( nscript > 0 )); then score=$((score+1)); motifs+=("outil de script ($nscript requêtes)"); indice "$ok Outil de script déclaré : $nscript requêtes (bibliothèque HTTP, pas un navigateur)"
    else echo "      $no Outil de script : aucun"; fi
    if (( nscript > 0 && nbrowser > 0 )); then score=$((score+1)); motifs+=("double identité"); indice "$ok Double identité : outil de script ET User-Agent de navigateur depuis la même IP (client automatisé qui change d'identité)"
    elif (( nf >= 2 )); then score=$((score+1)); motifs+=("double identité ($nf organisations de robots)"); indice "$ok Double identité : se réclame de $nf organisations de robots (${fams//|/, })"
    else echo "      $no Double identité : non"; fi
    if (( nprobe >= 3 )); then score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("$nprobe tentatives d'accès à des fichiers sensibles (ex. $probes)"); indice "$ok Recherche de fichiers sensibles : $nprobe requêtes (ex. $probes)"
    else echo "      $no Recherche de fichiers sensibles : ${nprobe} requêtes"; fi
    # 2.123/2.125: .env requests from the other addresses of the same block (--investigate only). From BLOC_ENV_MIN of them the block
    # is hostile: a strong sign (the address is not lifted by --unban-recommended, and a score of 3 or more gives BANNIR).
    if [[ -n "$INVESTIGATE_IP" ]]; then
        bloc_env_check "$ip" "${C_RED}$ok${C_RESET}" "$no"
        if (( BLOC_ENV_N >= BLOC_ENV_MIN )); then
            score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1
            motifs+=("bloc $BLOC_ENV_PREFIXE.0/24 : $BLOC_ENV_N autres adresses sondent des fichiers .env")
        fi
    fi
    # 2.109: sweep of script files. A robot looking for a web shell left by someone else asks for dozens of script names that do not exist
    # (/ors32envu.php, /byypas.php, /6kUgr4yGzxN.php: 20.203.138.156 on YunoHost, 2026-12-06). nginx cannot refuse every unknown .php
    # (Nextcloud and Tiki are PHP), so they get a redirection (to the SSO, to https) or a 404: never a 2xx. A visitor, even one sent to a
    # login page, asks for one or two such files. Distinct paths (query string removed), answers other than 2xx only.
    local n_scripts=0 ex_scripts="" donnees="${INV_SRC:-}"
    [[ -r "$donnees" ]] || donnees="$ACCESS_LOG"           # --investigate: the whole history; report: the analyzed log
    IFS=$'\t' read -r n_scripts ex_scripts < <(awk -v ip="$ip" '$1 == ip {
            p = $7; sub(/[?#].*/, "", p); st = $9
            if (tolower(p) ~ /\.(php[0-9]?|phtml|asp|aspx|jsp|cgi)$/ && st !~ /^2/ && !(p in vu)) {
                vu[p] = 1; n++; if (n <= 3) ex = ex (ex == "" ? "" : ", ") p }
        } END { printf "%d\t%s\n", n + 0, ex }' "$donnees" 2>/dev/null || printf '0\t\n') || true
    n_scripts=${n_scripts:-0}
    if (( n_scripts >= SCRIPT_SWEEP )); then
        score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1
        motifs+=("balayage de $n_scripts fichiers de script inexistants (ex. $ex_scripts)")
        indice "$ok Balayage de scripts : $n_scripts fichiers de script distincts non servis (ex. $ex_scripts) : recherche d'une porte dérobée laissée par un autre pirate"
    else echo "      $no Balayage de scripts : $n_scripts fichiers de script distincts non servis (seuil : $SCRIPT_SWEEP)"; fi
    # 2.99: the requests REFUSED by the security rules of nginx (blocked-probes.log: hidden files, scripts, frameworks, devices...) are an
    # attack signature by themselves: these rules match nothing that Odoo serves. A strong sign; one more point only when the sensitive files
    # above did not already count them.
    local n_refus="${INV_REFUS:-0}"
    if (( n_refus >= 3 )); then
        hostile=$((hostile+1)); SIGNE_FORT=1
        if (( nprobe < 3 )); then score=$((score+1)); fi
        motifs+=("$n_refus requêtes refusées par les règles de sécurité de nginx (blocked-probes.log)")
        indice "$ok Refusées par les règles de sécurité de nginx : $n_refus requêtes (blocked-probes.log : rien de ce que sert l'application ne tombe sous ces règles)"
    else echo "      $no Refusées par les règles de sécurité de nginx : $n_refus requêtes"; fi
    # 2.91: systematic sweep. A visitor reads the pages that interest him; a scraper enumerates: every combination of the filters of a listing
    # (/event?tags=[1,+10]...) and the same pages again under each language prefix (/es/..., /en_CA/...). 125.59.124.161 read 440 distinct URLs this way
    # and was proposed for a lift as "a robot that reads fast".
    local sweep_n=0 sweep_urls=0 sweep_var=0 sweep_loc=0 sweep_chemin="" sweep_langs=""
    INV_SWEEP=0
    # 2.210: the images, the files and the calls of the back office are not pages to enumerate: 69 sizes of the background image of one survey
    # made a "systematic sweep" of the work of a webmaster (same rule as the burst: STATIC_RE).
    read -r sweep_n sweep_var sweep_loc sweep_chemin sweep_langs sweep_urls <<< "$(printf '%s\n' "$urls" | tr '\001' '\n' | STATIC_RE="$STATIC_RE" awk '
        BEGIN { sr = ENVIRON["STATIC_RE"] }
        NF >= 2 { u = $2; loc = ""
            if (match(u, /^\/[a-z][a-z](_[A-Z][A-Z])?(\/|$)/)) { loc = substr(u, 2, RLENGTH - 1); sub(/\/$/, "", loc); u = "/" substr(u, RLENGTH + 1) }
            if (u ~ sr) next
            q = index(u, "?"); path = q ? substr(u, 1, q - 1) : u
            n++; d += ($4 ~ /^\([0-9]/ ? substr($4, 2) + 0 : 1)      # 2.189: d = different full URLs (shown); n = lines of the list (decision, unchanged)
            if (loc == "") base[path] = 1
            else { lp[loc, path] = 1; locs[loc] = 1 }
            if (q) { v[path]++; if (v[path] > vmax) { vmax = v[path]; vpath = path } } }
        END { nl = 0; langs = ""
            for (k in lp) { split(k, a, SUBSEP); if (a[2] in base) hit[a[1]]++ }
            for (l in hit) if (hit[l] >= 5) { nl++; langs = langs (langs == "" ? "" : ",") l }
            print n + 0, vmax + 0, nl, (vpath == "" ? "-" : vpath), (langs == "" ? "-" : langs), d + 0 }')" || true
    [[ "$sweep_langs" == "-" ]] && sweep_langs=""
    if (( sweep_var >= 30 || (sweep_loc >= 2 && sweep_n >= 100) )); then
        INV_SWEEP=1; score=$((score+1)); hostile=$((hostile+1)); motifs+=("balayage systématique ($sweep_urls URL distinctes)")
        indice "$ok Balayage systématique : $sweep_urls URL distinctes, dont $sweep_var variantes de requête de $sweep_chemin${sweep_langs:+, reprises sous $sweep_loc préfixes de langue (${sweep_langs//,/, })} - un visiteur ne parcourt pas toutes les combinaisons de filtres"
    else echo "      $no Balayage systématique : non ($sweep_urls URL distinctes)"; fi
    # 2.102: sendings (POST) of the account forms: a person sends a password reset or a sign-up once or twice; 5 or more is a robot that floods
    # the mailbox of a member with reset e-mails or creates accounts in series: a STRONG sign, like the sensitive files (PROD 2026-12-01).
    # 2.182: the account forms and the filter combinations are URLs of Odoo (/web/reset_password, /event?tags=...): checked on Odoo only
    if [[ "${APP_NAME:-odoo}" != "odoo" ]]; then
        :
    elif (( nform >= ACCOUNT_FORM_POSTS )); then
        score=$((score+2)); hostile=$((hostile+1)); SIGNE_FORT=1
        motifs+=("$nform envois des formulaires de compte (mot de passe oublié, inscription)")
        indice "$ok Envois des formulaires de compte : $nform (mot de passe oublié, inscription ; une personne en envoie un ou deux)"
    else echo "      $no Envois des formulaires de compte : $nform"; fi
    # 2.102: combinations of the filters of a listing (/event?tags=[7,+3], /blog/tag/a,b): a visitor picks one filter, a robot enumerates them
    # all, and Odoo computes each page (PROD 2026-12-01: 67.9.63.157, requests of 25 s and an error 500). Massive: a strong sign.
    if [[ "${APP_NAME:-odoo}" != "odoo" ]]; then
        :
    elif (( nfacet >= FACET_SWEEP_N )); then
        score=$((score+1)); hostile=$((hostile+1))
        if (( nfacet >= FACET_SWEEP_N * 5 )); then SIGNE_FORT=1; fi
        motifs+=("énumération de $nfacet combinaisons de filtres")
        indice "$ok Énumération des combinaisons de filtres : $nfacet (/event?tags=[..], /blog/tag/a,b ; un visiteur en choisit un ou deux)$( (( nfacet >= FACET_SWEEP_N * 5 )) && printf ' — massive : signe fort')"
    else echo "      $no Énumération des combinaisons de filtres : $nfacet"; fi
    # 2.91: a real browser always sends "(KHTML, like Gecko)" after AppleWebKit; a client that omits it is a script that copies a User-Agent badly.
    local n_ua_incomplet n_ua_faute ua_fautes
    n_ua_incomplet=$(printf '%s\n' "$uas" | tr '\001' '\n' | awk '/AppleWebKit/ && !/KHTML/ { split($1, a, "x"); s += a[1] } END { print s + 0 }') || n_ua_incomplet=0
    # 2.99: a browser never misspells its own User-Agent. "Mozlila/5.0 (... Bulid/NRD90M ...) Moblie Safari" is the forged User-Agent of a
    # scanner (167.172.73.52, 2026-11-20); before, "Mozlila" was even read as the name of a robot that names itself.
    read -r n_ua_faute ua_fautes <<< "$(printf '%s\n' "$uas" | tr '\001' '\n' | sed '/^$/d' | awk "$UA_FAUTE_AWK"'
        { n = $1; sub(/^[0-9]+x /, ""); f = ua_fautes($0); if (f != "") { s += n + 0; if (!(f in vu)) { vu[f] = 1; l = l (l == "" ? "" : ",") f } } }
        END { print s + 0, (l == "" ? "-" : l) }')" || { n_ua_faute=0; ua_fautes="-"; }
    if (( n_ua_faute >= 3 )); then
        score=$((score+1)); hostile=$((hostile+1)); motifs+=("User-Agent de navigateur falsifié ($n_ua_faute requêtes : ${ua_fautes//,/, })")
        indice "$ok User-Agent de navigateur falsifié : $n_ua_faute requêtes, fautes de frappe ${ua_fautes//,/, } (un navigateur réel n'écorche jamais son propre nom ; script qui imite un navigateur)"
    elif (( n_ua_incomplet >= 20 )); then
        score=$((score+1)); hostile=$((hostile+1)); motifs+=("User-Agent de navigateur incomplet ($n_ua_incomplet requêtes)")
        indice "$ok User-Agent de navigateur incomplet : $n_ua_incomplet requêtes (AppleWebKit sans « KHTML, like Gecko » : un navigateur réel l'envoie toujours ; script qui imite un navigateur)"
    else echo "      $no User-Agent de navigateur incomplet : non"; fi
    # 2.65 : le 429 (limitation de débit nginx) n'est PAS une erreur hostile : compté à part, et croisé avec error.log (zone déclenchée).
    local n429 nerr_hostile zones
    n429=$(printf '%s' "$codes" | tr ',' '\n' | awk '/x429/ { split($0, a, "x"); s += a[1] } END { print s + 0 }') || n429=0
    nerr_hostile=$(( nerr - n429 - nmal )); (( nerr_hostile < 0 )) && nerr_hostile=0
    if (( nerr_hostile >= 20 && nerr_hostile * 2 >= total )); then score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("$nerr_hostile erreurs sur $total requêtes (hors 429)"); indice "$ok Taux d'erreurs élevé : $nerr_hostile/$total (4xx/5xx/444, hors 429)"
    else echo "      $no Taux d'erreurs : $nerr_hostile/$total (hors 429)"; fi
    if (( ${npreview:-0} > 0 )); then echo "      [i] Aperçu de lien : $npreview erreurs 404 non comptées (lien effacé ou tapé lettre par lettre dans un message)"; fi
    # 2.171: errors on malformed URLs are shown apart: they come from a robot that builds such paths, or from a broken link
    if (( nmal > 0 )); then
        echo "      [i] URL mal formées (%22 ou HTML dans le chemin) : $nmal requête(s) en erreur, non comptées comme hostilité"
    fi
    # 2.172: le plan du site dit-il que ces URL existent ? (lu une fois, même pour toutes les adresses du passage)
    # 2.181: Odoo only. BigBlueButton has no site map: every investigation asked for it and got a 406 from Greenlight.
    if [[ "$APP_NAME" == "odoo" ]]; then plan_site_lire; fi
    case "${PLAN_SITE_ETAT:-skipped}" in
        skipped) ;;
        ok)
            if (( PLAN_SITE_BAD > 0 )); then
                echo "      [i] Plan du site (sitemap.xml) : $PLAN_SITE_BAD URL mal formée(s) sur $PLAN_SITE_TOTAL"
                echo "      [i] Les URL mal formées figurent dans le plan du site : elles existent donc côté site, pas seulement chez le robot"
            else
                echo "      [i] Plan du site (sitemap.xml) : aucune URL mal formée sur $PLAN_SITE_TOTAL"
            fi ;;
        *) echo "      [i] Plan du site (sitemap.xml) : non lisible ($PLAN_SITE_ETAT)" ;;
    esac
    if (( n429 > 0 )); then
        echo "      ${C_YELLOW}[i] Limitation de débit nginx (429) : $n429 requête(s) refusée(s) - non comptée comme hostilité${C_RESET}"
        zones=$(limites_debit_ip "$ip") || zones=""
        if [[ -n "$zones" ]]; then printf '%s\n' "$zones" | sed 's/^/          /'; fi
        echo "          Un client légitime (éditeur du site, rafale d'images) peut en recevoir : vérifier la zone avant tout bannissement."
    fi

    ptr=$(run timeout --foreground 3 host "$ip" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//' | head -1) || true
    if [[ -z "$ptr" ]]; then
        ptr=$(run timeout --foreground 3 getent hosts "$ip" 2>/dev/null | awk '{print $2}' | head -1) || true
    fi
    if [[ -n "$ptr" ]] && printf '%s' "$ptr" | grep_q -iE "$CLOUD_PTR_RE" && ! printf '%s' "$ptr" | grep_q -i 'gae\.googleusercontent'; then
        score=$((score+1)); motifs+=("serveur loué ($ptr)"); indice "$ok Serveur loué chez un hébergeur : $ptr (DNS inverse) — pas une connexion d'internaute"
    elif [[ -n "$INVESTIGATE_IP" ]] && reseau_hebergeur; then     # 2.72: the owner of the block (RDAP, read above by infos_reseau) is a hosting provider
        score=$((score+1)); motifs+=("serveur loué (${RESEAU_LABEL:-$RESEAU_NET})")
        indice "$ok Serveur loué chez un hébergeur : ${RESEAU_LABEL:-$RESEAU_NET} (propriétaire du bloc, RDAP ; DNS inverse : ${ptr:-aucun}) — pas une connexion d'internaute"
    else
        echo "      $no Serveur loué : ${ptr:-aucun DNS inverse}"
    fi
    # Moteur de recherche annonce : double verification DNS (inverse PUIS directe, qui doit redonner la meme IP).
    if [[ "$fams" =~ (^|\|)(Google|Microsoft|Apple|Yandex)(\||$) ]]; then
        if [[ -n "$ptr" ]] && printf '%s' "$ptr" | grep_q -iE '(googlebot|google)\.com$|search\.msn\.com$|applebot\.apple\.com$|yandex\.(ru|net|com)$'; then
            fwd=$(run timeout --foreground 3 getent ahosts "$ptr" 2>/dev/null | awk '{print $1}' | sort -u) || true
            if printf '%s\n' "$fwd" | grep_q -xF "$ip"; then verified_engine=1; fi
        fi
        if [[ "$verified_engine" == "1" ]]; then
            echo "      ${C_GREEN}[=]${C_RESET} Moteur de recherche VÉRIFIÉ ($ptr ↔ $ip) — jamais proposé au bannissement"
        else
            engines=$(printf '%s\n' "${fams//|/$'\n'}" | grep -xE 'Google|Microsoft|Apple|Yandex' | paste -sd, - | sed 's/,/, /g') || true
            score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("faux moteur de recherche ($engines)"); indice "$ok Faux moteur de recherche : se dit robot de ${engines} mais la double vérification DNS (inverse puis directe) échoue"
        fi
    fi
    # Capteur catch-all (enquetes sur tout l'historique : --investigate, --unban-check) : une IP qui frappe le serveur
    # by its raw address or an unknown domain is almost always a scanner - a sign of hostility.
    local n_ca=0 n_ico=0 n_ca_sens=0 n_ca_urls=0
    if [[ -n "$CATCHALL_MERGED" && -s "$CATCHALL_MERGED" ]]; then
        read -r n_ca n_ico n_ca_sens n_ca_urls <<< "$(compter_catchall "$ip")"
        if (( n_ca > 0 )); then
            score=$((score+1)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("$n_ca tentatives au capteur catch-all")
            indice "$ok Capteur catch-all : $n_ca tentatives par IP brute ou domaine inconnu (typique d'un scanner)"
        elif (( n_ico > 0 )); then
            echo "      $no Capteur catch-all : $n_ico requêtes d'icône seulement (apple-touch-icon, favicon.ico) : non hostiles"
        else
            echo "      $no Capteur catch-all : aucune tentative"
        fi
        if (( n_ca > 0 && n_ico > 0 )); then
            echo "        (en plus, $n_ico requêtes d'icône ignorées : non hostiles)"
        fi
        if (( n_ca_sens >= CATCHALL_SENS_MIN )); then      # 2.208
            score=$((score+1)); hostile=$((hostile+1)); motifs+=("$n_ca_sens requêtes de fichiers sensibles au capteur catch-all")
            indice "$ok Fichiers sensibles au capteur catch-all : $n_ca_sens requêtes"
        fi
        if (( n_ca_urls >= CATCHALL_SWEEP_MIN )); then
            score=$((score+1)); hostile=$((hostile+1)); motifs+=("balayage du capteur catch-all ($n_ca_urls fichiers sensibles différents)")
            indice "$ok Balayage du capteur catch-all : $n_ca_urls fichiers sensibles différents (seuil : $CATCHALL_SWEEP_MIN)"
        fi
    fi
    local n_persist=0 h_persist=0      # 2.216: slow robot
    read -r n_persist h_persist <<< "$(persistent_probes "$ip")"
    if (( n_persist >= PERSIST_REQUESTS && h_persist >= PERSIST_HOURS )); then
        score=$((score+2)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("sondes persistantes : $n_persist requêtes de fichiers sensibles refusées, sur $h_persist heures différentes")
        indice "$ok Sondes persistantes : $n_persist requêtes de fichiers sensibles refusées, sur $h_persist heures différentes"
    fi
    echo
    # 2.115: an SQL injection (UNION SELECT, UPDATEXML...) in the logs is a strong sign of hostility, even alone. Before, it only
    # kept an existing ban (2.85), so a single injection attempt scored 0 and the investigation said "to watch".
    local n_sqli_score
    n_sqli_score=$(sqli_hits_ip "$ip")
    INV_SQLI="$n_sqli_score"
    if (( n_sqli_score > 0 )); then
        score=$((score+2)); hostile=$((hostile+1)); SIGNE_FORT=1; motifs+=("$n_sqli_score requêtes d'injection SQL")
        indice "$ok Injection SQL : $n_sqli_score requêtes (UNION SELECT, UPDATEXML...) dans les journaux"
    else
        echo "      $no Injection SQL : aucune requête dans les journaux"
    fi
    # 2.140: recidivism. An address that fail2ban banned again and again comes back after each temporary ban: +1 to the score, from
    # F2B_REPEAT_BANS bans (fail2ban.log and its rotations, the current ban included). Not a sign of hostility: alone it never makes a ban
    # proposed (a robot that only reads fast stays "automation only"), it pushes over the threshold an address that has one.
    # Counted only when the bans of THIS address were read (afficher_bannissements, --investigate): elsewhere the line is not shown.
    local n_f2b=0
    if [[ "${ETAT_F2B_IP:-}" == "$ip" ]] && (( F2B_REPEAT_BANS > 0 )); then
        n_f2b=${ETAT_F2B_BANS:-0}
        if (( n_f2b >= F2B_REPEAT_BANS )); then
            score=$((score+1)); motifs+=("récidive : bannie $n_f2b fois par fail2ban")
            indice "$ok Récidive : bannie $n_f2b fois par fail2ban (seuil : $F2B_REPEAT_BANS) : revient après chaque bannissement temporaire"
        else
            echo "      $no Récidive : bannie $n_f2b fois par fail2ban (seuil : $F2B_REPEAT_BANS)"
        fi
    fi
    # 2.145: SSH attempts of this address (sshd journal, read by --investigate just before): +1 from SSH_SEUIL_SCORE connections
    # (a scan of unknown accounts without password counts too), +2 for a successful SSH login. A few attempts are not a sign of
    # hostility; from SSH_SEUIL_HOSTILE attempts on unknown accounts or on root, they are (2.191).
    if [[ "${SSH_IP:-}" == "$ip" ]]; then
        if (( SSH_ESSAIS >= SSH_SEUIL_SCORE )); then
            score=$((score+1)); motifs+=("$SSH_ESSAIS tentatives de connexion SSH (journal sshd)")
            indice "$ok Connexions SSH : $SSH_ESSAIS tentatives (seuil : $SSH_SEUIL_SCORE)"
            # 2.191: many attempts on unknown accounts or on root: a strong sign of hostility, without another point
            if (( SSH_HOSTILES >= SSH_SEUIL_HOSTILE )); then hostile=$((hostile+1)); SIGNE_FORT=1; fi
        else
            echo "      $no Connexions SSH : $SSH_ESSAIS tentative(s) (seuil : $SSH_SEUIL_SCORE)"
        fi
        if (( SSH_REUSSIES > 0 )); then
            score=$((score+2)); motifs+=("connexion SSH réussie ($SSH_REUSSIES)")
            indice "$ok Connexion SSH RÉUSSIE : $SSH_REUSSIES (+2)"
        fi
    fi
    echo
    # Indications (outside the score): session open in the back office, URL repeated in a loop.
    local n_bo top_n top_u logins=""
    n_bo=$(printf '%s\n' "$urls" | tr '\001' '\n' | awk '$2 ~ /^\/(web\/(dataset|action|webclient)|mail\/|discuss\/|bus\/)/ { s += $1 } END { print s + 0 }')
    read -r top_n top_u < <(printf '%s\n' "$urls" | tr '\001' '\n' | sed '/^$/d' | sort -t x -k1,1nr | awk '$4 == "" && !vu++ { print $1, $2 }' | sed 's/x / /') || true      # 2.189: not a group of different URLs
    top_n=${top_n:-0}
    charger_logins
    logins=$(logins_odoo "$ip")
    if [[ "${APP_NAME:-odoo}" != "odoo" ]]; then
        n_bo=0                                # 2.182: /web/dataset, /mail/, /bus/ are calls of the Odoo back office
    elif [[ -n "$logins" ]]; then
        echo "      ${C_GREEN}[i] Connectée à Odoo avec un compte (journal et sessions, 100 jours) :${C_RESET}"
        printf '%s\n' "$logins" | sed 's/^/            /'
    elif [[ -n "$LOGINS_TABLE" ]]; then       # 2.91: the reliable answer to "which logged-in user already used this address"
        echo "      [i] Aucun compte Odoo ne s'est connecté DEPUIS cette adresse (journal d'Odoo, 100 jours, $(printf '%s\n' "$LOGINS_TABLE" | grep -c .) connexions lues)."
    else
        echo "      [i] Connexions Odoo depuis cette adresse : journal d'Odoo vide ou illisible (lancer en root sur le serveur)."
    fi
    # 2.65 : --investigate identifie aussi les comptes Odoo ACTIFS pendant les requêtes de l'IP (base PostgreSQL, lecture seule).
    # 2.72: only when the address asked for a page that needs a session (login, back office, chat, customer account): Odoo does not record the
    # address of a session, so the list is a time coincidence, and for a robot that only reads public pages it designates members wrongly.
    local n_session=0
    if [[ -n "$INVESTIGATE_IP" && "${APP_NAME:-odoo}" == "odoo" ]]; then       # 2.182: the accounts are read in the database of Odoo
        n_session=$(printf '%s\n' "$urls" | tr '\001' '\n' | awk '$2 ~ /^(\/[a-z][a-z](_[A-Z][A-Z])?)?\/(web(\/(login|session|dataset|action|webclient|signup|reset_password)|[?#]|$)|odoo([\/?#]|$)|my([\/?#]|$)|mail\/|discuss\/|bus\/|websocket|longpolling)/ { s += $1 } END { print s + 0 }') || n_session=0
        if [[ -n "$logins" ]]; then
            :                              # 2.210: the account is known: no list of the members active at the same time
        elif (( n_session > 0 )); then
            comptes_bd_ip "$ip"
        else
            echo "      [i] Comptes Odoo actifs pendant ces requêtes : non recherchés (aucune page de connexion, de compte client ni du back-office demandée :"
            echo "          rien ne relie cette adresse à une session ; Odoo ne note pas l'adresse IP des sessions)."
            echo
        fi
    fi
    if (( n_bo >= 20 )); then
        echo "      ${C_GREEN}[i] Session ouverte dans le back-office : $n_bo appels internes (/web/dataset, /mail…) — un utilisateur"
        echo "          CONNECTÉ, pas un robot anonyme : vérifier de qui il s'agit avant tout bannissement.${C_RESET}"
    fi
    if (( total > 0 && top_n >= 100 && top_n * 2 >= total )); then
        echo "      ${C_YELLOW}[i] Répétition : $(( top_n * 100 / total )) % des requêtes sur une seule URL ($top_n x $top_u) —"
        echo "          plutôt une boucle d'un module ou d'un onglet resté ouvert qu'une attaque ; voir la console du navigateur${C_RESET}"
        echo "          ${C_YELLOW}de cet utilisateur (outils de développement, onglet Réseau).${C_RESET}"
    fi

    # Coherence check: the address must be the one that was investigated. A change would mean that the evidence and the
    # verdict below concern another address: no verdict then, and the lines "to verify" use the address that was asked for.
    if [[ "$ip" != "$ip_depart" ]]; then
        ENQUETE_INCOHERENTE=1
        echo "      ${C_RED}[FAIL] Enquête incohérente : l'adresse a changé pendant l'analyse ($ip_depart -> $ip). Aucun verdict : à relancer.${C_RESET}"
        ip="$ip_depart"
    fi
    echo "      Pour vérifier soi-même :"
    echo "        host $ip"
    echo "        zgrep -F \"$ip \" /var/log/nginx/*access.log* | awk -F'\"' '{print \$6}' | sort | uniq -c"
    echo

    # 2.78: the facts of the investigation, for the advice (recommander) printed by --investigate after this function.
    score_brut=$score
    (( score > 7 )) && score=7          # 2.102: the scale stays N/7 (read as "Score N/7" by --ban, --unban-check, app-log-live.py)
    INV_IP="$ip"; INV_TOTAL="$total"; INV_SCORE="$score"; INV_HOSTILE="$hostile"; INV_ENGINE="$verified_engine"; INV_LOGINS="$logins"
    INV_SWEEP="${INV_SWEEP:-0}"
    INV_FAMS="$fams"; INV_UAS="$uas"; INV_URLS="$urls"; INV_NSCRIPT="$nscript"; INV_MAXP="$maxp"; INV_NPROBE="$nprobe"; INV_NERR="$nerr_hostile"
    INV_NCA="$n_ca"; INV_PTR="$ptr"; INV_MOTIFS="$(printf '%s ; ' "${motifs[@]}")"; INV_MOTIFS="${INV_MOTIFS% ; }"; INV_NSESSION="${n_session:-0}"
    INV_MOTIFS_LISTE=("${motifs[@]}")
    local blocked prot
    if prot=$(protected_ip_reason "$ip"); then
        echo "      ${C_GREEN}→ Score $score/7 — IP protégée ($(printf '%s\n' "$prot" | head -1)) : jamais proposée au bannissement.${C_RESET}"
        return 0
    fi
    if [[ -n "$logins" ]]; then
        local compte surveille
        compte=$(printf '%s\n' "$logins" | head -1 | cut -d' ' -f1)
        surveille=$(comptes_surveilles | grep -xF -- "$compte" || true)
        if [[ -n "$surveille" ]]; then
            echo "      ${C_YELLOW}→ Score $score/7 — connectée à Odoo avec le compte $compte, SOUS SURVEILLANCE : jamais bannie automatiquement ;${C_RESET}"
            echo "      ${C_YELLOW}  enquête sur le compte et toutes ses adresses : web-monitor.py --investigate-user $compte${C_RESET}"
        else
            echo "      ${C_GREEN}→ Score $score/7 — connectée à Odoo avec le compte $compte : un compte n'est pas une preuve de bonne foi,${C_RESET}"
            echo "      ${C_GREEN}  mais l'adresse n'est jamais proposée au bannissement ; activité du compte : web-monitor.py --investigate-user $compte${C_RESET}"
        fi
        return 0
    fi
    if [[ "$verified_engine" == "1" ]]; then
        echo "      → Score $score/7 — moteur vérifié, aucune action." | colorer_enquete
        return 0
    fi
    if robot_verifie "$ip" "$uas"; then
        echo "      → Score $score/7 - robot de Meta vérifié ($ROBOT_VERIFIE), pas de bannissement proposé." | colorer_enquete
        return 0
    fi
    if blocked=$(ip_already_blocked "$ip"); then
        echo "      → Score $score/7 — $blocked, aucune action nécessaire." | colorer_enquete
        return 0
    fi
    # Two families of clues: AUTOMATION (script tool, double identity, rented server) - a robot, often
    # legitimate or harmless (search robot, monitoring, aggregator) - and HOSTILITY (burst = abuse of
    # ressources, fichiers sensibles, erreurs en masse, faux moteur). Faux positif reel en PROD : 11.68.110.86, 3/7 avec
    # seulement des signes d'automatisation pour 3 visites de /events. Proposition de bannissement : seuil atteint ET
    # au moins un signe d'hostilite.
    # 2.105: the two lists name only the indicators that fired (they were fixed texts before, shown whatever the evidence).
    # Automation signs: burst, script tool, double identity, rented server. Everything else in motifs is a sign of hostility.
    local -a sig_hostile=() sig_auto=() sig_recid=()
    local motif_sig
    for motif_sig in "${motifs[@]}"; do
        case "$motif_sig" in
            rafale*|"outil de script"*|"double identité"*|"serveur loué"*) sig_auto+=("$motif_sig") ;;
            récidive*) sig_recid+=("$motif_sig") ;;      # 2.140: counted in the score, neither automation nor hostility
            *) sig_hostile+=("$motif_sig") ;;
        esac
    done
    local liste_hostile liste_auto
    liste_hostile=$(IFS='; '; printf '%s' "${sig_hostile[*]:-aucun}")
    liste_auto=$(IFS='; '; printf '%s' "${sig_auto[*]:-aucun}")
    echo "      Signes d'hostilité : $hostile ($liste_hostile)" | colorer_enquete
    echo "      Signes d'automatisation : ${#sig_auto[@]} ($liste_auto)" | colorer_enquete
    if (( ${#sig_recid[@]} > 0 )); then echo "      Récidive : ${sig_recid[0]} (compte dans le score, pas un signe d'hostilité)"; fi
    if (( score_brut > 7 )); then echo "      Score : $score_brut points pondérés, ramené à 7/7 (échelle fixe N/7 ; le seuil s'applique à 7)" | colorer_enquete; fi
    if (( score < BAN_THRESHOLD )); then
        echo "      → Score $score/7 (seuil de proposition : $BAN_THRESHOLD) — à surveiller, pas de bannissement proposé." | colorer_enquete
        return 0
    fi
    if (( hostile == 0 )); then
        echo "      ${C_GREEN}→ Score $score/7 — signes d'AUTOMATISATION seulement, aucun signe d'hostilité : robot probablement${C_RESET}"
        echo "      ${C_GREEN}  inoffensif (vérifier les URL demandées ci-dessus), pas de bannissement proposé.${C_RESET}"
        return 0
    fi
    # 2.212: same rule as the gate of --ban: a CDN node carries many visitors, its ban is never recommended (104.28.220.174, yuno, 2026-12-30).
    local cdn_nom
    reseau_lire "$ip" || true
    cdn_nom=$(cdn_noeud "$ip" "${ptr%% *}" "$RESEAU_ORG" "$RESEAU_NET")
    if [[ -n "$cdn_nom" ]]; then
        echo "      → Score $score/7 - adresse d'un CDN ($cdn_nom) : plusieurs visiteurs derrière elle, pas de bannissement proposé." | colorer_enquete
        return 0
    fi
    echo "      ${C_MAL}→ Score $score/7 : bannissement recommandé.${C_RESET}"
    PROP_RAISON="enquête $(date '+%Y-%m-%d %H:%M') : score $score/7, $hostile signes d'hostilité — $(printf '%s ; ' "${motifs[@]}")"
    PROP_RAISON="${PROP_RAISON% ; }"
    if [[ -n "$INVESTIGATE_IP" ]]; then INV_PROPOSER=1; return 0; fi      # 2.78: --investigate asks after its advice
    confirm_and_ban "$ip"
}

# Propose le bannissement permanent d'une IP (terminal + root, confirmation obligatoire ; Ctrl-C = non) ; hors
# terminal, --no-prompt ou sans root : affiche seulement la commande. Utilisee par la section [10] et par --fail2ban.
confirm_and_ban() {
    local ip="$1"
    if [[ "$NO_PROMPT" != "1" && -t 0 && -t 1 && "$EUID" -eq 0 ]]; then
        echo
        echo "      Conséquence : TOUT le trafic de $ip sera bloqué au pare-feu, immédiatement et jusqu'à un --unban"
        echo "      (un vrai visiteur derrière cette IP serait bloqué aussi)."
        echo "      Réversible : nginx-log-audit.sh --unban $ip"
        echo
        # Ctrl-C = "no" and the report continues (see demander_oui): a stop here would lose these lines, the position of
        # lecture du journal etant deja enregistree a ce stade.
        if demander_oui "      Bannir $ip maintenant ? [o/N] "; then
            local justif
            provenance_ip "$ip"
            demander_duree "      " "$(duree_ban_jours "$PROV_TYPE")"          # 2.185
            echo "      Justification (enregistrée avec la date et l'heure ; Entrée accepte la proposition) :"
            justif=$(demander_texte "      > " "${PROP_RAISON:-}")
            echo
            relancer_action --ban "$ip" --yes --ban-days "$DUREE_CHOISIE" --reason "${justif:-${PROP_RAISON:-}}"
        elif [[ "$DEMANDER_INTERROMPU" == "1" ]]; then
            echo "      (Ctrl-C : non banni, le rapport continue — plus tard : nginx-log-audit.sh --investigate $ip)"
        else
            echo "      Non banni."
        fi
        echo
    else
        echo "      Pour bannir (avec confirmation) : nginx-log-audit.sh --ban $ip"
    fi
}

# --- --unban-check : reevaluation d'un bannissement manuel avec la logique actuelle ---------------------------------
UNBAN_VERDICT=""
readonly UNBAN_SUMMARY_MIN=5
UNBAN_SUMMARY=()
# sqli_hits_ip IP : number of lines of the full history (INV_SRC) from this address that match SQLI_RE (encoded or not).
sqli_hits_ip() {
    [[ -r "${INV_SRC:-/nonexistent}" ]] || { echo 0; return 0; }
    awk -v ip="$1" '$1 == ip' "$INV_SRC" | grep -Eic -- "$SQLI_RE" || true
}

# proposer_levee IP RAISON : asks (terminal, root, no --no-prompt) whether to lift the ban of IP now; UNBAN_VERDICT becomes "levé" when it is lifted.
proposer_levee() {
    local ip="$1" raison="$2"
    if [[ "$NO_PROMPT" != "1" && -t 0 && -t 1 && "$EUID" -eq 0 ]]; then
        if demander_oui "      Lever le bannissement de $ip maintenant ? [o/N] "; then
            NGINX_LOG_AUDIT_UNBAN_SCOPE=manual relancer_action --unban "$ip" --yes --reason "réévaluation (--unban-check) : $raison"
            UNBAN_VERDICT="levé"
        elif [[ "$DEMANDER_INTERROMPU" == "1" ]]; then
            echo "      (Ctrl-C : bannissement conservé, la réévaluation continue)"
        else
            echo "      Bannissement conservé."
        fi
    else
        echo "      Pour lever (avec confirmation) : nginx-log-audit.sh --unban $ip"
    fi
}

# --- Single source of the ban decisions (2.85) -----------------------------------------------------------------------------
# verdict_par_enquete IP : runs nginx-log-audit.sh --investigate IP --no-prompt (this program, in a sub-process, in French) and keeps its result:
# the SAME code, the same logs (site, rotations, blocked-probes.log, catch-all), the same RDAP, CrowdSec and fail2ban data and the same verdict
# engine (recommander) as a person who types --investigate. --unban-check and --unban-recommended no longer have a logic of their own (it gave 0/7 and
# "LEVER" where --investigate gave 3/7 and "BANNIR"). Sets ENQUETE_BLOC (block ANALYSE ET RECOMMANDATION), ENQUETE_VERDICT, ENQUETE_RAISON,
# ENQUETE_SCORE (N of N/7) and UNBAN_VERDICT: lever (LEVER LE BANNISSEMENT), garder (BANNIR, GARDER..., LAISSER À...), verifier (any other verdict),
# incoherente or trace (no verdict).
ENQUETE_BLOC=""; ENQUETE_VERDICT=""; ENQUETE_RAISON=""; ENQUETE_SCORE=""
# urls_suspectes_ip IP (2.90): the suspicious URLs that may have caused the ban, to confirm the verdict by eye: pages REFUSED by nginx
# (blocked-probes.log), sensitive pages in the site log, pages asked at the catch-all sensor. "<count>x <page> (<code>) [<source>]", most frequent first.
urls_suspectes_ip() {
    local ip="$1" ipre site="" f
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    {
        urls_refusees "$ip" 6 | awk -F'\t' '{ printf "%d\t%s [nginx]\n", $1, $2 }'
        site="${NGINX_TOOLS_BATCH_CACHE:-}/access.sel"
        # 2.141: without the shared read (every address came from the cache), the site logs are read for this address.
        if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -r "$site" ]]; then cat -- "$site"
        else lire_chrono "${ORIG_ACCESS_LOG:-$ACCESS_LOG}"* 2>/dev/null | { grep -E "^$ipre " || true; }
        fi | SENSITIVE_RE="$SENSITIVE_RE" awk -v ip="$ip" '$1 == ip { u = $7; sub(/\?.*/, "", u); if (u ~ ENVIRON["SENSITIVE_RE"]) c[u " (" $9 ")"]++ }
                END { for (k in c) printf "%d\t%s [site]\n", c[k], k }'
        lire_chrono /var/log/nginx/*catchall*.log* 2>/dev/null | { grep -E "^$ipre " || true; } \
            | awk '{ u = $7; sub(/\?.*/, "", u); c[u " (" $9 ")"]++ } END { for (k in c) printf "%d\t%s [catch-all]\n", c[k], k }'
    } | sort -t"$(printf '\t')" -k1,1nr -k2,2 | awk -F'\t' 'NR <= 8 { printf "%dx %s\n", $1, $2 }'
}

# traces_fail2ban_ip IP (2.141): the detections and bans of the address in fail2ban.log and its rotations, one line per jail:
# "<jail> : N détections, M bannissements (first date -> last date)". Shown with the suspicious URLs before a ban or lift question.
traces_fail2ban_ip() {
    local ip="$1" ipre
    ipre=$(printf '%s' "$ip" | sed 's/[.]/\\./g')
    lire_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"* 2>/dev/null | { grep -E "\] (Ban|Found) $ipre( |$)" || true; } | awk '
        { if (match($0, /\[[^]]+\] (Ban|Found) /)) {
              s = substr($0, RSTART, RLENGTH); j = s; sub(/^\[/, "", j); sub(/\].*/, "", j)
              if (!(j in J)) { J[j] = 1; ordre[++n] = j; prem[j] = $1 }
              dern[j] = $1
              if (s ~ /Ban $/) b[j]++; else f[j]++ } }
        END { for (i = 1; i <= n; i++) { j = ordre[i]
                  printf "%s : %d détections, %d bannissements (%s", j, f[j] + 0, b[j] + 0, prem[j]
                  if (dern[j] != prem[j]) printf " -> %s", dern[j]
                  print ")" } }'
}
# afficher_justification IP (2.141): what is shown right before a ban or lift question, to confirm the verdict by eye: the reason
# kept by the investigation, the suspicious URLs and the fail2ban traces. [ATTN] when none of them was found.
afficher_justification() {
    local ip="$1" traces
    echo "${C_BOLD}Justification du verdict pour $ip :${C_RESET}"
    echo "      verdict : ${VERDICT_OF[$ip]:-aucun}, score ${SCORE_OF[$ip]:-?}/7" | colorer_enquete
    [[ -n "${RAISON_OF[$ip]:-}" ]] && echo "      raison retenue par l'enquête : ${RAISON_OF[$ip]}" | colorer_enquete
    echo "${C_BOLD}URL suspectes à l'origine du bannissement (pour confirmer le verdict) :${C_RESET}"
    if [[ -n "${URLS_OF[$ip]:-}" ]]; then printf '%s\n' "${URLS_OF[$ip]}" | sed 's/^/      /' | colorer_enquete all; else echo "      aucune URL suspecte retrouvée dans les journaux conservés (site, refus de nginx, capteur catch-all)"; fi
    traces=$(traces_fail2ban_ip "$ip")
    echo "${C_BOLD}Traces dans fail2ban.log (détections et bannissements par jail) :${C_RESET}"
    if [[ -n "$traces" ]]; then printf '%s\n' "$traces" | sed 's/^/      /' | colorer_enquete; else echo "      aucune trace dans les journaux de fail2ban conservés"; fi
    if [[ -z "${URLS_OF[$ip]:-}" && -z "$traces" && -z "${RAISON_OF[$ip]:-}" ]]; then
        echo "      ${C_YELLOW}[ATTN]${C_RESET} aucune preuve retrouvée : vérifier avec nginx-log-audit.sh --investigate $ip --refresh avant de répondre."
    fi
}

lire_enquete() {      # lire_enquete IP SORTIE RESUME: reads the output and the RÉSUMÉ line of one --investigate run
    local ip="$1" sortie="$2" resume="$3" ligne
    ENQUETE_SORTIE=$(sed -n '/ENQU.TE SUR /,$p' "$sortie")          # 2.89: the whole result of --investigate, shown before a question
    [[ -n "$ENQUETE_SORTIE" ]] || ENQUETE_SORTIE=$(cat "$sortie")
    ENQUETE_BLOC=$(sed -n '/ANALYSE ET RECOMMANDATION/,$p' "$sortie" | sed '1d' | sed '/^[[:space:]]*$/d')
    # 2.126: the full report of a real investigation is kept in the results table, to be shown from the cache later.
    # Not for a cached answer, not for an incoherent investigation (its verdict is not recorded).
    if [[ -r "$RESULTATS_PY" ]] && command -v python3 >/dev/null 2>&1 && grep -q 'ANALYSE ET RECOMMANDATION' "$sortie" \
        && ! grep -q 'résultat en cache' "$sortie" && ! grep -q 'Enquête incohérente' "$sortie"; then
        python3 "$RESULTATS_PY" --save-report "$ip" "$sortie" >/dev/null 2>&1 || true
    fi
    ligne=$(grep -F "|$ip|" "$resume" | tail -1) || ligne=""
    ENQUETE_VERDICT=""; ENQUETE_RAISON=""; ENQUETE_SCORE=""
    IFS='|' read -r _ _ ENQUETE_VERDICT ENQUETE_RAISON _ ENQUETE_SCORE <<< "$ligne"
    case "$ENQUETE_VERDICT" in
        "LEVER LE BANNISSEMENT") UNBAN_VERDICT="lever" ;;
        BANNIR|"GARDER LE BANNISSEMENT"|"LAISSER À FAIL2BAN"|"LAISSER À CROWDSEC") UNBAN_VERDICT="garder" ;;
        "") if grep -q "Enquête incohérente" "$sortie"; then UNBAN_VERDICT="incoherente"; else UNBAN_VERDICT="trace"; fi ;;
        *) UNBAN_VERDICT="verifier" ;;
    esac
}
verdict_par_enquete() {
    local ip="$1" resume sortie d
    for d in ${ENQUETES_PRETES[@]+"${ENQUETES_PRETES[@]}"}; do
        if [[ -e "$d/out.$ip" ]]; then lire_enquete "$ip" "$d/out.$ip" "$d/res.$ip"; return 0; fi        # 2.136: already made by this run
    done
    local -a args=(--investigate "$ip" --no-prompt)
    [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && args=("$ENV" "${args[@]}")
    [[ -n "$APP_FORCE" ]] && args+=(--app "$APP_FORCE")
    resume=$(mktemp); sortie=$(mktemp)
    if ! cache_enquete "$ip" "$sortie" "$resume"; then
        INV_RESUME_FILE="$resume" NGINX_TOOLS_LANG=fr bash "$SELF_PATH" "${args[@]}" > "$sortie" 2>&1 || true
    fi
    lire_enquete "$ip" "$sortie" "$resume"
    rm -f "$resume" "$sortie"
}

# --- 2.88: batch of investigations (--unban-recommended) --------------------------------------------------------------
# Before: every address started a full --investigate that decompressed all the logs, read the Odoo journal for 100 days (up to 60 s) and
# queried the network one step after the other: about 20 s per address. Now: (1) the logs and the Odoo logins are read ONCE for all the
# addresses (lot_preparer, shared through NGINX_TOOLS_BATCH_CACHE), (2) the investigations run in parallel (NGINX_TOOLS_JOBS, 4 at most
# by default), (3) the verdict is the same since each investigation still runs the same code on the lines of its own address.
LOT_DIR=""
LOT_PREUVES=0
LOT_PRETE=0           # 1: the folder belongs to the caller (--ban), never removed here
# 2.196: apps/nginx-log-scan (Rust, static executable) reads every log ONCE for all these extracts, several files at the same time. It only
# extracts: the score, the verdict and the bans stay here. Without it (other processor, apps/ without it, NGINX_TOOLS_LOG_SCAN=off) or if it fails,
# awk reads the logs as before: slower, same result.
scan_programme() {    # path of the executable for this processor; 1 when it cannot run here
    local p="${NGINX_TOOLS_LOG_SCAN:-$SCRIPT_DIR/apps/nginx-log-scan/bin/nginx-log-scan-$(uname -m)}"
    if [[ "$p" == off || ! -x "$p" ]] || ! "$p" --version >/dev/null 2>&1; then return 1; fi
    printf '%s' "$p"
}
lot_travaux() {       # files or investigations at the same time: NGINX_TOOLS_JOBS, otherwise the number of processors, 4 at most
    local jobs="${NGINX_TOOLS_JOBS:-}"
    if ! [[ "$jobs" =~ ^[0-9]+$ ]] || (( jobs < 1 )); then
        jobs=$(nproc 2>/dev/null || echo 2); if (( jobs > 4 )); then jobs=4; fi; if (( jobs < 1 )); then jobs=1; fi
    fi
    if (( jobs > 64 )); then jobs=64; fi
    echo "$jobs"
}
scan_plan() {         # scan_plan KIND OUTPUT < files, one per line: adds them to the plan; the output exists even without any file
    if [[ "$2" != "-" ]]; then : > "$LOT_DIR/$2"; fi
    K="$1" O="$2" awk 'NF { print ENVIRON["K"] "\t" ENVIRON["O"] "\t" $0 }' >> "$LOT_DIR/plan.tsv"
}
scan_chrono() {       # scan_chrono FILE...: the extract that lire_chrono FILE... will read
    # shellcheck disable=SC2012  # names of log files (no spaces), same order as lire_chrono
    { ls -1tr -- "$@" 2>/dev/null || true; } | scan_plan mention "chrono.$(chrono_cle "$@")"
}
lot_scan() {          # writes all the extracts of lot_preparer in one read; 1 when awk must do it
    local bin n_catchall
    bin=$(scan_programme) || return 1
    : > "$LOT_DIR/plan.tsv"; : > "$LOT_DIR/periode.sel"; : > "$LOT_DIR/bloc.tsv"; : > "$LOT_DIR/site.sel"; : > "$LOT_DIR/site.tsv"
    scan_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"*
    if compgen -G "/var/log/nginx/*catchall*.log*" >/dev/null; then scan_chrono /var/log/nginx/*catchall*.log*; fi
    if compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null; then scan_chrono /var/log/nginx/blocked-probes.log*; fi
    if journal_serveur_defaut; then scan_chrono /var/log/nginx/access.log*; fi
    journaux_site_lister
    if (( ${#JOURNAUX_SITE[@]} > 0 )); then scan_chrono "${JOURNAUX_SITE[@]}"; fi
    journal_rotations "${ORIG_ACCESS_LOG:-$ACCESS_LOG}" | scan_plan first access.sel
    if [[ -n "$CATCHALL_LOG" ]]; then journal_rotations "$CATCHALL_LOG" | scan_plan first catchall.tmp; fi
    if [[ -n "${ERROR_LOG:-}" ]]; then journaux_erreurs | scan_plan limit limites.sel; fi
    # shellcheck disable=SC2012  # same lists and same order as lot_preparer and lot_indices
    { ls -1tr -- /var/log/nginx/*access.log* /var/log/nginx/*catchall*.log* 2>/dev/null || true; } | scan_plan block -
    # shellcheck disable=SC2012
    { ls -1tr -- /var/log/nginx/*access.log* 2>/dev/null || true; } | scan_plan site -
    scan_lister "$LOT_DIR"
    if ! "$bin" --plan "$LOT_DIR/plan.tsv" --addresses "$LOT_DIR/ips.txt" --output "$LOT_DIR" --split --jobs "$(lot_travaux)" > "$LOT_DIR/scan.tsv" 2> "$LOT_DIR/scan.err"; then
        progres "nginx-log-scan en échec : lecture par awk, plus lente ($(tail -n 1 "$LOT_DIR/scan.err" 2>/dev/null))"
        rm -f "$LOT_DIR"/chrono.* "$LOT_DIR"/*.sel "$LOT_DIR"/*.tsv "$LOT_DIR/catchall.tmp"
        return 1
    fi
    if [[ -e "$LOT_DIR/catchall.tmp" ]]; then         # as below: "#" tells "no request from this address" from "no sensor log"
        n_catchall=$(awk -F'\t' '$1 == "catchall.tmp" { n = $3 } END { print n + 0 }' "$LOT_DIR/scan.tsv")
        if (( n_catchall > 0 )); then { cat -- "$LOT_DIR/catchall.tmp"; echo '#'; } > "$LOT_DIR/catchall.sel"; fi
        rm -f "$LOT_DIR/catchall.tmp"
    fi
    progres "Journaux lus une fois par nginx-log-scan : $(cut -f3 "$LOT_DIR/plan.tsv" | sort -u | wc -l) fichiers"
}
lot_chrono() {        # lot_chrono FILE...: keeps in the cache the lines of lire_chrono FILE... that mention one of the addresses
    local cle
    cle=$(chrono_cle "$@")
    lire_chrono "$@" 2>/dev/null | { grep -F -f "$LOT_DIR/ips.txt" || true; } > "$LOT_DIR/chrono.$cle"
}
# lot_indices (2.186): the values of indices_complementaires for all the addresses, in one read of the site logs: indices.IP, same key=value lines.
lot_indices() {
    local ip per debut fin ua
    if [[ "${1:-}" == scan ]]; then        # 2.196: site.sel and site.tsv are written; only the values of the address itself are left (same awk)
        while IFS=$'\t' read -r ip _; do
            { lot_extrait "$LOT_DIR" site.sel "$ip" | indices_calcul "$ip" 0 9 || true; } > "$LOT_DIR/seul.$ip"
        done < "$LOT_DIR/site.tsv"
        lot_indices_ecrire < "$LOT_DIR/site.tsv"
        return 0
    fi
    : > "$LOT_DIR/fenetres.tsv"
    while IFS= read -r ip; do
        per=$(periode_activite "$ip" < /dev/null) || per=""
        IFS=$'\t' read -r _ debut fin _ <<< "$(printf '%s\n' "$per" | grep "^S" || true)"
        [[ -n "$debut" && -n "$fin" ]] || continue
        printf '%s\t%s\t%s\n' "$ip" "${debut//[!0-9]/}" "${fin//[!0-9]/}" >> "$LOT_DIR/fenetres.tsv"
    done < "$LOT_DIR/ips.txt"
    [[ -s "$LOT_DIR/fenetres.tsv" ]] || { : > "$LOT_DIR/indices.ok"; return 0; }
    lire_chrono /var/log/nginx/*access.log* 2>/dev/null | awk -v ips="$LOT_DIR/ips.txt" -v sel="$LOT_DIR/site.sel" -v grand="$LOT_DIR/site.court" '
        BEGIN { while ((getline l < ips) > 0) w[l] = 1; printf "" > sel; printf "" > grand
                split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); for (i = 1; i <= 12; i++) mois[M[i]] = sprintf("%02d", i) }
        $1 in w { print > sel }
        match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+/) {      # one short line per request: key, address, status, User-Agent
            s = substr($0, RSTART + 1, RLENGTH - 1)
            if (!(substr(s, 4, 3) in mois)) next
            code = $9 + 0; lip = $1
            n = split($0, q, "\"")
            printf "%s\t%s\t%d\t%s\n", substr(s, 8, 4) mois[substr(s, 4, 3)] substr(s, 1, 2) substr(s, 13, 2) substr(s, 16, 2) substr(s, 19, 2), lip, code, (n >= 6 ? q[6] : "") > grand
        }' || true
    # the values of the address itself: same code as for one address, on its own lines
    while IFS=$'\t' read -r ip debut fin; do
        { indices_calcul "$ip" "$debut" "$fin" < "$LOT_DIR/site.sel" || true; } > "$LOT_DIR/seul.$ip"
        if [[ ! -s "$LOT_DIR/seul.$ip" ]]; then rm -f "$LOT_DIR/seul.$ip"; continue; fi
        ua=$(sed -n 's/^ua=//p' "$LOT_DIR/seul.$ip")
        printf '%s\t%s\t%s\t%s\n' "$ip" "$debut" "$fin" "$ua"
    done < "$LOT_DIR/fenetres.tsv" > "$LOT_DIR/fenetres_ua.tsv"
    # the values of the whole site during the period of each address
    F="$LOT_DIR/fenetres_ua.tsv" awk -F'\t' '
        BEGIN { while ((getline l < ENVIRON["F"]) > 0) { n++; split(l, a, "\t"); ip[n] = a[1]; kd[n] = a[2]; kf[n] = a[3]; ua[n] = a[4]; if (n == 1 || a[2] < min) min = a[2]; if (a[3] > max) max = a[3] } }
        { if (!($4 in chr)) { chr[$4] = match($4, /Chrome\/[0-9]+/) ? substr($4, RSTART + 7, RLENGTH - 7) + 0 : 0; if (chr[$4] > chrome_max) chrome_max = chr[$4] } }
        $1 >= min && $1 <= max {
            for (i = 1; i <= n; i++) if ($1 >= kd[i] && $1 <= kf[i]) {
                if ($3 >= 500) f5[i]++; else if ($3 == 429) f429[i]++
                if ($4 == ua[i] && $2 != ip[i]) { req[i]++; if (!((i, $2) in vu)) { vu[i, $2] = 1; na[i]++ } }
            }
        }
        END { for (i = 1; i <= n; i++) printf "%s\t%d\t%d\t%d\t%d\t%d\n", ip[i], na[i], req[i], chrome_max, f5[i], f429[i] }' "$LOT_DIR/site.court" | lot_indices_ecrire
    rm -f "$LOT_DIR/site.court"
}
lot_indices_ecrire() {      # lot_indices_ecrire < address, other addresses, their requests, newest Chrome, 5xx, 429: writes indices.IP and indices.ok
    local ip n_ip chrome rob ra rf
    while IFS=$'\t' read -r ip n_ip chrome rob ra rf; do
        { printf 'ua_autres_ip=%s\nua_autres_req=%s\nchrome_max=%s\nfenetre_5xx=%s\nfenetre_429=%s\n' "$n_ip" "$chrome" "$rob" "$ra" "$rf"
          grep -E '^(chrome_ip|robots|r429_[a-z]+)=' "$LOT_DIR/seul.$ip"; } > "$LOT_DIR/indices.$ip"
    done
    rm -f "$LOT_DIR"/seul.*
    : > "$LOT_DIR/indices.ok"
}
# lot_journaux_systeme (2.186): the lines of the sshd journal that mention one of the addresses, in one journalctl for all.
lot_journaux_systeme() {
    command -v journalctl >/dev/null 2>&1 || return 0
    local motif
    motif=$(sed 's/[.]/\\./g' "$LOT_DIR/ips.txt" | paste -sd'|')
    progres "Tentatives SSH des $(wc -l < "$LOT_DIR/ips.txt") adresses (journal sshd)"
    if timeout --foreground 60 journalctl -u ssh.service -u sshd.service -q --no-pager -o short-iso --since "-100 days" -g "$motif" > "$LOT_DIR/ssh.tmp" 2>/dev/null \
        || [[ $? -eq 1 ]]; then mv "$LOT_DIR/ssh.tmp" "$LOT_DIR/ssh.sel"; fi        # 1 = no line found; anything else (time out): read again per address
}
lot_preparer() {      # lot_preparer IP...
    # 2.196: --ban gives its own folder (NGINX_TOOLS_LOT_DIR): it reads the extracts after the investigation, then removes the folder itself
    if [[ -n "${NGINX_TOOLS_LOT_DIR:-}" && -d "$NGINX_TOOLS_LOT_DIR" ]]; then LOT_DIR="$NGINX_TOOLS_LOT_DIR"; LOT_PRETE=1
    else LOT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/nginx-log-audit-lot.XXXXXX") || { LOT_DIR=""; return 0; }; fi
    trap 'ec=$?; lot_arreter; exit "$ec"' EXIT          # 2.89: keeps the exit code (a failing kill used to turn "exit 0" into code 123 and fire the ERR trap)
    printf '%s\n' "$@" > "$LOT_DIR/ips.txt"
    if (( $# == 1 )); then progres "Lecture unique des journaux pour $1"
    else progres "Lecture unique des journaux pour les $# adresses (partagée par toutes les enquêtes)"; fi
    if lot_scan; then lot_indices scan; else lot_lire_awk; fi
    lot_journaux_systeme
    # The site map (network) and the failed logins are read here for a batch only: one investigation reads them when it needs them.
    if [[ "${APP_NAME:-}" == "odoo" ]] && (( $# > 1 )); then        # one read of the site map, not one per address (Odoo builds it on each request)
        plan_site_lire
        printf '%s\n%s\n%s\n' "$PLAN_SITE_TOTAL" "$PLAN_SITE_BAD" "$PLAN_SITE_ETAT" > "$LOT_DIR/plan_site"
    fi
    charger_logins
    printf '%s\n' "$LOGINS_TABLE" > "$LOT_DIR/logins.tsv"
    : > "$LOT_DIR/logins.ok"
    if (( $# > 1 || LOT_PRETE == 1 )); then
        charger_echecs
        printf '%s\n' "$ECHECS_TABLE" > "$LOT_DIR/echecs.tsv"
    fi
    : > "$LOT_DIR/lot.ok"
    export NGINX_TOOLS_BATCH_CACHE="$LOT_DIR"
}
lot_lire_awk() {      # the extracts of lot_preparer without nginx-log-scan
    lot_chrono "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"*
    if compgen -G "/var/log/nginx/*catchall*.log*" >/dev/null; then lot_chrono /var/log/nginx/*catchall*.log*; fi
    if compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null; then lot_chrono /var/log/nginx/blocked-probes.log*; fi
    merge_all_rotations "${ORIG_ACCESS_LOG:-$ACCESS_LOG}" "$LOT_DIR/access.all" > /dev/null 2>&1 || true
    { grep -F -f "$LOT_DIR/ips.txt" "$LOT_DIR/access.all" || true; } > "$LOT_DIR/access.sel"
    rm -f "$LOT_DIR/access.all"
    if [[ -n "$CATCHALL_LOG" ]]; then
        merge_all_rotations "$CATCHALL_LOG" "$LOT_DIR/catchall.all" > /dev/null 2>&1 || true
        if [[ -s "$LOT_DIR/catchall.all" ]]; then
            { grep -F -f "$LOT_DIR/ips.txt" "$LOT_DIR/catchall.all" || true; echo '#'; } > "$LOT_DIR/catchall.sel"
        fi
        rm -f "$LOT_DIR/catchall.all"
    fi
    # 2.136: the counts of bloc_env_check (other addresses of the same /24 block, requests to .env) for the blocks of these addresses,
    # in one pass: each investigation used to read every access and catch-all log again (archives included) for this check alone.
    # 2.186: the same pass keeps the lines of the addresses for periode_activite and indices_complementaires, which read every log again.
    awk -F. 'NF == 4 && $0 ~ /^[0-9.]+$/ { print $1 "." $2 "." $3 "." }' "$LOT_DIR/ips.txt" | sort -u > "$LOT_DIR/blocs.txt"
    progres "Comptage des adresses voisines (blocs /24)"
    lire_chrono /var/log/nginx/*access.log* /var/log/nginx/*catchall*.log* 2>/dev/null | awk -v blocs="$LOT_DIR/blocs.txt" -v ips="$LOT_DIR/ips.txt" -v sel="$LOT_DIR/periode.sel" '
        BEGIN { while ((getline l < blocs) > 0) b[l] = 1; while ((getline l < ips) > 0) w[l] = 1; printf "" > sel }
        { if ($1 in w) print > sel }
        $1 ~ /^[0-9.]+$/ { k = $1; sub(/[0-9]+$/, "", k); if (k in b) { tot[$1]++; if (index(tolower($7), "/.env") > 0) env[$1]++ } }
        END { for (a in tot) printf "%s\t%d\t%d\n", a, tot[a], env[a] + 0 }' > "$LOT_DIR/bloc.tsv" 2>/dev/null || true
    lot_indices
    if [[ -n "${ERROR_LOG:-}" ]]; then
        limites_lignes | { LC_ALL=C grep -F -f "$LOT_DIR/ips.txt" || true; } > "$LOT_DIR/limites.sel"
    fi
    # 2.196: read by the evidence of --ban only (LOT_PREUVES, set before a series of bans): one more read, useless for the investigations
    journaux_site_lister
    if [[ "$LOT_PREUVES" == "1" ]] && (( ${#JOURNAUX_SITE[@]} > 0 )); then lot_chrono "${JOURNAUX_SITE[@]}"; fi
}
lot_arreter() {       # EXIT trap: stops the investigations still running and removes the shared folder; never fails
    local p
    for p in $(jobs -p 2>/dev/null); do kill "$p" 2>/dev/null || true; done
    [[ -n "${LOT_DIR:-}" && "$LOT_PRETE" != "1" ]] && rm -rf "$LOT_DIR" 2>/dev/null
    [[ -n "${REVUE_LOT:-}" ]] && rm -rf "$REVUE_LOT" 2>/dev/null
    return 0
}
lot_nettoyer() {
    unset NGINX_TOOLS_BATCH_CACHE
    [[ -n "$LOT_DIR" ]] && rm -rf "$LOT_DIR"
    LOT_DIR=""
}
# enqueter_lot IP...: runs the investigations in parallel; output and RÉSUMÉ line of each in $LOT_DIR/out.IP and $LOT_DIR/res.IP
enqueter_lot() {
    local jobs ip n=0 total=$#
    local -a args
    jobs=$(lot_travaux)
    for ip in "$@"; do
        n=$((n + 1))
        while (( $(jobs -rp | wc -l) >= jobs )); do wait -n 2>/dev/null || true; done
        progres "Enquête $n/$total : $ip (nginx-log-audit.sh --investigate)"
        args=(--investigate "$ip" --no-prompt)
        [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && args=("$ENV" "${args[@]}")
        [[ -n "$APP_FORCE" ]] && args+=(--app "$APP_FORCE")
        [[ "$VERBOSE" == "1" ]] && args+=(--verbose)
        : > "$LOT_DIR/res.$ip"
        ( INV_RESUME_FILE="$LOT_DIR/res.$ip" NGINX_TOOLS_LANG=fr bash "$SELF_PATH" "${args[@]}" > "$LOT_DIR/out.$ip" 2>&1 || true ) &
    done
    progres "Attente des dernières enquêtes (jusqu'à $jobs en parallèle)"
    wait || true
}

# --- Verdict de --unban-check pour UNE adresse bannie (sortie sur stdout, verdict dans UNBAN_VERDICT) ---------------
# 2.85: the verdict is the one of --investigate (verdict_par_enquete); this function only displays it and offers the lift.
evaluer_bannissement() {
    local ip="$1"
    UNBAN_VERDICT=""
    verdict_par_enquete "$ip"
    # 2.116, 2.174: the score value is coloured (couleur_score; no colour when redirected).
    local sc_couleur
    sc_couleur=$(couleur_score "${ENQUETE_SCORE:-}")
    echo "  ▶ ${C_YELLOW}$ip${C_RESET} — enquête de nginx-log-audit.sh --investigate (score ${sc_couleur}${ENQUETE_SCORE:-?}${C_RESET}/7)"
    if [[ -n "$ENQUETE_BLOC" ]]; then
        printf '%s\n' "$ENQUETE_BLOC" | sed 's/^/   /' | colorer_enquete
    else
        echo "     (enquête sans verdict : nginx-log-audit.sh --investigate $ip --no-prompt)"
    fi
    case "$UNBAN_VERDICT" in
        lever)
            echo "      ${C_GREEN}→ Levée RECOMMANDÉE : ${ENQUETE_RAISON%% ; *}.${C_RESET}"
            echo "        (Gardez-le si vous l'aviez banni pour une raison connue qui n'apparaît pas dans ces journaux.)"
            proposer_levee "$ip" "${ENQUETE_RAISON%% ; *}" ;;
        garder) echo "      ${C_RED}→ Bannissement JUSTIFIÉ (verdict : $ENQUETE_VERDICT) — le garder.${C_RESET}" ;;
        verifier) echo "      ${C_YELLOW}→ À VÉRIFIER (verdict : $ENQUETE_VERDICT) : décision manuelle, voir le détail : nginx-log-audit.sh --investigate $ip${C_RESET}" ;;
        incoherente) echo "      ${C_YELLOW}→ Aucun verdict : enquête incohérente, à relancer (nginx-log-audit.sh --investigate $ip).${C_RESET}" ;;
        *) echo "      Réévaluation impossible : décision manuelle (--unban $ip pour lever)." ;;
    esac
}

# enquetes_compactes IP... (2.80, section 6 of --unban-check; 2.81, also used by --unban-recommended): runs nginx-log-audit.sh --investigate for each
# address (this program, --no-prompt), shows only its block ANALYSE ET RECOMMANDATION, then a summary table and the commands to run. At most
# UNBAN_CHECK_INVESTIGATIONS addresses (20 by default). 2.81: ENQUETE_VERDICT_OF[ip] keeps the verdict of each investigation; ENQUETES_TITRE
# replaces the title and ENQUETES_SANS_COMMANDES=1 hides the final commands (the caller acts by itself).
enquetes_compactes() {
    local -a ips=("$@") args
    local max="${UNBAN_CHECK_INVESTIGATIONS:-20}" resume ip sortie bloc ligne verdict raison i=0 cmds cache_fichier d pret
    declare -gA ENQUETE_VERDICT_OF=()
    echo
    echo "${C_BOLD}${ENQUETES_TITRE:-6) Enquêtes sur ces bannissements (lancées par ce programme : verdict et recommandation de --investigate)}${C_RESET}"
    if (( ${#ips[@]} > max )); then
        echo "   ${C_YELLOW}[i]${C_RESET} ${#ips[@]} adresses : les $max premières seulement (UNBAN_CHECK_INVESTIGATIONS) ; les autres : commandes de la section 5."
        ips=("${ips[@]:0:$max}")
    fi
    resume=$(mktemp)
    for ip in "${ips[@]}"; do
        i=$((i + 1))
        progres "Enquête $i/${#ips[@]} : $ip (nginx-log-audit.sh --investigate)"
        args=(--investigate "$ip" --no-prompt)
        [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && args=("$ENV" "${args[@]}")
        [[ -n "$APP_FORCE" ]] && args+=(--app "$APP_FORCE")
        # French output whatever the display language: the block is found by its French title, then translated with the rest of this output.
        # 2.136: an investigation made a moment ago by this run (section 1 of --unban-check) is shown again, not redone;
        # an incoherent one (the address changed during it) is redone.
        pret=""
        for d in ${ENQUETES_PRETES[@]+"${ENQUETES_PRETES[@]}"}; do
            if [[ -e "$d/out.$ip" ]] && ! grep -q 'Enquête incohérente' "$d/out.$ip"; then pret="$d"; break; fi
        done
        cache_fichier=$(mktemp)
        if [[ -n "$pret" ]]; then
            sortie=$(cat "$pret/out.$ip"); cat "$pret/res.$ip" >> "$resume" 2>/dev/null || true
        elif cache_enquete "$ip" "$cache_fichier" "$resume"; then
            sortie=$(cat "$cache_fichier")
        else
            sortie=$(INV_RESUME_FILE="$resume" NGINX_TOOLS_LANG=fr bash "$SELF_PATH" "${args[@]}" 2>&1) || true
        fi
        rm -f "$cache_fichier"
        bloc=$(printf '%s\n' "$sortie" | sed -n '/ANALYSE ET RECOMMANDATION/,$p' | sed '1d')
        echo "   ${C_YELLOW}▶ $ip${C_RESET}"
        if [[ -n "$bloc" ]]; then
            printf '%s\n' "$bloc" | sed '/^[[:space:]]*$/d' | sed 's/^/   /' | colorer_enquete
        else
            echo "     (enquête sans verdict : nginx-log-audit.sh --investigate $ip --no-prompt)"
        fi
    done
    echo
    echo "   Synthèse :"
    printf '     %-40s %-30s %s\n' "IP" "Verdict" "Raison principale"
    for ip in "${ips[@]}"; do
        ligne=$(grep -F "|$ip|" "$resume" | tail -1)
        IFS='|' read -r _ _ verdict raison _ <<< "$ligne"
        # shellcheck disable=SC2034  # 2.81: kept per investigated address for the verdict summary; no reader in this version
        ENQUETE_VERDICT_OF["$ip"]="$verdict"
        printf '     %-40s %-30s %s\n' "$ip" "${verdict:-(enquête incomplète)}" "$(printf '%s' "${raison%% ; *}" | cut -c1-90)"
    done
    if [[ "${ENQUETES_SANS_COMMANDES:-0}" == "1" ]]; then rm -f "$resume"; return 0; fi
    cmds=$(awk -F'|' '$3 == "BANNIR" { print "     nginx-log-audit.sh --ban " $2 } $3 == "LEVER LE BANNISSEMENT" { print "     nginx-log-audit.sh --unban " $2 }' "$resume" | sort -u)
    echo
    if [[ -n "$cmds" ]]; then
        echo "   Commandes à lancer (chacune vérifie de nouveau et demande confirmation) :"
        printf '%s\n' "$cmds"
    else
        echo "   Aucune commande à lancer : ni bannissement ni levée recommandés."
    fi
    rm -f "$resume"
}

# --- --unban-recommended : IP bannies (fail2ban ou pare-feu manuel) dont --unban-check recommande la LEVEE ---------------
# 2.85: the verdict of each banned address is the one of nginx-log-audit.sh --investigate (verdict_par_enquete: the same code, no logic of its own).
# Only an address whose verdict is LEVER LE BANNISSEMENT is lifted; the score and the verdict shown are those of the investigation.
if [[ "$DO_UNBAN_RECOMMENDED" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --unban-recommended nécessite root (sudo)." >&2
        exit 1
    fi
    echo "=============================================================="
    echo " IP BANNIES DONT --investigate RECOMMANDE LA LEVÉE (lecture seule d'abord)"
    echo "=============================================================="
    declare -A BAN_SOURCE=()
    declare -A SCORE_OF=()
    declare -A VERDICT_OF=()
    declare -A BLOC_OF=()
    declare -A SORTIE_OF=()
    declare -A URLS_OF=() RAISON_OF=()
    declare -a LOW_IPS=()
    declare -a BAN_IPS=()
    if command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1; then
        for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
            for b in $(run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p'); do
                BAN_SOURCE["$b"]="fail2ban:$j"
            done
        done
    fi
    mapfile -t MANUAL_BANS < <(list_manual_bans_locaux)
    for m in "${MANUAL_BANS[@]}"; do
        [[ -n "$m" && -z "${BAN_SOURCE[$m]:-}" ]] && BAN_SOURCE["$m"]="pare-feu"
    done
    if (( ${#BAN_SOURCE[@]} == 0 )); then
        echo "${C_GREEN}Aucune IP bannie (fail2ban ni bannissement manuel).${C_RESET}"
        exit 0
    fi
    echo "${#BAN_SOURCE[@]} IP bannies : enquête de --investigate sur chacune (lecture seule)…"
    mapfile -t IPS_TRIEES < <(printf '%s\n' "${!BAN_SOURCE[@]}" | sort -V)
    # 2.122: an address investigated less than CACHE_HEURES hours ago (same program version) is read from the results table;
    # only the other addresses are investigated (batch). --refresh investigates all of them again.
    en_cache_dir=$(mktemp -d "${TMPDIR:-/tmp}/nginx-log-audit-cache.XXXXXX") || en_cache_dir=""
    declare -A EN_CACHE=()
    a_enqueter=()
    for ip in "${IPS_TRIEES[@]}"; do
        if [[ -n "$en_cache_dir" ]] && cache_enquete "$ip" "$en_cache_dir/out.$ip" "$en_cache_dir/res.$ip"; then
            EN_CACHE["$ip"]=1
        else
            a_enqueter+=("$ip")
        fi
    done
    if (( ${#a_enqueter[@]} > 0 )); then
        # 2.141: the shared read keeps the lines of EVERY banned address, the cached ones too: their suspicious URLs are read
        # from it below (it used to hold only the investigated addresses, and a cached address showed "aucune URL suspecte").
        lot_preparer "${IPS_TRIEES[@]}"
        if [[ -n "$LOT_DIR" ]]; then enqueter_lot "${a_enqueter[@]}"; fi
    fi
    for ip in "${IPS_TRIEES[@]}"; do
        if [[ -n "${EN_CACHE[$ip]:-}" ]]; then
            lire_enquete "$ip" "$en_cache_dir/out.$ip" "$en_cache_dir/res.$ip"
        elif [[ -n "$LOT_DIR" ]]; then
            lire_enquete "$ip" "$LOT_DIR/out.$ip" "$LOT_DIR/res.$ip"
        else
            verdict_par_enquete "$ip"
        fi
        SCORE_OF["$ip"]="${ENQUETE_SCORE:-?}"
        VERDICT_OF["$ip"]="${ENQUETE_VERDICT:-(aucun verdict)}"
        BLOC_OF["$ip"]="$ENQUETE_BLOC"
        RAISON_OF["$ip"]="${ENQUETE_RAISON:-}"
        if [[ "$ENQUETE_VERDICT" == "LEVER LE BANNISSEMENT" ]]; then
            LOW_IPS+=("$ip"); SORTIE_OF["$ip"]="$ENQUETE_SORTIE"; URLS_OF["$ip"]=$(urls_suspectes_ip "$ip")
        elif [[ "$ENQUETE_VERDICT" == "BANNIR" ]]; then
            BAN_IPS+=("$ip"); SORTIE_OF["$ip"]="$ENQUETE_SORTIE"; URLS_OF["$ip"]=$(urls_suspectes_ip "$ip")
        fi
    done
    lot_nettoyer
    [[ -n "$en_cache_dir" ]] && rm -rf "$en_cache_dir"
    echo
    printf '  %-40s %-8s %-26s %s\n' "IP" "Score" "Verdict (--investigate)" "Banni par"
    for ip in $(printf '%s\n' "${!BAN_SOURCE[@]}" | sort -V); do
        printf '  %-40s %-8s %-26s %s\n' "$ip" "${SCORE_OF[$ip]}/7" "${VERDICT_OF[$ip]}" "${BAN_SOURCE[$ip]}"
    done
    echo
    interactif=0
    [[ "$NO_PROMPT" != "1" && -t 0 && -t 1 ]] && interactif=1
    if (( ${#LOW_IPS[@]} == 0 )); then
        echo "${C_GREEN}Aucune IP bannie n'a une levée recommandée par --investigate.${C_RESET}"
    else
    echo "${C_YELLOW}${#LOW_IPS[@]} IP bannies à lever (levée recommandée) : ${LOW_IPS[*]}${C_RESET}"
    echo
    echo "${C_BOLD}Enquêtes avant la levée (lancées par ce programme : verdict et recommandation de --investigate)${C_RESET}"
    for ip in "${LOW_IPS[@]}"; do
        echo "   ${C_YELLOW}▶ $ip${C_RESET}"
        printf '%s\n' "${BLOC_OF[$ip]}" | sed 's/^/   /' | colorer_enquete
    done
    echo
    for ip in "${LOW_IPS[@]}"; do
        src="${BAN_SOURCE[$ip]}"; sc="${SCORE_OF[$ip]}"
        if prot=$(protected_ip_reason "$ip"); then
            echo "  $ip : IP protégée ($(printf '%s\n' "$prot" | head -1)) — jamais levée par ce programme."
            continue
        fi
        # 2.81, 2.85: the lift needs the verdict LEVER LE BANNISSEMENT of the investigation (it is the only way an address gets here); checked again, even with --yes.
        if [[ "${VERDICT_OF[$ip]:-}" != "LEVER LE BANNISSEMENT" ]]; then
            echo "  ${C_YELLOW}[ATTN]${C_RESET} $ip : non levée, l'enquête ne confirme pas la levée (verdict : ${VERDICT_OF[$ip]:-aucun}). Détail : nginx-log-audit.sh --investigate $ip"
            continue
        fi
        ok=0
        # 2.89: the whole result of --investigate for this address, right above the question
        echo
        echo "${C_BOLD}==== Résultat complet de nginx-log-audit.sh --investigate $ip ====${C_RESET}"
        printf '%s\n' "${SORTIE_OF[$ip]:-}" | sed 's/^/   /' | colorer_enquete
        echo "${C_BOLD}==== Fin du résultat pour $ip ====${C_RESET}"
        afficher_justification "$ip"
        if [[ "$ASSUME_YES" == "1" ]]; then
            ok=1
        elif (( interactif )); then
            if demander_oui_strict "Débannir $ip (score $sc/7, enquête : lever, banni par $src) ? [o/n] "; then ok=1; else echo "  $ip : non levée (réponse : non)."; fi
        else
            echo "  $ip : non levée (aucun terminal interactif ; relancer avec --yes pour la lever sans question)."
            continue
        fi
        if (( ok )); then
            case "$src" in
                fail2ban:*)
                    jail="${src#fail2ban:}"
                    if run fail2ban-client set "$jail" unbanip "$ip" >/dev/null 2>&1; then
                        echo "  ${C_GREEN}✓ $ip levée (jail $jail).${C_RESET}"
                    else
                        echo "  ${C_RED}✗ échec de la levée de $ip dans le jail $jail.${C_RESET}"
                    fi
                    ;;
                *)
                    relancer_action --unban "$ip" --yes --reason "levée recommandée par --investigate (--unban-recommended)" || true
                    ;;
            esac
        fi
    done
    fi
    # 2.87: addresses whose investigation says BANNIR (for instance banned only temporarily by fail2ban): offer a durable ban.
    # Never automatic: --yes or a missing terminal only prints the command.
    if (( ${#BAN_IPS[@]} > 0 )); then
        echo
        echo "${C_BOLD}${#BAN_IPS[@]} IP bannies que --investigate recommande de BANNIR durablement : ${BAN_IPS[*]}${C_RESET}"
        for ip in "${BAN_IPS[@]}"; do
            echo "   ${C_YELLOW}▶ $ip${C_RESET} (banni par ${BAN_SOURCE[$ip]}, score $(couleur_score "${SCORE_OF[$ip]}")${SCORE_OF[$ip]}/7${C_RESET})"
            echo
            echo "${C_BOLD}==== Résultat complet de nginx-log-audit.sh --investigate $ip ====${C_RESET}"
            printf '%s\n' "${SORTIE_OF[$ip]:-}" | sed 's/^/   /' | colorer_enquete
            echo "${C_BOLD}==== Fin du résultat pour $ip ====${C_RESET}"
            afficher_justification "$ip"
            if prot=$(protected_ip_reason "$ip"); then
                echo "  $ip : IP protégée ($(printf '%s\n' "$prot" | head -1)) - jamais bannie par ce programme."
                continue
            fi
            if (( interactif )) && [[ "$ASSUME_YES" != "1" ]]; then
                if demander_oui_strict "Bannir durablement $ip (score ${SCORE_OF[$ip]}/7, enquête : bannir, banni par ${BAN_SOURCE[$ip]}) ? [o/n] "; then
                    relancer_action --ban "$ip" --yes --reason "bannissement recommandé par --investigate (--unban-recommended)" || true
                else
                    echo "  $ip : non banni durablement (réponse : non)."
                fi
            else
                echo "  $ip : pas de question (bannissement jamais automatique). Pour bannir : nginx-log-audit.sh --ban $ip"
            fi
        done
    fi
    exit 0
fi

# --- --repair-bans (2.175): does each ban really block? ------------------------------------------------------------------------------------
# bbb3, 2026-12-19: 12 "deny from" rules of ufw placed after "allow 443" (they blocked nothing) and 2 addresses banned according to fail2ban
# with no firewall rule at all. 1) the misplaced ufw rules are moved; 2) an address held by a jail whose action is nginx-gate-ban and that
# nothing blocks goes through the gate (--ban: investigation, score, white list, ban journal), exactly as the action should have done; when
# the gate refuses, the jail releases it (same rule as the action, 2.168). Without --yes nor a terminal: preview only.
# Exit code: 0 everything blocks, 3 something left to repair (preview, answer no, or old action file), 1 a repair failed.
GATE_ACTION_FILE="/etc/fail2ban/action.d/nginx-gate-ban.conf"
ban_effectif() {      # ban_effectif IP: 0 when the firewall, ufw (at the right place) or the CrowdSec list blocks this address
    local set_cs
    if [[ "$1" == *:* ]]; then command -v ip6tables >/dev/null 2>&1 && run ip6tables -C INPUT -s "$1" -j DROP 2>/dev/null && return 0
    else command -v iptables >/dev/null 2>&1 && run iptables -C INPUT -s "$1" -j DROP 2>/dev/null && return 0; fi
    if ufw_ban_present "$1" && ! ufw_bans_mal_places | cut -f1 | grep_q -xF -- "$1"; then return 0; fi
    if command -v ipset >/dev/null 2>&1; then
        for set_cs in crowdsec-blocklist-v4 crowdsec-blocklist-v6; do run ipset test "$set_cs" "$1" >/dev/null 2>&1 && return 0; done
    fi
    return 1
}
bans_f2b_sans_effet() {      # "IP<TAB>jail" of each address held by a gate jail and that nothing blocks (a misplaced ufw rule is repaired apart)
    local j ip
    command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1 || return 0
    for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
        run fail2ban-client get "$j" actions 2>/dev/null | grep_q -F nginx-gate-ban || continue
        for ip in $(run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p'); do
            ufw_ban_present "$ip" || ban_effectif "$ip" || printf '%s\t%s\n' "$ip" "$j"
        done
    done | awk -F'\t' '!vu[$1]++'
}
if [[ "$DO_REPAIR_BANS" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --repair-bans nécessite root (sudo)." >&2
        exit 1
    fi
    if (( ENTETE_ALIGNEE == 1 )); then echo; fi
    echo "${C_BOLD}Bannissements sans effet${C_RESET}"
    rb_ancien=0
    if [[ -f "$GATE_ACTION_FILE" ]] && ! grep -v '^#' "$GATE_ACTION_FILE" | grep_q -F -- '--ban <ip>'; then
        echo "  ${C_YELLOW}[ATTN]${C_RESET} $GATE_ACTION_FILE ancien : il ne bloque aucune adresse. Correction : nginx-hardening.sh --update"
        rb_ancien=1
    fi
    mapfile -t RB_UFW < <(ufw_bans_mal_places)
    mapfile -t RB_F2B < <(bans_f2b_sans_effet)
    IP_LARGEUR=0
    for rb in "${RB_UFW[@]}" "${RB_F2B[@]}"; do rb_ip="${rb%%$'\t'*}"; if (( ${#rb_ip} > IP_LARGEUR )); then IP_LARGEUR=${#rb_ip}; fi; done
    for rb in "${RB_UFW[@]}"; do printf -v rb_ipc '%-*s' "$IP_LARGEUR" "${rb%%$'\t'*}"; echo "  ${C_YELLOW}[ATTN]${C_RESET} $rb_ipc : règle ufw placée après une autorisation, elle ne bloque rien"; done
    for rb in "${RB_F2B[@]}"; do printf -v rb_ipc '%-*s' "$IP_LARGEUR" "${rb%%$'\t'*}"; echo "  ${C_YELLOW}[ATTN]${C_RESET} $rb_ipc : bannie selon fail2ban (jail ${rb#*$'\t'}), mais aucune règle de pare-feu"; done
    if (( ${#RB_UFW[@]} + ${#RB_F2B[@]} == 0 )); then
        echo "  ${C_GREEN}[OK]${C_RESET} chaque bannissement trouvé bloque vraiment"
        exit $(( rb_ancien ? 3 : 0 ))
    fi
    if [[ "$ASSUME_YES" != "1" ]]; then
        if [[ ! -t 0 || "$NO_PROMPT" == "1" ]]; then
            echo "  Aperçu seulement : nginx-log-audit.sh --repair-bans dans un terminal, ou avec --yes, pour corriger."
            exit 3
        fi
        echo
        if ! demander_oui "Réparer ces $(( ${#RB_UFW[@]} + ${#RB_F2B[@]} )) bannissements ? [o/N] "; then echo "  Rien n'est changé : réponse négative."; exit 3; fi
    fi
    rb_echecs=0
    if (( ${#RB_UFW[@]} > 0 )); then ufw_bans_reordonner; rb_echecs=$REORDRE_KO; fi
    for rb in "${RB_F2B[@]}"; do
        rb_ip="${rb%%$'\t'*}"; rb_jail="${rb#*$'\t'}"; rb_rc=0
        progres "Porte de nginx-log-audit.sh pour $rb_ip (jail $rb_jail)"
        printf -v rb_ipc '%-*s' "$IP_LARGEUR" "$rb_ip"
        rb_args=(--ban "$rb_ip" --yes --no-prompt --ban-days 1 --reason "fail2ban $rb_jail")
        [[ -n "$APP_FORCE" ]] && rb_args+=(--app "$APP_FORCE")
        rb_sortie=$(REPORT_ERR_COULEUR="" NGINX_TOOLS_LANG=fr bash "$SELF_PATH" "${rb_args[@]}" </dev/null 2>&1) || rb_rc=$?
        if (( rb_rc == 0 )) && ban_effectif "$rb_ip"; then
            echo "  ${C_GREEN}[OK]${C_RESET}   $rb_ipc : bannie au pare-feu pour 24 h (score et liste blanche vérifiés)"
        elif printf '%s\n' "$rb_sortie" | grep_q -E '^(REFUSÉ : |Refusé : )'; then
            run fail2ban-client set "$rb_jail" unbanip "$rb_ip" >/dev/null 2>&1 || true
            echo "  ${C_YELLOW}[ATTN]${C_RESET} $rb_ipc : bannissement refusé par la porte (score ou liste blanche), retirée de la jail $rb_jail"
        else
            echo "  ${C_RED}[FAIL]${C_RESET} $rb_ipc : non bloquée ; détail : nginx-log-audit.sh --ban $rb_ip"
            rb_echecs=$((rb_echecs + 1))
        fi
    done
    (( rb_echecs == 0 )) || exit 1
    exit $(( rb_ancien ? 3 : 0 ))
fi

# --- --unban-expired (2.73): lifts the manual bans whose expiry date has passed -------------------------------------------------------------
# Preview of every manual ban in place (ban date, origin, expiry), then ONE question (--yes: none, for cron). A ban recorded before 2.73 gets its
# expiry date from its ban date and the duration for its origin, written once in bans.tsv (event "echeance"). A rule absent from the journal
# (set by hand) has no known date: it is shown and left in place. Each lift goes through --unban (journal, persistent rules).
if [[ "$DO_UNBAN_EXPIRED" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --unban-expired nécessite root (sudo)." >&2
        exit 1
    fi
    echo "=============================================================="
    echo " BANNISSEMENTS MANUELS ÉCHUS (échéance passée)"
    echo "=============================================================="
    echo "Durées : hébergeur $BAN_DAYS_HOSTING j (BAN_DAYS_HOSTING), fournisseur d'accès $BAN_DAYS_ISP j (BAN_DAYS_ISP), inconnue $BAN_DAYS_OTHER j (BAN_DAYS_OTHER), VPN $BAN_DAYS_VPN j (BAN_DAYS_VPN) ; 0 = sans expiration."
    mapfile -t EXP_BANS < <(list_manual_bans)
    if (( ${#EXP_BANS[@]} == 0 )); then
        echo "${C_GREEN}Aucun bannissement manuel en place.${C_RESET}"
        exit 0
    fi
    # 2.175: daily (cron, --yes): a rule allowed since then may have made a ban ineffective
    if [[ "$ASSUME_YES" == "1" ]]; then ufw_bans_reordonner; fi
    maintenant=$(date '+%Y-%m-%d %H:%M')
    EXP_LIFT=(); EXP_WHY=(); n_inconnus=0
    printf '  %-40s %-16s %-16s %s\n' "IP" "Banni le" "Échéance" "Décision"
    for ip in "${EXP_BANS[@]}"; do
        IFS=$'\t' read -r eb_debut eb_fin <<< "$(echeance_ban "$ip")"
        if [[ -z "$eb_debut" ]]; then
            n_inconnus=$((n_inconnus + 1))
            printf '  %-40s %-16s %-16s %s\n' "$ip" "?" "?" "date inconnue (absente du journal) : inchangé"
            continue
        fi
        if [[ -z "$eb_fin" ]]; then              # recorded before 2.73: expiry from the ban date and the origin, written once
            provenance_ip "$ip"
            eb_fin=$(echeance_calcul "$eb_debut" "$(duree_ban_jours "$PROV_TYPE")")
            if [[ -n "$eb_fin" ]]; then
                BAN_REASON="échéance calculée : $(duree_ban_jours "$PROV_TYPE") jours après le bannissement ($(cle_duree "$PROV_TYPE"))" note_ban echeance "$ip" "$eb_fin" "$PROV_TEXTE"
            fi
        fi
        if [[ -z "$eb_fin" ]]; then
            printf '  %-40s %-16s %-16s %s\n' "$ip" "$eb_debut" "?" "date illisible : inchangé"
        elif [[ "$eb_fin" == "jamais" ]]; then
            printf '  %-40s %-16s %-16s %s\n' "$ip" "$eb_debut" "-" "sans expiration : inchangé"
        elif [[ ! "$eb_fin" > "$maintenant" ]]; then
            printf '  %-40s %-16s %-16s %s\n' "$ip" "$eb_debut" "$eb_fin" "${C_YELLOW}échue : à lever${C_RESET}"
            EXP_LIFT+=("$ip"); EXP_WHY+=("échéance atteinte (bannie le $eb_debut, échéance $eb_fin)")
        else
            printf '  %-40s %-16s %-16s %s\n' "$ip" "$eb_debut" "$eb_fin" "en vigueur"
        fi
    done
    echo
    if (( n_inconnus > 0 )); then
        echo "$n_inconnus bannissement(s) sans date dans le journal : « nginx-log-audit.sh --ban IP --reason TEXTE » leur fixe une échéance à partir d'aujourd'hui."
    fi
    cron_echeances_installer
    if (( ${#EXP_LIFT[@]} == 0 )); then
        echo "${C_GREEN}Aucun bannissement échu : rien à lever.${C_RESET}"
        exit 0
    fi
    echo "${#EXP_LIFT[@]} bannissement(s) échu(s) à lever."
    if [[ "$ASSUME_YES" != "1" ]]; then
        if [[ ! -t 0 ]]; then
            echo "Aperçu seulement : relancer dans un terminal pour confirmer, ou avec --yes pour lever sans question."
            exit 0
        fi
        if ! demander_oui "Lever ces ${#EXP_LIFT[@]} bannissements échus ? [o/N] "; then echo "Aucune levée : réponse négative."; exit 0; fi
    fi
    n_ok=0; n_ko=0
    for i in "${!EXP_LIFT[@]}"; do
        NGINX_LOG_AUDIT_UNBAN_SCOPE=manual relancer_action --unban "${EXP_LIFT[$i]}" --yes --reason "${EXP_WHY[$i]}"      # the expiry concerns the manual ban only
        if list_manual_bans | grep -qxF -- "${EXP_LIFT[$i]}"; then n_ko=$((n_ko + 1)); else n_ok=$((n_ok + 1)); fi      # relancer_action never fails: check the rule
    done
    echo "$n_ok levée(s), $n_ko échec(s)."
    exit 0
fi

# --- --unban-cdn : bannissements (fail2ban et pare-feu manuel) des adresses dans les plages publiees par Cloudflare --------
# Aperçu d'abord (rien n'est modifié), puis UNE question, puis levée. Les adresses protégées ne sont jamais levées.
if [[ "$DO_UNBAN_CDN" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --unban-cdn nécessite root (sudo)." >&2
        exit 1
    fi
    plages_cdn="$SCRIPT_DIR/nginx/cdn/cloudflare-ips.txt"
    if [[ ! -r "$plages_cdn" ]]; then
        echo "ERREUR: plages Cloudflare introuvables : $plages_cdn (lancer le programme depuis le dépôt)." >&2
        exit 1
    fi
    echo "=============================================================="
    echo " BANNISSEMENTS D'ADRESSES CLOUDFLARE (aperçu : rien n'est encore levé)"
    echo "=============================================================="
    declare -A BAN_SOURCE=()
    declare -A PLAGE_OF=()
    declare -a CDN_IPS=() LIFT_IPS=()
    if command -v fail2ban-client >/dev/null 2>&1 && run fail2ban-client ping >/dev/null 2>&1; then
        for j in $(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
            for b in $(run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p'); do
                BAN_SOURCE["$b"]="fail2ban:$j"
            done
        done
    fi
    mapfile -t MANUAL_BANS < <(list_manual_bans)
    for m in "${MANUAL_BANS[@]}"; do
        [[ -n "$m" && -z "${BAN_SOURCE[$m]:-}" ]] && BAN_SOURCE["$m"]="pare-feu"
    done
    if (( ${#BAN_SOURCE[@]} == 0 )); then
        echo "${C_GREEN}Aucune IP bannie (fail2ban ni bannissement manuel).${C_RESET}"
        exit 0
    fi
    # One python3 call for all addresses (IPv4 and IPv6): prints "ADRESSE PLAGE" for each address inside a published range.
    while read -r ip plage; do
        [[ -n "$plage" ]] && PLAGE_OF["$ip"]="$plage"
    done < <(printf '%s\n' "${!BAN_SOURCE[@]}" | python3 -c '
import ipaddress, sys
plages = [ipaddress.ip_network(l.strip()) for l in open(sys.argv[1], encoding="utf-8") if l.strip() and not l.startswith("#")]
for ligne in sys.stdin:
    ip = ligne.strip()
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        continue
    for p in plages:
        if adresse in p:
            print(ip, p)
            break
' "$plages_cdn")
    for ip in $(printf '%s\n' "${!BAN_SOURCE[@]}" | sort -V); do
        [[ -n "${PLAGE_OF[$ip]:-}" ]] && CDN_IPS+=("$ip")
    done
    if (( ${#CDN_IPS[@]} == 0 )); then
        echo "${C_GREEN}Aucune IP bannie n'appartient aux plages Cloudflare : rien à lever.${C_RESET}"
        exit 0
    fi
    # Safeguard: while nginx sees the node address (no cdn-realip.conf with set_real_ip_from), a lifted address can be banned again.
    if ! grep -qs '^set_real_ip_from' /etc/nginx/snippets/cdn-realip.conf; then
        echo "${C_YELLOW}[ATTN] nginx ne lit pas encore CF-Connecting-IP (cdn-realip.conf absent ou vide) : nginx voit l'adresse du nœud Cloudflare,${C_RESET}"
        echo "${C_YELLOW}       et une levée peut être suivie d'un nouveau bannissement. Déployer d'abord : nginx-hardening.sh --update --cdn cloudflare${C_RESET}"
        echo
    fi
    printf '  %-40s %-22s %-14s %s\n' "IP" "Plage Cloudflare" "Banni par" "Décision"
    for ip in "${CDN_IPS[@]}"; do
        if prot=$(protected_ip_reason "$ip"); then
            printf '  %-40s %-22s %-14s %s\n' "$ip" "${PLAGE_OF[$ip]}" "${BAN_SOURCE[$ip]}" "protégée : jamais levée"
        else
            LIFT_IPS+=("$ip")
            printf '  %-40s %-22s %-14s %s\n' "$ip" "${PLAGE_OF[$ip]}" "${BAN_SOURCE[$ip]}" "à lever"
        fi
    done
    echo
    if (( ${#LIFT_IPS[@]} == 0 )); then
        echo "${C_GREEN}Toutes les adresses Cloudflare bannies sont protégées : rien à lever.${C_RESET}"
        exit 0
    fi
    echo "${C_YELLOW}${#LIFT_IPS[@]} bannissement(s) à lever (aperçu : aucune modification faite).${C_RESET}"
    interactif=0
    [[ "$NO_PROMPT" != "1" && -t 0 && -t 1 ]] && interactif=1
    ok=0
    if [[ "$ASSUME_YES" == "1" ]]; then
        ok=1
    elif (( interactif )); then
        if demander_oui "Lever ces ${#LIFT_IPS[@]} bannissements Cloudflare ? [o/N] "; then ok=1; fi
    else
        echo "Aperçu seulement : relancer dans un terminal pour confirmer, ou avec --yes pour lever sans question."
        exit 0
    fi
    if (( ok == 0 )); then
        echo "Aucune levée : réponse négative."
        exit 0
    fi
    reussis=0; echecs=0
    for ip in "${LIFT_IPS[@]}"; do
        src="${BAN_SOURCE[$ip]}"
        case "$src" in
            fail2ban:*)
                jail="${src#fail2ban:}"
                if run fail2ban-client set "$jail" unbanip "$ip" >/dev/null 2>&1; then
                    echo "  ${C_GREEN}✓ $ip levée (jail $jail).${C_RESET}"; reussis=$((reussis + 1))
                else
                    echo "  ${C_RED}✗ échec de la levée de $ip dans le jail $jail.${C_RESET}"; echecs=$((echecs + 1))
                fi
                ;;
            *)
                if relancer_action --unban "$ip" --yes --reason "bannissement Cloudflare levé (--unban-cdn)"; then
                    reussis=$((reussis + 1))
                else
                    echecs=$((echecs + 1))
                fi
                ;;
        esac
    done
    echo "Bilan : $reussis levée(s), $echecs échec(s)."
    (( echecs == 0 )) || exit 1
    exit 0
fi

# --- Advice of --investigate (2.78): the investigation is re-read and turned into ONE verdict with its reasons and the commands to run ------------
# Verdicts: NE PAS BANNIR, LEVER LE BANNISSEMENT, GARDER LE BANNISSEMENT, BANNIR, REFUSER LE ROBOT PAR SON NOM, LAISSER À FAIL2BAN, AUCUNE ACTION.
# The same rules as the score and --unban-check, plus what a person checks by hand: who the address is (protected place, account, verified
# search engine, CDN), whether a strong sign of hostility exists, whether the robot declares its name (bot_blocker.conf refuses it then better than
# a ban of an address that changes), what kind of address it is (VPN, Tor, access provider: shared or reassigned) and its bans so far.
BOT_BLOCKER_CONF="${NGINX_TOOLS_BOT_BLOCKER:-/etc/nginx/conf.d/bot_blocker.conf}"
# robots_declares UAS: the names that robots give in their User-Agent ("CareerScout/1.0", "(jobs_v1/1.0)", "webzio (+https://...)"), browser and
# system words and HTTP libraries left out (the script tools are counted apart). One name per line.
robots_declares() {
    printf '%s\n' "$1" | tr '\001' '\n' | sed -E 's/^[0-9]+x //' | awk "$UA_FAUTE_AWK"'
        BEGIN { split("mozilla applewebkit khtml gecko chrome chromium safari firefox edg edge edga edgios opr opera version mobile trident msie headlesschrome crios fxios samsungbrowser yabrowser ucbrowser vivaldi brave windows linux android iphone ipad macintosh x11 like compatible curl wget python-requests python-httpx python-urllib go-http-client okhttp java php ruby node-fetch axios aiohttp scrapy libwww-perl httpclient apache-httpclient python mobile/15e148 build", w, " "); for (i in w) skip[w[i]] = 1 }
        { line = $0
          while (match(line, /[A-Za-z][A-Za-z0-9_.-]+\/[0-9]/)) { t = substr(line, RSTART, RLENGTH - 2); line = substr(line, RSTART + RLENGTH)
              if (!(tolower(t) in skip) && !proche(tolower(t), "mozilla") && length(t) >= 3 && !(t in seen)) { seen[t] = 1; print t } }
          line = $0
          while (match(line, /[A-Za-z][A-Za-z0-9_.-]+ \(\+?https?:/)) { t = substr(line, RSTART, RLENGTH); sub(/ \(.*/, "", t); line = substr(line, RSTART + RLENGTH)
              if (!(tolower(t) in skip) && length(t) >= 3 && !(t in seen)) { seen[t] = 1; print t } } }'
}
# UA_FAUTE_AWK: awk functions shared by robots_declares and the indicators (2.99). proche(a, b): 1 when a differs from b by one or two
# letters (Levenshtein distance 1 or 2, a transposition counts 2), 0 when equal or farther. ua_fautes(UA): the misspelled words of a
# browser User-Agent ("Mozlila", "Bulid", "Moblie"...), comma separated, "" when none: a real browser never misspells them.
UA_FAUTE_AWK='
    function proche(a, b,    la, lb, i, j, c, d, x, y, z) {
        if (a == b) return 0
        la = length(a); lb = length(b); if (la - lb > 2 || lb - la > 2 || la < 4) return 0
        for (j = 0; j <= lb; j++) d[0, j] = j
        for (i = 1; i <= la; i++) { d[i, 0] = i
            for (j = 1; j <= lb; j++) { c = (substr(a, i, 1) == substr(b, j, 1)) ? 0 : 1
                x = d[i-1, j] + 1; y = d[i, j-1] + 1; z = d[i-1, j-1] + c
                d[i, j] = (x < y ? (x < z ? x : z) : (y < z ? y : z)) } }
        return d[la, lb] <= 2
    }
    function ua_fautes(ua,    w, n, i, k, t, r, mots) {
        split("mozilla build mobile safari chrome gecko applewebkit khtml windows android firefox version", mots, " ")
        n = split(ua, w, /[^A-Za-z]+/); r = ""
        for (i = 1; i <= n; i++) { t = tolower(w[i]); if (length(t) < 5) continue
            for (k in mots) if (proche(t, mots[k]) && !(t in mots_ok)) { if (index("," r ",", "," w[i] ",") == 0) r = r (r == "" ? "" : ",") w[i]; break } }
        return r
    }
    BEGIN { split("mozilla build mobile safari chrome gecko applewebkit khtml windows android firefox version webkit chromium mobile/ like builds", ok, " "); for (q in ok) mots_ok[ok[q]] = 1 }
'
# robot_verifie IP USER-AGENTS (2.198): a robot of Meta (link previews of Facebook, Messenger, Instagram) that names itself AND whose address belongs to Meta.
# Both are needed: anybody can copy the name, and Meta rents no address (a robot of Amazon or Google Cloud cannot be told this way). ROBOT_VERIFIE = its
# name. Not verified any more with a clear attack: 3 requests or more for SQL injection, shell commands, ASP.NET code or files of passwords (fewer:
# somebody can share such a link on Messenger, and Meta reads it), the catch-all, or SSH.
ROBOT_VERIFIE=""
robot_verifie() {
    local ip="$1" noms n=0
    ROBOT_VERIFIE=""
    noms=$(robots_declares "$2" | grep -iE '^(meta-external(agent|fetcher)|facebookexternalhit|facebookbot)$' | paste -sd, - | sed 's/,/, /g') || true
    [[ -n "$noms" ]] || return 1
    reseau_lire "$ip" || return 1
    printf '%s\n%s\n' "$RESEAU_ORG" "$RESEAU_NET" | grep_q -iE '^(facebook|meta platforms|fb-|thefa-)' || return 1
    if (( ${INV_NCA:-0} > 0 )); then return 1; fi
    if [[ "$SSH_IP" == "$ip" ]] && (( SSH_HOSTILES >= SSH_SEUIL_HOSTILE )); then return 1; fi
    if [[ -r "${INV_SRC:-/nonexistent}" ]]; then
        n=$(awk -v ip="$ip" '$1 == ip' "$INV_SRC" | awk -F'"' '{ print $2 }' | grep -Eic -- "$SQLI_RE|$SENSITIVE_CMD|$SENSITIVE_ASPNET|$SENSITIVE_SECRETS") || true
    fi
    (( ${n:-0} < 3 )) || return 1
    ROBOT_VERIFIE="$noms"
}
# robot_refuse NAME: 0 when bot_blocker.conf (installed, otherwise the copy of the repository) already refuses that User-Agent name.
robot_refuse() {
    local conf="$BOT_BLOCKER_CONF"
    [[ -r "$conf" ]] || conf="$SCRIPT_DIR/nginx/conf.d/bot_blocker.conf"
    [[ -r "$conf" ]] || return 1
    grep -v '^[[:space:]]*#' "$conf" | grep -qiF -- "$1"
}
# nature_requetes URLS: what the pages asked for say, when one kind makes at least half of the pages (files and assets left out).
nature_requetes() {
    printf '%s\n' "$1" | tr '\001' '\n' | sed '/^$/d' | STATIC_RE="$STATIC_RE" awk '
        BEGIN { sr = ENVIRON["STATIC_RE"] }                      # 2.83: not -v, which interprets \. and \? and prints "awk: warning: escape sequence"
        { n = $1 + 0; u = $2; if (u ~ sr) next; t += n; l = tolower(u)
          if (l ~ /\/(careers?|jobs?|join(-?us)?|joinus|work-with-us|openings)(\/|\?|$)/) e += n
          else if (l ~ /\/(rss|feeds?|atom|index\.(rss|xml|atom|rdf)|rss\.xml|atom\.xml)(\/|\?|$)/) f += n
          else if (l ~ /\/(register|signup|sign-up|forgot-password|reset-password|reset_password|contact(us|-us)?|login)(\/|\?|$)/) c += n }
        END { if (t == 0) exit
              if (e * 2 >= t) print "robot d'"'"'offres d'"'"'emploi : il devine des pages /careers, /jobs, /join-us..."
              else if (f * 2 >= t) print "découverte de flux RSS : il essaie les noms habituels (/rss, /feed, /atom.xml...)"
              else if (c * 2 >= t) print "formulaires visés (inscription, contact, mot de passe oublié) : pourriel ou création de comptes" }'
}
recommander() {
    local ip="$INV_IP" verdict="" cmd="" prot="" cdn=0 nom noms_libres="" noms_refuses="" nature duree j
    local -a raisons=() notes=()
    local nforms=0
    local banni_local=$(( ETAT_PARE_FEU || ${#ETAT_JAILS[@]} > 0 )) banni cs_seul=0       # 2.82: banni_local = firewall rule or fail2ban jail; cs_seul = only the CrowdSec list blocks
    banni=$banni_local ; [[ -n "$ETAT_CROWDSEC" ]] && banni=1
    (( banni_local == 0 )) && [[ -n "$ETAT_CROWDSEC" ]] && cs_seul=1
    # 2.186: no "| head -1" here: when head ended first, the pipe failed (SIGPIPE, pipefail) and a PROTECTED address was taken as not protected.
    prot=$(protected_ip_reason "$ip" 2>/dev/null) || prot=""
    prot="${prot%%$'\n'*}"
    # 2.150: fail2ban lists the address, but the gate refused the ban: no firewall rule exists (the lift only clears the jail)
    if (( ${ETAT_PORTE_REFUS:-0} > 0 && banni_local )); then
        notes+=("la porte de nginx-log-audit.sh a refusé ce bannissement : fail2ban le liste dans son jail, mais aucun blocage n'a été appliqué au pare-feu")
    fi
    if [[ -n "$(cdn_noeud "$ip" "$INV_PTR" "$RESEAU_ORG" "$RESEAU_NET")" ]]; then cdn=1; fi      # 2.203: same rule as the gate of --ban
    while IFS= read -r nom; do
        [[ -n "$nom" ]] || continue
        if robot_refuse "$nom"; then noms_refuses="$noms_refuses${noms_refuses:+, }$nom"; else noms_libres="$noms_libres${noms_libres:+, }$nom"; fi
    done < <(robots_declares "$INV_UAS")
    nature=$(nature_requetes "$INV_URLS")
    provenance_ip "$ip"
    duree=$(duree_ban_jours "$PROV_TYPE")

    # 2.163: a robot that names itself, whose only signs are crawl patterns (filter enumeration, URL sweep, burst, script tool,
    # double identity, rented server, recidivism), is refused by its name in bot_blocker.conf, not banned by its address.
    # Any other sign (sensitive files, errors, fake search engine, catch-all) keeps the ban.
    local crawl_seul=1 motif_crawl
    if (( ${INV_NPROBE:-0} > 0 || ${INV_NERR:-0} > 0 || ${INV_NCA:-0} > 0 )); then crawl_seul=0; fi
    for motif_crawl in ${INV_MOTIFS_LISTE[@]+"${INV_MOTIFS_LISTE[@]}"}; do
        case "$motif_crawl" in
            "énumération de "*|"balayage systématique"*|rafale*|"outil de script"*|"double identité"*|"serveur loué"*|récidive*) ;;
            *) crawl_seul=0 ;;
        esac
    done
    # 2.167: catch-all probes only (not HTTP, no request to the site): the address is the source, not a visitor behind a CDN
    local source_propre=0
    # 2.208: a sweep of secret files over HTTP can come through a relay shared by many people (Cloudflare WARP): the rule of the CDN applies
    if (( ${INV_TOTAL:-0} == 0 && ${INV_NCA:-0} > 0 && ${INV_CA_SWEEP:-0} == 0 )); then source_propre=1; fi
    if (( cdn && source_propre )); then
        raisons+=("sondes non HTTP au capteur catch-all et aucune requête sur le site : l'adresse elle-même est la source, pas un visiteur du CDN")
    fi
    if [[ -n "$prot" ]]; then
        verdict="NE PAS BANNIR"; raisons+=("adresse protégée : $prot")
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"; }
    elif [[ "$INV_ENGINE" == "1" ]]; then
        verdict="NE PAS BANNIR"; raisons+=("moteur de recherche vérifié (DNS inverse puis direct) : le bannir retirerait le site de ses résultats")
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"; }
    elif robot_verifie "$ip" "$INV_UAS"; then      # 2.198
        verdict="NE PAS BANNIR"; raisons+=("robot de Meta vérifié : il se nomme $ROBOT_VERIFIE et l'adresse appartient à $RESEAU_LABEL ; le bannir casserait les aperçus des liens partagés sur Facebook")
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"; }
    elif [[ -n "$INV_LOGINS" ]]; then
        verdict="NE PAS BANNIR"; raisons+=("connectée à Odoo avec un compte ($(printf '%s\n' "$INV_LOGINS" | head -1 | cut -d' ' -f1)) : un membre ou un bénévole")
        notes+=("activité du compte : web-monitor.py --investigate-user $(printf '%s\n' "$INV_LOGINS" | head -1 | cut -d' ' -f1)")
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"; }
    elif (( cdn && ! source_propre )); then
        # 2.150: the CDN and the header that carries the visitor's address are checked here, not assumed (the investigation reads the nginx config)
        local cdn_nom="" entete_att="" entete_lue=""
        cdn_nom=$(cdn_fournisseur "$INV_PTR $RESEAU_ORG $RESEAU_NET")
        entete_att=$(entete_cdn "$cdn_nom")
        entete_lue=$(entete_lue_par_nginx)
        raisons+=("nœud d'un CDN (${RESEAU_LABEL:-$INV_PTR}) : derrière lui, de nombreux visiteurs")
        if [[ -n "$entete_att" && "$entete_lue" != "$entete_att" ]]; then
            notes+=("nginx lit « ${entete_lue:-aucun en-tête} » et non « $entete_att » (en-tête de $cdn_nom) : il voit l'adresse du nœud du CDN ; --cdn ne prend en charge que cloudflare, la lecture de cet en-tête reste à configurer")
        elif [[ -z "$entete_att" ]]; then
            notes+=("CDN « ${cdn_nom:-inconnu} » : l'en-tête de l'adresse réelle est à vérifier dans sa configuration")
        fi
        if [[ "$SIGNE_FORT" == "1" ]]; then verdict="À EXAMINER"; raisons+=("un signe fort existe, mais il vient peut-être d'un seul des visiteurs du CDN")
        else verdict="NE PAS BANNIR"; fi
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd=$(commande_levee_cdn "$ip"); }
    elif (( INV_HOSTILE > 0 && crawl_seul )) && [[ -n "$noms_libres$noms_refuses" ]]; then
        raisons+=("signes de robot seulement : ${INV_MOTIFS:-aucun}")
        if [[ -n "$noms_libres" ]]; then
            verdict="REFUSER LE ROBOT PAR SON NOM"; raisons+=("il se nomme dans son User-Agent : $noms_libres")
            notes+=("ajouter $noms_libres à nginx/conf.d/bot_blocker.conf, puis nginx-hardening.sh --update")
        else
            verdict="NE PAS BANNIR"; raisons+=("robot déjà refusé par son nom dans bot_blocker.conf : $noms_refuses")
        fi
        (( banni )) && { verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"; }
    elif [[ "$SIGNE_FORT" == "1" ]] || (( INV_SCORE >= BAN_THRESHOLD && INV_HOSTILE > 0 )); then
        if (( ${#INV_MOTIFS_LISTE[@]} > 0 )); then raisons+=("${INV_MOTIFS_LISTE[@]}")
        elif [[ -n "$INV_MOTIFS" ]]; then raisons+=("$INV_MOTIFS"); else raisons+=("signes d'hostilité"); fi
        # 2.140: when the recidivism is already a reason of the score (motifs above), it is not repeated
        if (( ETAT_F2B_BANS >= 2 )) && { (( F2B_REPEAT_BANS == 0 )) || (( ETAT_F2B_BANS < F2B_REPEAT_BANS )); }; then
            raisons+=("revient malgré $ETAT_F2B_BANS bannissements temporaires de fail2ban")
        fi
        if (( ETAT_PARE_FEU )); then
            verdict="GARDER LE BANNISSEMENT"; notes+=("bannissement manuel en place : $(texte_echeance "$ETAT_ECHEANCE")")
        elif [[ -n "$ETAT_CROWDSEC" ]]; then
            # 2.158: already blocked by the CrowdSec list: no ban to propose (the gate and the investigation say "déjà bloqué").
            verdict="LAISSER À CROWDSEC"; raisons+=("déjà bloquée par la liste communautaire CrowdSec ($ETAT_CROWDSEC) : aucun bannissement au pare-feu à proposer (score de l'enquête $INV_SCORE/7)")
            notes+=("la lever demande une décision à la main : nginx-log-audit.sh --unban $ip ajoute une exception PERMANENTE dans $CROWDSEC_ALLOW_FILE")
        elif (( (INV_TOTAL > 0 || ${INV_CA_SWEEP:-0} == 1) && INV_SCORE >= BAN_THRESHOLD )); then      # 2.208: a sweep of the sensor is enough
            verdict="BANNIR"; cmd="nginx-log-audit.sh --ban $ip"
            if [[ "$duree" == 0 ]]; then notes+=("durée : sans expiration ($(cle_duree "$PROV_TYPE")=0) ; $PROV_TEXTE")
            else notes+=("durée : $duree jours ($(cle_duree "$PROV_TYPE")) ; $PROV_TEXTE"); fi
        else
            verdict="LAISSER À FAIL2BAN"
            raisons+=("le score de l'enquête ($INV_SCORE/7) est sous le seuil de $BAN_THRESHOLD : un bannissement au pare-feu demanderait une exception (--reason, puis BANNIR)")
        fi
    else
        if [[ "$SSH_IP" == "$ip" ]] && (( INV_TOTAL == 0 && ${INV_NCA:-0} == 0 && SSH_ESSAIS + SSH_REUSSIES > 0 )); then      # 2.191
            raisons+=("SSH seulement : $SSH_ESSAIS tentative(s) refusée(s), dont $SSH_HOSTILES sur un compte inconnu ou root (signe d'attaque à partir de $SSH_SEUIL_HOSTILE)")
        elif (( INV_TOTAL == 0 && ${INV_NCA:-0} == 0 )); then
            raisons+=("aucune trace dans les journaux conservés (site, refus de nginx, capteur catch-all) : rien ne justifie plus ce bannissement")
        elif (( INV_HOSTILE == 0 )); then
            raisons+=("aucun signe d'hostilité (fichiers sensibles, erreurs en masse, faux moteur, capteur catch-all)")
        fi
        (( INV_HOSTILE == 0 && ${INV_MAXP:-0} >= PAGE_BURST && ${INV_SWEEP:-0} == 0 )) && raisons+=("une seule rafale de pages, sans signe fort : un robot qui lit vite, pas une attaque")
        # 2.202: the sshd jail bans after 5 attempts, so an address it holds never reaches SSH_SEUIL_HOSTILE: its lift was proposed. Its temporary
        # ban is left to expire when the attempts aim at unknown accounts or root. Not for a member: an account that exists, or a successful login.
        local jail_ssh=0
        for j in ${ETAT_JAILS[@]+"${ETAT_JAILS[@]}"}; do [[ "$j" == sshd* ]] && jail_ssh=1; done
        if [[ "$SSH_IP" == "$ip" ]] && (( jail_ssh && ETAT_PARE_FEU == 0 && SSH_REUSSIES == 0 && SSH_HOSTILES >= SSH_SEUIL_SCORE )); then
            verdict="LAISSER À FAIL2BAN"
            raisons+=("bannie par le jail sshd pour des essais sur des comptes inconnus ou root : le bannissement temporaire se termine seul")
        elif [[ -n "$noms_libres" ]]; then
            raisons+=("il se nomme dans son User-Agent : $noms_libres")
            if (( banni_local )); then verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"
                notes+=("puis, si ce robot n'est pas voulu : ajouter $noms_libres à nginx/conf.d/bot_blocker.conf (refusé partout par son nom, quelle que soit son adresse)")
            else verdict="REFUSER LE ROBOT PAR SON NOM"
                notes+=("si ce robot n'est pas voulu : ajouter $noms_libres à nginx/conf.d/bot_blocker.conf, puis nginx-hardening.sh --update ; sinon, aucune action")
            fi
        elif (( cs_seul )); then
            # 2.82: only the CrowdSec community list blocks. The absence of local evidence does not clear the address: the list comes from other
            # servers. No lift command is proposed (--unban would add a permanent exception to the CrowdSec allow file): a decision to take by hand.
            verdict="LAISSER À CROWDSEC"
            raisons+=("seule la liste communautaire CrowdSec la bloque : elle vient d'autres serveurs, l'absence de trace ici ne l'innocente pas")
            notes+=("la lever demande une décision à la main : nginx-log-audit.sh --unban $ip ajoute une exception PERMANENTE dans $CROWDSEC_ALLOW_FILE")
        elif (( ${INV_SWEEP:-0} )); then
            # 2.91: a systematic sweep is not "a robot that reads fast": no lift, a close watch. fail2ban's temporary ban expires by itself.
            raisons+=("balayage systématique des pages (toutes les combinaisons de filtres, plusieurs langues) : un robot d'extraction, à surveiller de près")
            if (( ETAT_PARE_FEU )); then verdict="GARDER LE BANNISSEMENT"
            elif (( banni )); then verdict="LAISSER À FAIL2BAN"; notes+=("ne pas lever : laisser expirer le bannissement temporaire, puis surveiller si elle revient (nginx-log-audit.sh --investigate $ip)")
            else verdict="À EXAMINER"; notes+=("pas bannie : surveiller (app-log-live.py, web-monitor.py) ; le seuil de bannissement n'est pas atteint (score $INV_SCORE/$BAN_THRESHOLD)"); fi
        elif (( banni )); then
            verdict="LEVER LE BANNISSEMENT"; cmd="nginx-log-audit.sh --unban $ip"
            raisons+=("fail2ban rattrape seul une nouvelle rafale (bannissement temporaire) : un bannissement long n'apporte rien")
            [[ -n "$ETAT_CROWDSEC" ]] && notes+=("attention : --unban lève AUSSI la liste CrowdSec (exception permanente dans $CROWDSEC_ALLOW_FILE)")
        else
            verdict="AUCUNE ACTION"; raisons+=("à surveiller seulement")
        fi
    fi
    # 2.85: an SQL injection in the logs (UNION SELECT, EXTRACTVALUE...) keeps a ban whatever the score (rule of 2.68, now in the single verdict engine,
    # so that --investigate, --unban-check and --unban-recommended all say the same thing).
    if [[ "$verdict" == "LEVER LE BANNISSEMENT" && -z "$prot" ]]; then
        local n_sqli
        n_sqli=$(sqli_hits_ip "$ip")
        if (( n_sqli > 0 )); then
            verdict="GARDER LE BANNISSEMENT"; cmd=""
            raisons+=("$n_sqli requête(s) d'injection SQL dans les journaux : le bannissement est gardé, quel que soit le score")
        fi
    fi
    [[ -n "$noms_refuses" ]] && notes+=("déjà refusé par son nom dans bot_blocker.conf : $noms_refuses (ses requêtes reçoivent un 403)")
    [[ -n "$nature" ]] && notes+=("nature probable : $nature")
    # 2.84: requests to the password reset and sign-up forms (shown red in app-log-live.py). Information only: a crawler that follows the links of the login page
    # reads these forms (GET) without submitting anything; the logs of the sites do not tell a form shown from a form submitted, so no hostility score is added.
    if [[ "$SSH_IP" == "$ip" ]] && (( SSH_REUSSIES > 0 && SSH_HOSTILES >= SSH_SEUIL_HOSTILE )); then      # 2.191
        notes+=("URGENT : $SSH_REUSSIES connexion(s) SSH réussie(s) depuis cette adresse qui attaque : vérifier ce compte (last, authorized_keys) et changer son mot de passe")
    fi
    nforms=$(printf '%s\n' "$INV_URLS" | tr '\001' '\n' | awk '$2 ~ /^(\/[a-z][a-z](_[A-Z][A-Z])?)?\/web\/(reset_password|signup)/ { s += $1 } END { print s + 0 }') || nforms=0
    (( nforms >= 10 )) && notes+=("formulaires de compte : $nforms requêtes à /web/reset_password ou /web/signup (mot de passe oublié, inscription) ; un robot qui suit les liens de la page de connexion les lit sans rien soumettre, mais les journaux ne distinguent pas un formulaire affiché d'un formulaire envoyé : vérifier les connexions échouées d'Odoo si l'adresse n'est pas un robot connu")
    case "$VPN_TYPE" in
        Tor) notes+=("sortie Tor : partagée par de nombreux utilisateurs ; un bannissement temporaire (fail2ban) convient mieux qu'un bannissement long") ;;
        VPN) notes+=("VPN ($VPN_NOM) : les autres clients de ce VPN partagent l'adresse") ;;
        Relay) notes+=("relais ($VPN_NOM) : l'adresse est partagée, la personne réelle est derrière") ;;
    esac
    [[ "$PROV_TYPE" == acces ]] && notes+=("adresse d'un fournisseur d'accès : réattribuée à d'autres abonnés avec le temps")
    for j in "${ETAT_JAILS[@]}"; do notes+=("fail2ban la bannit en ce moment (jail $j, temporaire)"); done
    [[ -n "$ETAT_CROWDSEC" ]] && notes+=("bloquée par la liste communautaire CrowdSec ($ETAT_CROWDSEC)")
    (( ETAT_LISIBLE == 0 && EUID != 0 )) && notes+=("état des bannissements non lisible sans root : verdict à confirmer avec sudo")

    INV_VERDICT="$verdict"; INV_RAISON="$(printf '%s ; ' "${raisons[@]}")"; INV_RAISON="${INV_RAISON% ; }"
    resultats_enregistrer
    echo
    echo "  ${C_BOLD}ANALYSE ET RECOMMANDATION${C_RESET}"
    # 2.152: the white list comparison is always printed, before the verdict (a team address, a protected place or an nginx allow rule is never banned).
    n_blanche=$(tr ' ' '\n' <<< "${TEAM_IPS:-}" | grep -c . || true)
    n_lieux=$(printf '%s\n' "${LIEUX_LIGNES:-}" | grep -c . || true)
    n_allow=$(tr ' ' '\n' <<< "${ALLOWED_IPS_CACHE:-}" | grep -c . || true)
    if [[ -n "$prot" ]]; then
        echo "  Liste blanche : oui ($prot)"
    else
        echo "  Liste blanche : non, comparée à $n_blanche adresse(s) de l'équipe, $n_lieux plage(s) de lieux protégés et $n_allow règle(s) allow de nginx"
    fi
    case "$verdict" in
        BANNIR|"À EXAMINER") echo "  Verdict : ${C_MAL}$verdict${C_RESET}" ;;
        "GARDER LE BANNISSEMENT"|"LAISSER À FAIL2BAN"|"LAISSER À CROWDSEC"|"REFUSER LE ROBOT PAR SON NOM") echo "  Verdict : ${C_YELLOW}$verdict${C_RESET}" ;;
        *) echo "  Verdict : ${C_GREEN}$verdict${C_RESET}" ;;
    esac
    for j in "${raisons[@]}"; do echo "    - $j"; done
    for j in "${notes[@]}"; do echo "    · $j" | colorer_enquete; done
    [[ -n "$cmd" ]] && echo "  Commande : ${C_BOLD}$cmd${C_RESET}"
    echo "  RÉSUMÉ|$ip|$verdict|$INV_RAISON|${ETAT_F2B_BANS:-0}|${INV_SCORE:-0}" >> "${INV_RESUME_FILE:-/dev/null}"      # 2.79: read by app-log-live.py too; 2.85: score as 6th field
}

# --- 2.97: --verify-bots: are the addresses refused with 403 by bot_blocker.conf really robots? -------------------------------------------
# A User-Agent can look like a robot while a PERSON is behind it (python-requests script of a volunteer, monitoring tool, old browser).
# For each address refused by the User-Agent rule, the evidence of a person: address of the team (white list), Odoo account logged in from it
# (« Login successful », 100 days), pages seen normally with a real browser from the same address (active access log). For a robot that gives the
# name of a known search engine or company (Googlebot, bingbot, Applebot, Amazonbot...): its DNS name, checked both ways (dns_inverse).
# Verdict: confirmed robot, impostor, robot, probably a PERSON (exemption offered: /etc/default/nginx-tools-bot-exempt.conf, BOT_EXEMPT_DAYS days),
# CDN address (many visitors behind it: never exempted). Read-only, except the exemption confirmed by the administrator.
VERIFY_BOTS_MAX="${NGINX_LOG_AUDIT_VERIFY_BOTS_MAX:-20}"          # addresses examined at most (the most refused first)
VERIFY_BOTS_PAGES=3                                               # pages seen with a real browser from which the address is "probably a person"
# Robots whose operator documents the DNS check (reverse name, then forward lookup): NAME-IN-USER-AGENT|DOMAINS (a name outside these domains: impostor).
ROBOTS_VERIFIABLES=(
    "Googlebot|googlebot.com google.com googleusercontent.com"
    "AdsBot-Google|google.com"
    "bingbot|search.msn.com"
    "Applebot|applebot.apple.com"
    "Amazonbot|crawl.amazonbot.amazon"
    "YandexBot|yandex.ru yandex.net yandex.com"
    "Baiduspider|baidu.com baidu.jp"
    "PetalBot|petalsearch.com aspiegel.com"
    "AhrefsBot|ahrefs.com ahrefs.net"
    "DuckDuckBot|duckduckgo.com"
)

# regex_bot_blocker: the User-Agent patterns of bot_blocker.conf (installed, otherwise the copy of the repository) as ONE extended regular expression
# (case ignored by the caller). Empty if the file cannot be read.
regex_bot_blocker() {
    local conf="$BOT_BLOCKER_CONF"
    [[ -r "$conf" ]] || conf="$SCRIPT_DIR/nginx/conf.d/bot_blocker.conf"
    [[ -r "$conf" ]] || return 0
    awk '/^[[:space:]]*map[[:space:]]+\$http_user_agent[[:space:]]+\$is_bad_bot/ { dans = 1; next }
         dans && /^[[:space:]]*}/ { exit }
         dans && /^[[:space:]]*~\*/ { l = $0; sub(/^[[:space:]]*~\*/, "", l); sub(/[[:space:]]+1;[[:space:]]*$/, "", l); gsub(/\\ /, " ", l); r = r (r ? "|" : "") l }
         END { print r }' "$conf"
}

# robot_annonce UA: "NAME|DOMAINS" of the verifiable robot named in the User-Agent; nothing otherwise.
robot_annonce() {
    local entree nom
    for entree in "${ROBOTS_VERIFIABLES[@]}"; do
        nom=${entree%%|*}
        if [[ "${1,,}" == *"${nom,,}"* ]]; then printf '%s\n' "$entree"; return 0; fi
    done
    return 0
}


# entete_cdn FOURNISSEUR (2.150): the header that carries the visitor's address for this CDN; nothing when unknown here.
entete_cdn() {
    case "$1" in
        cloudflare) echo "CF-Connecting-IP" ;;
        akamai)     echo "True-Client-IP" ;;
        *)          : ;;
    esac
    return 0
}

# entete_lue_par_nginx [FICHIER] (2.150): the header nginx reads (real_ip_header of cdn-realip.conf); nothing when nginx reads the node address.
entete_lue_par_nginx() {
    local f="${1:-/etc/nginx/snippets/cdn-realip.conf}"
    [[ -r "$f" ]] || return 0
    sed -n 's/^[[:space:]]*real_ip_header[[:space:]][[:space:]]*\([^;[:space:]]*\)[[:space:]]*;.*/\1/p' "$f" | head -1
    return 0
}

# commande_levee_cdn IP (2.150): the command that lifts the ban of a CDN node; --unban-cdn only knows the Cloudflare ranges.
commande_levee_cdn() {
    if cdn_cloudflare "$1"; then echo "nginx-log-audit.sh --unban-cdn"; else echo "nginx-log-audit.sh --unban $1"; fi
    return 0
}

# refus_porte_ip IP (2.150): the refusals of the ban gate for IP (gate-refusals.tsv), one history line each: "date<TAB>text".
refus_porte_ip() {
    local f="${GATE_REFUSALS_LOG:-}"
    [[ -n "$f" && -r "$f" ]] || return 0
    awk -F'\t' -v ip="$1" '$3 == ip { printf "%s\tfail2ban : bannissement REFUSÉ par la porte de nginx-log-audit.sh (%s) : aucun blocage appliqué\n", $1, $4 }' "$f"
    return 0
}


# exemption_de IP: "LABEL<TAB>OPTIONS" of the exemption in force that covers IP (listes_exemptions); nothing otherwise.
exemption_de() {
    local adr lib opts _n
    declare -F listes_exemptions >/dev/null || return 0
    while IFS=$'\037' read -r adr lib opts _n; do
        [[ -n "$adr" ]] && ip_dans "$1" "$adr" && { printf '%s\t%s\n' "$lib" "$opts"; return 0; }
    done < <(listes_exemptions)
    return 0
}

# verifier_robots_403 LINES: section "[1 bis]" of the report (or --verify-bots): one verdict per address refused with 403 by the User-Agent rule.
# Sets ROBOTS_PERSONNES (addresses that are probably people, not exempt yet), used by exemptions_proposer.
ROBOTS_PERSONNES=()
verifier_robots_403() {
    local lignes="$1" re ip n ua raisons verdict annonce dom nom pages logins lieu exe fin_exe d r
    ROBOTS_PERSONNES=()
    re=$(regex_bot_blocker)
    if [[ -z "$re" ]]; then
        echo "  ${C_YELLOW}[ATTN]${C_RESET} bot_blocker.conf illisible : vérification des robots refusés impossible."
        return 0
    fi
    # address<TAB>count<TAB>most frequent User-Agent, of the 403 whose User-Agent matches bot_blocker.conf, the most refused first
    local liste
    liste=$(printf '%s\n' "$lignes" | RE="$re" awk -F'"' '
        $3 ~ /^ 403 / { ua = $6; if (tolower(ua) ~ tolower(ENVIRON["RE"])) { split($1, a, " "); n[a[1]]++; c[a[1] SUBSEP ua]++ } }
        END { for (k in c) { split(k, p, SUBSEP); if (c[k] > best[p[1]]) { best[p[1]] = c[k]; u[p[1]] = p[2] } }
              for (ip in n) printf "%s\t%d\t%s\n", ip, n[ip], u[ip] }' | sort -t$'\t' -k2,2nr | head -n "$VERIFY_BOTS_MAX")
    if [[ -z "$liste" ]]; then
        echo "${C_GREEN}RIEN${C_RESET} (aucune adresse refusée par la règle des User-Agent)"
        return 0
    fi
    charger_logins
    while IFS=$'\t' read -r ip n ua; do
        [[ -z "$ip" ]] && continue
        raisons=(); verdict=""
        if protected_ip_reason "$ip" >/dev/null 2>&1 && [[ "$(protected_ip_reason "$ip" | sed -n 2p)" == refus ]]; then
            continue                                            # this server, local loop, private network: not visitors
        fi
        for lieu in $TEAM_IPS; do
            if ip_dans "$ip" "$lieu"; then
                if [[ "$lieu" == */* ]]; then raisons+=("adresse de l'équipe (liste blanche, plage $lieu)"); else raisons+=("adresse de l'équipe (liste blanche)"); fi
                break
            fi
        done
        logins=$(logins_odoo "$ip" | head -3 | paste -sd ';' - | sed 's/;/ ; /g')
        [[ -n "$logins" ]] && raisons+=("compte Odoo connecté depuis cette adresse : $logins")
        pages=$(grep -F -- "$ip " "$ACCESS_LOG" 2>/dev/null | RE="$re" STATIC_RE="${STATIC_RE:-\\.(css|js|png|jpe?g|gif|svg|ico|webp|woff2?)}" awk -F'"' -v ip="$ip" '
            { split($1, a, " "); if (a[1] != ip) next
              split($3, s, " "); if (s[1] !~ /^[23]/) next
              ua = $6; if (tolower(ua) ~ tolower(ENVIRON["RE"])) next
              if (ua !~ /^Mozilla\/5\.0 .*(Firefox|Chrome|Safari|Edg)\//) next
              split($2, r, " "); if (r[2] ~ ENVIRON["STATIC_RE"]) next
              p++ }
            END { print p + 0 }')
        (( pages >= VERIFY_BOTS_PAGES )) && raisons+=("$pages pages vues normalement avec un navigateur depuis cette adresse")
        annonce=$(robot_annonce "$ua")
        if [[ -n "$annonce" ]]; then
            nom=$(dns_inverse "$ip")
            dom=""
            for d in ${annonce#*|}; do
                if [[ "$nom" == *"(confirmé)" ]] && [[ "${nom%% *}" == *".$d" || "${nom%% *}" == "$d" ]]; then dom="$d"; break; fi
            done
            if [[ -n "$dom" ]]; then verdict="${C_GREEN}robot confirmé${C_RESET} (${annonce%%|*} : nom DNS vérifié ${nom%% *})"
            else verdict="${C_RED}imposteur${C_RESET} (se dit ${annonce%%|*}, mais nom DNS : $nom)"; fi
        fi
        if [[ -z "$verdict" && ${#raisons[@]} -gt 0 ]]; then
            if adresse_cdn "$ip"; then
                verdict="${C_YELLOW}adresse d'un CDN${C_RESET} (plusieurs visiteurs derrière : jamais exemptée ; voir CF-Connecting-IP)"
            else
                exe=$(exemption_de "$ip")
                if [[ -n "$exe" ]]; then
                    fin_exe=""
                    if [[ "$exe" == *temporaire=* ]]; then fin_exe=" jusqu'au ${exe##*temporaire=}"; fi
                    verdict="${C_YELLOW}probablement une PERSONNE${C_RESET}, déjà exemptée (${exe%%$'\t'*}$fin_exe)"
                else
                    verdict="${C_YELLOW}probablement une PERSONNE${C_RESET} : refusée à tort par la règle des User-Agent"
                    ROBOTS_PERSONNES+=("$ip")
                fi
            fi
        fi
        [[ -n "$verdict" ]] || verdict="robot (aucun signe d'une personne)"
        printf '  ▶ %-15s 403 ×%-5s %s\n' "$ip" "$n" "${ua:0:90}"
        printf '      Verdict : %s\n' "$verdict"
        for r in ${raisons[@]+"${raisons[@]}"}; do printf '      - %s\n' "$r"; done
    done <<< "$liste"
    return 0
}

# exemption_ajouter IP LABEL: writes IP into /etc/default/nginx-tools-bot-exempt.conf with [temporaire DATE] (BOT_EXEMPT_DAYS days), created from its
# template when missing (rights 644); then nginx-hardening.sh --dns-refresh regenerates bot-exempt-geo.conf (nginx -t, reload). 0 on success.
exemption_ajouter() {
    local ip="$1" lib="$2" f fin modele
    f="${NGINX_TOOLS_BOT_EXEMPT:-${LISTES_EXEMPTION_DEFAUT:-/etc/default/nginx-tools-bot-exempt.conf}}"
    if [[ ! -w "$(dirname "$f")" && ! -w "$f" ]]; then
        echo "  ${C_RED}[FAIL]${C_RESET} $f : écriture impossible (lancer avec sudo)." >&2; return 1
    fi
    if [[ ! -f "$f" ]]; then
        modele="$SCRIPT_DIR/doc/${NGINX_TOOLS_I18N_LANGUE:-fr}/nginx-tools-bot-exempt.conf.example"
        [[ -r "$modele" ]] || modele="$SCRIPT_DIR/doc/fr/nginx-tools-bot-exempt.conf.example"
        if [[ -r "$modele" ]]; then cp "$modele" "$f"; else : > "$f"; fi
        chmod 644 "$f"
    fi
    fin=$(date -d "+${BOT_EXEMPT_DAYS} days" '+%Y-%m-%d %H:%M:%S' 2>/dev/null) || fin=""
    if (( BOT_EXEMPT_DAYS > 0 )) && [[ -n "$fin" ]]; then
        printf '%-18s # %s  [temporaire %s]\n' "$ip" "${lib//[\[\]#]/}" "$fin" >> "$f"
    else
        printf '%-18s # %s\n' "$ip" "${lib//[\[\]#]/}" >> "$f"
    fi
    echo "  ${C_GREEN}[OK]${C_RESET}   $ip ajoutée à $f$([[ -n "$fin" ]] && (( BOT_EXEMPT_DAYS > 0 )) && echo " (jusqu'au $fin)")."
    if [[ -x "$SCRIPT_DIR/nginx-hardening.sh" ]]; then
        if NGINX_TOOLS_BOT_EXEMPT="$f" "$SCRIPT_DIR/nginx-hardening.sh" --dns-refresh; then
            echo "  ${C_GREEN}[OK]${C_RESET}   nginx mis à jour (nginx-hardening.sh --dns-refresh)."
        else
            echo "  ${C_YELLOW}[ATTN]${C_RESET} nginx-hardening.sh --dns-refresh a échoué : l'exemption sera appliquée au prochain passage (cron, 15 min) ou par nginx-hardening.sh --update."
        fi
    else
        echo "  ${C_YELLOW}[ATTN]${C_RESET} nginx-hardening.sh absent : lancer nginx-hardening.sh --update pour appliquer l'exemption."
    fi
}

# exemptions_proposer: for each address of ROBOTS_PERSONNES, on a terminal and without --no-prompt: asks, then exempts (exemption_ajouter).
# Otherwise: the command to run.
exemptions_proposer() {
    local ip
    (( ${#ROBOTS_PERSONNES[@]} )) || return 0
    if [[ ! -t 0 || "$NO_PROMPT" == "1" ]]; then
        echo "  Pour exempter du refus par User-Agent (${BOT_EXEMPT_DAYS} jours) : sudo nginx-log-audit.sh --bot-exempt IP   (${ROBOTS_PERSONNES[*]})"
        return 0
    fi
    for ip in "${ROBOTS_PERSONNES[@]}"; do
        if demander_oui "  Exempter $ip du refus par User-Agent pendant ${BOT_EXEMPT_DAYS} jours ? [o/N] "; then
            exemption_ajouter "$ip" "personne vérifiée par nginx-log-audit.sh --verify-bots le $(date '+%Y-%m-%d')"
        fi
        (( DEMANDER_INTERROMPU )) && break
    done
    return 0
}

# --- --investigate IP1 IP2 ... (2.78) ---------------------------------------------------------------------------------
# 2.186: the logs are read ONCE for all the addresses and the investigations run in parallel (lot_preparer, enqueter_lot), as --unban-recommended
# does since 2.88. Before, each address started a full investigation that decompressed the whole history four times: 24 addresses took
# more than 4 minutes. The RÉSUMÉ lines are also written to the caller's INV_RESUME_FILE (app-log-live.py, b key).
if (( ${#INV_LISTE[@]} > 1 )); then
    INV_RESUME_APPELANT="${INV_RESUME_FILE:-}"
    mapfile -t INV_LISTE < <(printf '%s\n' "${INV_LISTE[@]}" | awk 'NF && !vu[$0]++')
    lot_preparer "${INV_LISTE[@]}"
    if [[ -z "$LOT_DIR" ]]; then echo "ERREUR: dossier temporaire impossible à créer (${TMPDIR:-/tmp})." >&2; exit 1; fi
    if [[ -n "$C_RESET" ]]; then export REPORT_ERR_COULEUR=1; fi        # the output of each investigation goes through a file: colours kept
    enqueter_lot "${INV_LISTE[@]}"
    INV_RESUME_FILE="$LOT_DIR/resume"
    for inv_ip in "${INV_LISTE[@]}"; do
        sed -E '/^(List[a-z]+ :|Journ[a-z]+ d.[^:]+:)/d' "$LOT_DIR/out.$inv_ip" 2>/dev/null || true      # said once, by this run
        cat -- "$LOT_DIR/res.$inv_ip" 2>/dev/null >> "$INV_RESUME_FILE" || true
        echo
    done
    if [[ -n "$INV_RESUME_APPELANT" ]]; then cat -- "$INV_RESUME_FILE" >> "$INV_RESUME_APPELANT" || true; fi
    echo "=============================================================="
    echo " SYNTHÈSE DES ${#INV_LISTE[@]} ADRESSES ENQUÊTÉES"
    echo "=============================================================="
    printf '  %-40s %-30s %s\n' "IP" "Verdict" "Raison principale"
    for inv_ip in "${INV_LISTE[@]}"; do
        ligne=$(grep -F "|$inv_ip|" "$INV_RESUME_FILE" | tail -1)
        IFS='|' read -r _ _ inv_verdict inv_raison _ <<< "$ligne"
        printf '  %-40s %-30s %s\n' "$inv_ip" "${inv_verdict:-(enquête incomplète)}" "$(printf '%s' "${inv_raison%% ; *}" | cut -c1-100)"
    done
    echo
    inv_cmds=$(awk -F'|' '$3 == "BANNIR" { print "  nginx-log-audit.sh --ban " $2 } $3 == "LEVER LE BANNISSEMENT" { print "  nginx-log-audit.sh --unban " $2 }' "$INV_RESUME_FILE" | sort -u)
    if [[ -n "$inv_cmds" ]]; then
        echo "Commandes à lancer (chacune vérifie de nouveau et demande confirmation) :"
        printf '%s\n' "$inv_cmds"
    else
        echo "Aucune commande à lancer : ni bannissement ni levée recommandés."
    fi

    exit 0
fi

# --- --investigate IP : enquete complete sur TOUT l'historique disponible (actif + rotations + .gz) ------------------
if [[ -n "$INVESTIGATE_IP" ]]; then
    echo "=============================================================="
    echo " ENQUÊTE SUR $INVESTIGATE_IP (serveur $(hostname -s 2>/dev/null || echo inconnu), tout l'historique : $ENV, rotations et .gz compris)"
    echo "=============================================================="
    echo
    LOT_IP="$INVESTIGATE_IP"
    # 2.196: one address alone also reads the logs once (four times before). Without nginx-log-scan: read as before, step by step.
    if [[ -z "${NGINX_TOOLS_BATCH_CACHE:-}" ]] && scan_programme >/dev/null; then lot_preparer "$INVESTIGATE_IP"; fi
    # 2.40: first WHEN and WHY the address was banned (firewall, fail2ban, CrowdSec) - even without any request to the site.
    afficher_bannissements "$INVESTIGATE_IP" "  "
    # 2.145: SSH attempts of the address (sshd journal): shown here, and counted in the score of investigate_and_propose below.
    tentatives_ssh "$INVESTIGATE_IP"
    INV_SRC="$STATE_DIR/.investigate.$$"
    INIT_ALL_TMP_FILES+=("$INV_SRC")
    trap 'ec=$?; rm -f "${INIT_ALL_TMP_FILES[@]}"; lot_arreter; exit "$ec"' EXIT
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/access.sel" ]]; then
        lot_extrait "$NGINX_TOOLS_BATCH_CACHE" access.sel "$INVESTIGATE_IP" > "$INV_SRC"      # 2.88: shared read of the site log
    else
        merge_all_rotations "${ORIG_ACCESS_LOG:-$ACCESS_LOG}" "$INV_SRC" "$INVESTIGATE_IP" > /dev/null      # 2.136: lines of this address only
    fi
    # 2.79: the requests REFUSED by our nginx rules are logged to blocked-probes.log (same format), not to the site log: they are requests of the
    # address too. Without them, 132.196.59.85 (28 probes of .php files refused, 2 requests in the site log) scored 1/7 while its evidence said
    # "justifié", and --ban refused what app-log-live.py and web-monitor.py proposed.
    INV_REFUS=0
    inv_ipre=$(printf '%s' "$INVESTIGATE_IP" | sed 's/[.]/\\./g')
    # 2.184: YunoHost writes one log per domain (*-access.log); the requests to the raw IP address and to unknown names go to the log of the
    # default server, /var/log/nginx/access.log, that the profile does not name. 188.166.120.67 (539 shell commands in the URL, 2026-12-13)
    # was "Aucune requête" in --investigate while --evidence found it there.
    INV_DEFAUT=0
    # 2.200: BigBlueButton too (its profile names one file, bigbluebutton.access.log). 85.11.167.37, 2026-12-23: 304 probes in access.log,
    # 5 requests in the log of the site: score 0/7, "aucune action".
    if journal_serveur_defaut; then
        INV_DEFAUT=$(lire_chrono /var/log/nginx/access.log* | { grep -E "^$inv_ipre " || true; } | tee -a "$INV_SRC" | wc -l)
        if (( INV_DEFAUT > 0 )); then
            echo "  Serveur par défaut de nginx (/var/log/nginx/access.log : adresse IP brute ou nom inconnu) : $INV_DEFAUT requête(s) de $INVESTIGATE_IP"
        fi
    fi
    if compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null; then
        # 2.200: a probe sent to the default server is in access.log AND in blocked-probes.log (nginx-hardening.sh 2.183): counted once, and not
        # as refused (the default server answers as before).
        INV_REFUS=$(lire_chrono /var/log/nginx/blocked-probes.log* | { grep -E "^$inv_ipre " || true; } \
            | if (( INV_DEFAUT > 0 )); then sans_doublons_defaut "$inv_ipre"; else cat; fi | tee -a "$INV_SRC" | sans_decouverte | wc -l)
    fi
    CATCHALL_MERGED="$STATE_DIR/.investigate-catchall.$$"
    INIT_ALL_TMP_FILES+=("$CATCHALL_MERGED")
    if [[ -n "${NGINX_TOOLS_BATCH_CACHE:-}" && -e "$NGINX_TOOLS_BATCH_CACHE/catchall.sel" ]]; then
        # 2.88: a non-empty file stays non-empty (comment line "#"), as the code below tells "no sensor log" from "no request from this address"
        { awk -v ip="$INVESTIGATE_IP" '$1 == ip' "$NGINX_TOOLS_BATCH_CACHE/catchall.sel"; [[ -s "$NGINX_TOOLS_BATCH_CACHE/catchall.sel" ]] && echo '#'; } > "$CATCHALL_MERGED" || true
    else
        [[ -n "$CATCHALL_LOG" ]] && { merge_all_rotations "$CATCHALL_LOG" "$CATCHALL_MERGED" > /dev/null 2>&1 || true; }       # every address: an empty file means "no sensor log"
    fi
    INV_REC=$(scan_ips "$INV_SRC" "$INVESTIGATE_IP") || true
    INV_PROPOSER=0
    if [[ -z "$INV_REC" ]]; then
        # 2.78: the advice still uses what is known - the bans, the catch-all sensor, the owner of the block.
        read -r INV_NCA _ INV_CA_SENS INV_CA_URLS <<< "$(compter_catchall "$INVESTIGATE_IP")"
        if (( ${INV_NCA:-0} > 0 )); then      # 2.216: the requests are shown, not only counted
            echo "Aucune requête de $INVESTIGATE_IP au site ($ENV) : elle a visé l'adresse IP du serveur ou un nom inconnu."
            infos_reseau "$INVESTIGATE_IP"
            sensor_details "$INVESTIGATE_IP"
        else
            echo "Aucune requête de $INVESTIGATE_IP dans l'historique disponible du site ($ENV) : les requêtes refusées par nginx et"
            echo "celles du capteur catch-all n'y sont pas - voir « Bannissements » ci-dessus, ou : nginx-log-audit.sh --evidence $INVESTIGATE_IP"
        fi
        INV_CA_SWEEP=0
        INV_IP="$INVESTIGATE_IP"; INV_TOTAL=0; INV_SCORE=0; INV_HOSTILE=0; INV_ENGINE=0; INV_LOGINS=""; INV_UAS=""; INV_URLS=""
        # shellcheck disable=SC2034  # investigation values: always defined here, read by no one in this version
        INV_FAMS=""
        # shellcheck disable=SC2034  # investigation values: always defined here, read by no one in this version
        INV_NSCRIPT=0
        INV_MAXP=0
        # shellcheck disable=SC2034  # investigation values: always defined here, read by no one in this version
        INV_NPROBE=0
        # shellcheck disable=SC2034  # investigation values: always defined here, read by no one in this version
        INV_NERR=0
        # shellcheck disable=SC2034  # investigation values: always defined here, read by no one in this version
        INV_NSESSION=0
        INV_MOTIFS=""; SIGNE_FORT=0; INV_SWEEP=0
        INV_PTR=$(run timeout --foreground 3 host "$INVESTIGATE_IP" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//' | head -1) || INV_PTR=""
        reseau_lire "$INVESTIGATE_IP" || true
        vpn_lire "$INVESTIGATE_IP"
        INV_MOTIFS_LISTE=()
        # 2.135: the catch-all sensor and the hostile /24 block count in the score, as in investigate_and_propose (+1 each):
        # an address with 14 attempts at the sensor and no request to the site showed "0/7", read as "nothing against it".
        # No ban can come from it: BANNIR needs requests to the site (INV_TOTAL > 0), or a sweep of the sensor (2.208, below).
        if (( ${INV_NCA:-0} > 0 )); then SIGNE_FORT=1; INV_HOSTILE=1; INV_SCORE=$((INV_SCORE + 1)); INV_MOTIFS="${INV_NCA} tentatives au capteur catch-all (IP brute ou domaine inconnu)"; fi
        bloc_env_check "$INVESTIGATE_IP" "" ""        # 2.125: the same rule as in investigate_and_propose
        if (( BLOC_ENV_N >= BLOC_ENV_MIN )); then
            INV_SCORE=$((INV_SCORE + 1))
            SIGNE_FORT=1; INV_HOSTILE=1; INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }bloc ${BLOC_ENV_PREFIXE}.0/24 : $BLOC_ENV_N autres adresses sondent des fichiers .env"
        fi
        # 2.191: the SSH attempts count here too, as in investigate_and_propose: 770 attempts gave "no trace, score 0/7, lift the ban"
        if [[ "$SSH_IP" == "$INVESTIGATE_IP" ]]; then
            if (( SSH_ESSAIS >= SSH_SEUIL_SCORE )); then
                INV_SCORE=$((INV_SCORE + 1)); INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }$SSH_ESSAIS tentatives de connexion SSH (journal sshd)"
                if (( SSH_HOSTILES >= SSH_SEUIL_HOSTILE )); then SIGNE_FORT=1; INV_HOSTILE=1; fi
            fi
            if (( SSH_REUSSIES > 0 )); then INV_SCORE=$((INV_SCORE + 2)); INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }connexion SSH réussie ($SSH_REUSSIES)"; fi
        fi
        # 2.208: the same points as in investigate_and_propose. A sweep can lead to a ban without any request to the site; the lines "▶" and
        # "Score N/7" are those that the gate of --ban reads. A member (Odoo account) or a protected address never gets them.
        if (( ${INV_CA_SENS:-0} >= CATCHALL_SENS_MIN )); then
            INV_SCORE=$((INV_SCORE + 1)); INV_HOSTILE=$((INV_HOSTILE + 1))
            INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }$INV_CA_SENS requêtes de fichiers sensibles au capteur catch-all"
        fi
        if (( ${INV_CA_URLS:-0} >= CATCHALL_SWEEP_MIN )); then
            INV_CA_SWEEP=1; INV_SCORE=$((INV_SCORE + 1)); INV_HOSTILE=$((INV_HOSTILE + 1))
            INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }balayage du capteur catch-all ($INV_CA_URLS fichiers sensibles différents)"
        fi
        # 2.216: a slow robot reaches the verdict of the gate like a sweep, with the same protections (INV_CA_SWEEP)
        read -r INV_NPERSIST INV_HPERSIST <<< "$(persistent_probes "$INVESTIGATE_IP")"
        if (( INV_NPERSIST >= PERSIST_REQUESTS && INV_HPERSIST >= PERSIST_HOURS )); then
            INV_CA_SWEEP=1; SIGNE_FORT=1; INV_SCORE=$((INV_SCORE + 2)); INV_HOSTILE=$((INV_HOSTILE + 1))
            INV_MOTIFS="${INV_MOTIFS:+$INV_MOTIFS ; }sondes persistantes : $INV_NPERSIST requêtes de fichiers sensibles refusées, sur $INV_HPERSIST heures différentes"
        fi
        if (( INV_CA_SWEEP )); then
            charger_logins
            INV_LOGINS=$(logins_odoo "$INVESTIGATE_IP")
        fi
        (( INV_SCORE > 7 )) && INV_SCORE=7
        if (( INV_CA_SWEEP && INV_SCORE >= BAN_THRESHOLD )) && [[ -z "$INV_LOGINS" ]] && ! protected_ip_reason "$INVESTIGATE_IP" >/dev/null 2>&1 \
           && ! ip_already_blocked "$INVESTIGATE_IP" >/dev/null; then
            echo
            echo "  ▶ $INVESTIGATE_IP : $INV_NCA requêtes au capteur catch-all, aucune au site"
            echo "      Signes d'hostilité : $INV_HOSTILE ($INV_MOTIFS)" | colorer_enquete
            # 2.212: a sweep can come through a relay shared by many people (Cloudflare WARP): no ban recommended, as in investigate_and_propose
            reseau_lire "$INVESTIGATE_IP" || true
            INV_CDN=$(cdn_noeud "$INVESTIGATE_IP" "$INV_PTR" "$RESEAU_ORG" "$RESEAU_NET")
            if [[ -n "$INV_CDN" ]]; then
                echo "      → Score $INV_SCORE/7 - adresse d'un CDN ($INV_CDN) : plusieurs visiteurs derrière elle, pas de bannissement proposé." | colorer_enquete
            else
                echo "      ${C_MAL}→ Score $INV_SCORE/7 : bannissement recommandé.${C_RESET}"
            fi
        fi
        recommander
        exit 0
    fi
    inv_portee="dans tout l'historique disponible"
    (( INV_REFUS > 0 )) && inv_portee="$inv_portee, dont $INV_REFUS refusées par nginx (blocked-probes.log)"
    investigate_and_propose "$INV_REC" "$(dirname "${ORIG_ACCESS_LOG:-$ACCESS_LOG}")/$(basename "${ORIG_ACCESS_LOG:-$ACCESS_LOG}")*  (zgrep et xzgrep pour les .gz et .xz)" "$inv_portee"
    if [[ "$ENQUETE_INCOHERENTE" != "1" ]]; then recommander; fi
    # The question only in a terminal, as root, without --no-prompt (otherwise the advice already gives the command).
    if [[ "$INV_PROPOSER" == "1" && "$INV_VERDICT" == BANNIR && "$NO_PROMPT" != "1" && -t 0 && -t 1 && "$EUID" -eq 0 ]]; then confirm_and_ban "$INVESTIGATE_IP"; fi
    exit 0
fi

# --- --unban-check : other points to re-check every day (read-only; this program runs them and shows the commands) ------
# Each check prints [OK], [ATTN] or [FAIL] and the command that shows the same thing by hand. The section can be copied
# as it is and sent for a review. Arguments: the manual bans examined (may be empty).
SUSPECTES_IPS=(); SUSPECTES_BANNIES=0; SUSPECTES_PARTAGEES=0
# revue_lot ACCESS_LOG... (2.197): section 3 read every log of the site again for each address displayed (20 addresses: 22 reads). The logs are
# now read once for all the addresses found in blocked-probes.log: REVUE_LOT is a shared read (chrono.*) used by refused_and_served,
# urls_refusees and urls_servies; chemins.200 (nginx-log-scan only): the pages answered with 200, to look for the secret files.
REVUE_LOT=""
revue_lot() {
    local LOT_DIR bin cle
    REVUE_LOT=$(mktemp -d "${TMPDIR:-/tmp}/nginx-log-audit-lot.XXXXXX") || { REVUE_LOT=""; return 0; }
    trap 'ec=$?; lot_arreter; exit "$ec"' EXIT
    LOT_DIR="$REVUE_LOT"
    progres "Lecture unique des journaux pour les adresses refusées par nginx (section 3)"
    cle=$(chrono_cle /var/log/nginx/blocked-probes.log*)
    NGINX_TOOLS_BATCH_CACHE="" lire_chrono /var/log/nginx/blocked-probes.log* 2>/dev/null > "$LOT_DIR/blocked"
    awk '$1 ~ /^[0-9a-fA-F:][0-9a-fA-F.:]+$/ && !vu[$1]++ { print $1 }' "$LOT_DIR/blocked" > "$LOT_DIR/ips.txt"
    if [[ -s "$LOT_DIR/ips.txt" ]] && bin=$(scan_programme); then
        # shellcheck disable=SC2012  # names of log files (no spaces), same order as lire_chrono
        { ls -1tr -- "$@" 2>/dev/null || true; } | scan_plan first "chrono.$(chrono_cle "$@")"
        printf '%s\n' "$@" | scan_plan paths chemins.200
        if ! "$bin" --plan "$LOT_DIR/plan.tsv" --addresses "$LOT_DIR/ips.txt" --output "$LOT_DIR" --jobs "$(lot_travaux)" > /dev/null 2>&1; then
            rm -f "$LOT_DIR"/chrono.* "$LOT_DIR/chemins.200"
        fi
    fi
    if [[ ! -e "$LOT_DIR/chrono.$(chrono_cle "$@")" ]]; then
        NGINX_TOOLS_BATCH_CACHE="" lire_chrono "$@" 2>/dev/null | awk -v ips="$LOT_DIR/ips.txt" 'BEGIN { while ((getline l < ips) > 0) w[l] = 1 } $1 in w' > "$LOT_DIR/chrono.$(chrono_cle "$@")" || true
    fi
    mv "$LOT_DIR/blocked" "$LOT_DIR/chrono.$cle"
}
revue_controles() {
    local -a bans=("$@")
    local ip jails j n_att=0 acces_glob croise x nb
    local -a fichiers_acces=()
    acces_glob="$(dirname "${ORIG_ACCESS_LOG:-$ACCESS_LOG}")/$(basename "${ORIG_ACCESS_LOG:-$ACCESS_LOG}")*"
    echo
    echo "=============================================================="
    echo " AUTRES POINTS À RE-VÉRIFIER (contrôles lancés par ce programme, lecture seule)"
    echo "=============================================================="
    # 1) Team and protected addresses among the manual bans: a ban on one of them is an error to correct at once.
    echo "${C_BOLD}1) Adresses de l'équipe et lieux protégés parmi les bannissements manuels${C_RESET}"
    echo "   Commande : iptables -S INPUT | grep -- '-j DROP'"
    for ip in "${bans[@]}"; do
        if protected_ip_reason "$ip" >/dev/null 2>&1; then
            n_att=$((n_att + 1))
            echo "   ${C_RED}[ATTN]${C_RESET} $ip est bannie alors qu'elle est protégée : $(protected_ip_reason "$ip" | head -n 1)"
        fi
    done
    if (( n_att == 0 )); then echo "   ${C_GREEN}[OK]${C_RESET} aucune adresse protégée parmi les ${#bans[@]} bannissements manuels"; fi
    # 2) fail2ban: the jails that ban automatically (refusals, failed logins, catch-all)
    echo
    echo "${C_BOLD}2) Jails fail2ban${C_RESET}"
    echo "   Commande : fail2ban-client status"
    jails=""
    if command -v fail2ban-client >/dev/null 2>&1; then
        jails=$(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ' ' | tr ',' ' ') || jails=""
    fi
    if [[ -n "$jails" ]]; then
        echo "   ${C_GREEN}[OK]${C_RESET} jails actives : $jails"
        for j in $jails; do
            nb=$(run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Currently banned:[[:space:]]*//p') || nb=""
            # 2.69 : la liste des adresses bannies (ligne « Banned IP list » de fail2ban), pas seulement leur nombre
            ips_j=$(run fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p') || ips_j=""
            echo "   [i] $j : ${nb:-?} IP bannies en ce moment (commande : fail2ban-client status $j)"
            if [[ -n "$ips_j" ]]; then echo "       ${ips_j}"; fi
        done
    else
        echo "   ${C_RED}[FAIL]${C_RESET} fail2ban inaccessible ou sans jail : les bannissements automatiques ne sont pas appliqués"
    fi
    # 3) Addresses refused by nginx AND served normal pages (200). 2.192: an address that asked for sensitive files is a SUSPECT, whatever
    #    pages it read; only the others can be visitors refused by mistake (rule 6 or 9 of securite-commune.conf, for example).
    echo
    echo "${C_BOLD}3) Adresses refusées par nginx et servies normalement (200) : suspectes ou faux positifs${C_RESET}"
    echo "   Commande : grep -F \"IP \" /var/log/nginx/blocked-probes.log"
    if compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null && compgen -G "$acces_glob" >/dev/null; then
        mapfile -t fichiers_acces < <(compgen -G "$acces_glob")
        # Loopback (requêtes locales, par exemple un contrôle du serveur) : jamais un faux positif, exclu ici.
        # 2.149: the WHOLE logs, never the batch cache of --unban-check (lot_preparer keeps only the lines of the BANNED addresses: an
        # address refused and served without being banned was never listed here).
        # 2.197: revue_lot reads them once, for every address of blocked-probes.log.
        revue_lot "${fichiers_acces[@]}"
        croise=$(NGINX_TOOLS_BATCH_CACHE="$REVUE_LOT" refused_and_served "${fichiers_acces[@]}") || croise=""
        if [[ -n "$croise" ]]; then
            SUSPECTES_IPS=(); SUSPECTES_BANNIES=0; SUSPECTES_PARTAGEES=0        # 2.193: read by enqueter_suspectes
            local n_susp n_autres n_sens rang=0 etat partagees=0
            n_susp=$(printf '%s\n' "$croise" | awk -F'\t' '$1 > 0 { n++ } END { print n + 0 }')
            n_autres=$(printf '%s\n' "$croise" | awk -F'\t' '$1 == 0 { n++ } END { print n + 0 }')
            if (( n_susp > 0 )); then
                echo "   ${C_RED}[ATTN]${C_RESET} ${n_susp} adresse(s) SUSPECTE(S) : fichiers sensibles demandés, même si d'autres pages ont répondu 200 (10 maximum, les plus actives d'abord) :"
            fi
            while IFS=$'\t' read -r n_sens x; do
                [[ -n "$x" ]] || continue
                rang=$((rang+1))
                if (( n_sens > 0 )); then
                    if cdn_cloudflare "$x"; then SUSPECTES_PARTAGEES=$((SUSPECTES_PARTAGEES + 1))
                    elif ip_already_blocked "$x" > /dev/null; then SUSPECTES_BANNIES=$((SUSPECTES_BANNIES + 1))
                    else SUSPECTES_IPS+=("$x"); fi
                    (( rang <= 10 )) || continue
                    etat=""
                    if adresse_cdn "$x"; then etat=" ; adresse PARTAGÉE (CDN ou relais) : ne pas bannir"; partagees=1
                    elif etat=$(ip_already_blocked "$x"); then etat=" ; $etat"; else etat=""; fi
                    echo "       ${C_MAL}$x SUSPECTE${C_RESET} : ${n_sens} demande(s) de fichiers sensibles${etat}"
                else
                    if (( rang == n_susp + 1 )); then
                        echo "   ${C_YELLOW}[ATTN]${C_RESET} ${n_autres} autre(s) adresse(s) refusée(s) sans fichier sensible : faux positif possible (10 maximum) :"
                    fi
                    (( rang <= n_susp + 10 )) || continue
                fi
                echo "       $x, refusées : $(NGINX_TOOLS_BATCH_CACHE="$REVUE_LOT" urls_refusees "$x" 2 | awk -F'\t' '{ printf "%sx %s ; ", $1, $2 }')"
                echo "       $x, servies (200) : $(NGINX_TOOLS_BATCH_CACHE="$REVUE_LOT" urls_servies "$x" 2 "${fichiers_acces[@]}" | awk -F'\t' '{ printf "%sx %s ; ", $1, $2 }')"
            done <<< "$croise"
            if (( n_susp > 0 )); then echo "   Enquêtes sur toutes les adresses suspectes : à la fin de ce rapport"; fi
            if (( partagees )); then echo "   [i] adresse partagée : le robot et de vrais visiteurs passent par la même adresse ; nginx refuse déjà ces fichiers"; fi
        else
            echo "   ${C_GREEN}[OK]${C_RESET} aucune adresse refusée n'a reçu de page 200"
        fi
        # 2.192: the only dangerous case: the sensitive file itself was answered with 200
        local servis
        # 2.197: no page answered with 200 looks like a secret file (usual case): nothing to count, no other read of the logs
        servis=""
        if [[ ! -e "$REVUE_LOT/chemins.200" ]] || S_RE="$SENSITIVE_SECRETS" awk '$0 ~ ENVIRON["S_RE"] { n = 1; exit } END { exit !n }' "$REVUE_LOT/chemins.200"; then
            servis=$(NGINX_TOOLS_BATCH_CACHE="" secrets_servis "${fichiers_acces[@]}") || servis=""
        fi
        if [[ -n "$REVUE_LOT" ]]; then rm -rf "$REVUE_LOT"; REVUE_LOT=""; fi
        if [[ -n "$servis" ]]; then
            echo "   ${C_RED}[FAIL]${C_RESET} fichier sensible demandé et réponse 200 : ouvrir chaque adresse pour voir si le fichier est vraiment lisible (10 maximum) :"
            printf '%s\n' "$servis" | awk -F'\t' 'NR <= 10 { printf "       %sx %s  %s\n", $1, $3, $2 }'
        else
            echo "   ${C_GREEN}[OK]${C_RESET} aucun fichier sensible (.env, .git, clés, mots de passe) n'a été servi (200)"
        fi
    else
        echo "   [i] journal blocked-probes.log ou journal d'accès absent : rien à comparer"
    fi
    # 4) Logs used by the checks above (fail2ban history and refusals), readable?
    echo
    echo "${C_BOLD}4) Journaux utilisés par ces contrôles${C_RESET}"
    echo "   Commande : ls -l /var/log/fail2ban.log* /var/log/nginx/blocked-probes.log*"
    if compgen -G "${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}*" >/dev/null; then
        echo "   ${C_GREEN}[OK]${C_RESET} historique fail2ban présent (rotations comprises)"
    else
        echo "   ${C_RED}[ATTN]${C_RESET} historique fail2ban introuvable : l'origine des anciens bannissements ne peut plus être vérifiée"
    fi
    if compgen -G "/var/log/nginx/blocked-probes.log*" >/dev/null; then
        echo "   ${C_GREEN}[OK]${C_RESET} journal blocked-probes.log présent"
    else
        echo "   ${C_YELLOW}[ATTN]${C_RESET} blocked-probes.log absent : les refus des règles 4 à 11 ne sont pas journalisés"
    fi
    # 5) Bans to look at by hand, with the commands to run (paste their output for a review).
    echo
    echo "${C_BOLD}5) Bannissements à vérifier à la main (commandes à lancer)${C_RESET}"
    if (( ${#REVOIR_IPS[@]} == 0 )); then
        echo "   ${C_GREEN}[OK]${C_RESET} aucun bannissement à revoir"
    else
        for ip in "${REVOIR_IPS[@]}"; do
            echo "   ${C_YELLOW}$ip${C_RESET}"
            echo "       nginx-log-audit.sh --investigate $ip --no-prompt"
            echo "       grep -h -F \"$ip\" ${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}*"
        done
    fi
    # 6) 2.80: the investigations of those bans, run by this program (the full report of each: the command of section 5).
    if (( ${#REVOIR_IPS[@]} > 0 )); then
        enquetes_compactes "${REVOIR_IPS[@]}"
        echo
        echo "   Pour une relecture : copiez les sections 1 à 6 de ce rapport."
    else
        echo
        echo "   Pour une relecture : copiez les sections 1 à 5 de ce rapport."
    fi
}

# enqueter_suspectes (2.193): the investigation of EVERY suspect of section 3 (SUSPECTES_IPS: not only the 10 displayed; the banned addresses and the
# ranges of Cloudflare are left out), asked once in a terminal. A separate run: its batch reads the logs once for all the addresses. The bans
# recommended are asked by OWNER of the address (2.198: 108 questions one by one led to mistakes): all the addresses of the group are displayed with
# their score and reason, then "all", "none" or "one by one". An unknown owner makes no group. Ctrl-C stops the questions; each one goes through --ban (white list, evidence, score). Its input is /dev/null: a refused ban stays refused
# (the exception "type BANNIR" needs a terminal) and is written in gate-refusals.tsv.
# bannir_suspecte RANG (0..): the ban of a_bannir[RANG]; variables of enqueter_suspectes.
bannir_suspecte() {
    local ip="${a_bannir[$1]}"
    # 2.196: at the first yes, one read of the logs for this address and the next ones; --ban checks each of them on it (white list, evidence
    # and score as always). Read again when it is too old (LOT_FRAIS_S): the user may take time to answer.
    if ! lot_frais "$LOT_DIR" "$ip"; then lot_nettoyer; LOT_PREUVES=1; lot_preparer "${a_bannir[@]:$1}"; fi
    progres "Bannissement de $ip (nginx-log-audit.sh --ban)"
    relancer_action --ban "$ip" --yes --reason "${pourquoi[$ip]}" < /dev/null
    if ip_already_blocked "$ip" > /dev/null; then fait=$((fait + 1)); else echec=$((echec + 1)); fi      # relancer_action never fails: look at the firewall
}
enqueter_suspectes() {
    local n=${#SUSPECTES_IPS[@]} resume ip ligne verdict raison score fait=0 echec=0
    local -a args a_bannir=()
    local -A pourquoi=() proprio=()
    local i=0 j taille n_groupes groupe=0 mode
    (( n > 0 )) || return 0
    args=(--investigate "${SUSPECTES_IPS[@]}")
    [[ "${ENV:-}" =~ ^(dev|lab|prod)$ ]] && args=("$ENV" "${args[@]}")
    echo
    echo "=============================================================="
    echo " ENQUÊTES SUR LES ADRESSES SUSPECTES DE LA SECTION 3"
    echo "=============================================================="
    echo "$n adresse(s) à enquêter ; laissées de côté : $SUSPECTES_BANNIES déjà bannie(s), $SUSPECTES_PARTAGEES partagée(s) (Cloudflare)"
    if [[ "$NO_PROMPT" == "1" || ! -t 0 || ! -t 1 ]]; then
        echo "Commande : nginx-log-audit.sh ${args[*]}"
        return 0
    fi
    if ! demander_oui "Enquêter maintenant sur ces $n adresse(s) ? [o/N] "; then
        echo "Aucune enquête. Plus tard : nginx-log-audit.sh ${args[*]}"
        return 0
    fi
    [[ -n "$APP_FORCE" ]] && args+=(--app "$APP_FORCE")
    resume=$(mktemp)
    # the progress lines (error output) stay visible; the full reports are not displayed: one line per address below
    NGINX_TOOLS_BATCH_CACHE="" INV_RESUME_FILE="$resume" NGINX_TOOLS_LANG=fr bash "$SELF_PATH" "${args[@]}" --no-prompt > /dev/null || true
    echo
    printf '  %-40s %-30s %-6s %s\n' "IP" "Verdict" "Score" "Raison principale"
    for ip in "${SUSPECTES_IPS[@]}"; do
        ligne=$(awk -F'|' -v ip="$ip" '$2 == ip { l = $0 } END { print l }' "$resume")
        IFS='|' read -r _ _ verdict raison _ score <<< "$ligne"
        [[ "$verdict" == "BANNIR" ]] && { a_bannir+=("$ip"); pourquoi["$ip"]="enquête $(date '+%Y-%m-%d %H:%M') (--unban-check, section 3) : score ${score:-?}/7, $raison"; }
        printf '  %-40s %-30s %-6s %s\n' "$ip" "${verdict:-(enquête incomplète)}" "${score:-?}/7" "$(printf '%s' "${raison%% ; *}" | cut -c1-90)"
    done
    rm -f "$resume" || true
    echo
    echo "Détail d'une adresse : nginx-log-audit.sh --investigate IP"
    n=${#a_bannir[@]}
    if (( n == 0 )); then echo "${C_GREEN}[OK]${C_RESET} aucun bannissement recommandé par ces enquêtes"; return 0; fi
    echo "${C_RED}[ATTN]${C_RESET} $n bannissement(s) recommandé(s) : ${a_bannir[*]}"
    echo "Réversible : nginx-log-audit.sh --unban IP. Durée selon l'origine de chaque adresse (hébergeur : $BAN_DAYS_HOSTING jours)."
    # owner of each address (memorised by the investigations), the biggest groups first
    for ip in "${a_bannir[@]}"; do
        reseau_lire "$ip" || true
        proprio["$ip"]="${RESEAU_LABEL:-?$ip}"
    done
    mapfile -t a_bannir < <(for ip in "${a_bannir[@]}"; do printf '%s\t%s\n' "${proprio[$ip]}" "$ip"; done \
        | awk -F'\t' '{ g[NR] = $1; a[NR] = $2; n[$1]++; if (!($1 in p)) p[$1] = NR } END { for (i = 1; i <= NR; i++) printf "%d\t%d\t%d\t%s\n", n[g[i]], p[g[i]], i, a[i] }' \
        | sort -k1,1nr -k2,2n -k3,3n | cut -f4)
    n_groupes=$(printf '%s\n' "${proprio[@]}" | sort -u | wc -l)
    echo "Une question par propriétaire ; Entrée = non ; Ctrl-C = arrêter ici, sans toucher aux adresses suivantes."
    while (( i < n )); do
        ip="${a_bannir[i]}"; taille=1; groupe=$((groupe + 1))
        while (( i + taille < n )) && [[ "${proprio[${a_bannir[i+taille]}]}" == "${proprio[$ip]}" ]]; do taille=$((taille + 1)); done
        echo
        if [[ "${proprio[$ip]}" == "?$ip" ]]; then echo "  $groupe/$n_groupes  ${C_BOLD}Propriétaire inconnu${C_RESET}"
        else echo "  $groupe/$n_groupes  ${C_BOLD}${proprio[$ip]}${C_RESET} : $taille adresse(s)"; fi
        for (( j = i; j < i + taille; j++ )); do echo "      ${a_bannir[j]} : ${pourquoi[${a_bannir[j]}]#*: }"; done
        mode=""
        if (( taille == 1 )); then
            if demander_oui "  Bannir $ip maintenant ? [o/N] "; then mode=toutes; fi
        elif demander_oui "  Bannir ces $taille adresses ? [o = toutes / N = aucune / d = une par une] "; then mode=toutes
        elif [[ "$DEMANDER_REPONSE" == d ]]; then mode=detail; fi
        for (( j = i; j < i + taille; j++ )); do
            [[ -n "$mode" && "$DEMANDER_INTERROMPU" != "1" ]] || break
            if [[ "$mode" == detail ]] && ! demander_oui "    Bannir ${a_bannir[j]} (${pourquoi[${a_bannir[j]}]#*: }) ? [o/N] "; then continue; fi
            bannir_suspecte "$j"
        done
        if [[ "$DEMANDER_INTERROMPU" == "1" ]]; then echo "  Arrêt demandé : adresses restantes non bannies."; break; fi
        i=$((i + taille))
    done
    lot_nettoyer
    echo
    echo "Bannies : $fait ; laissées : $((n - fait - echec)) ; échecs : $echec"
}

# --- --unban-check : reevalue chaque bannissement manuel avec la logique ACTUELLE, sur tout l'historique --------------
if [[ "$DO_UNBAN_CHECK" == "1" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --unban-check nécessite root (lecture des règles du pare-feu)." >&2
        exit 1
    fi
    echo "=============================================================="
    echo " RÉÉVALUATION DES BANNISSEMENTS MANUELS ($ENV — tout l'historique, rotations et .gz compris)"
    echo "=============================================================="
    mapfile -t BANS < <(list_manual_bans_locaux)
    if (( ${#BANS[@]} == 0 )); then
        echo "${C_GREEN}Aucun bannissement manuel en place (iptables INPUT « -s IP -j DROP », ufw « deny from »).${C_RESET}"
        revue_controles
        enqueter_suspectes
        exit 0
    fi
    echo "${#BANS[@]} bannissements manuels à réévaluer avec la logique actuelle (bannissement justifié seulement"
    echo "selon l'enquête --investigate de chaque adresse : le même verdict, la même logique)."
    n_lever=0; n_garder=0; n_trace=0; n_leve=0; n_verif=0; n_incoh=0; i=0
    REVOIR_IPS=()
    # 2.136: the investigations are made first, as for --unban-recommended: the logs are read ONCE for all the addresses (lot_preparer)
    # and up to NGINX_TOOLS_JOBS investigations run in parallel (enqueter_lot). Each address used to start a full --investigate that read
    # 6 months of logs again (archives included), one address after the other. The same code gives the same verdict; the display and
    # the questions below stay one address at a time. Cached results (CACHE_HEURES, never a lift) are read first.
    uc_cache_dir=$(mktemp -d "${TMPDIR:-/tmp}/nginx-log-audit-cache.XXXXXX") || uc_cache_dir=""
    uc_a_enqueter=()
    for bip in "${BANS[@]}"; do
        [[ -n "$bip" ]] || continue
        if [[ -n "$uc_cache_dir" ]] && cache_enquete "$bip" "$uc_cache_dir/out.$bip" "$uc_cache_dir/res.$bip"; then continue; fi
        uc_a_enqueter+=("$bip")
    done
    [[ -n "$uc_cache_dir" ]] && ENQUETES_PRETES+=("$uc_cache_dir")
    if (( ${#uc_a_enqueter[@]} > 0 )); then
        lot_preparer "${uc_a_enqueter[@]}"
        if [[ -n "$LOT_DIR" ]]; then enqueter_lot "${uc_a_enqueter[@]}"; ENQUETES_PRETES+=("$LOT_DIR"); fi
    fi
    for bip in "${BANS[@]}"; do
        i=$((i + 1))
        IFS=$'\t' read -r quand justif origine < <(awk -F'\t' -v ip="$bip" '$3 == ip && $2 == "banni" { d = $1; r = (NF >= 4) ? $4 : ""; o = (NF >= 5) ? $5 : "" }
                                                     $3 == ip && $2 == "justifie" && NF >= 4 { r = $4 " (ajoutée le " $1 ")" }
                                                     END { printf "%s\t%s\t%s\n", d, r, o }' "$BAN_LOG" 2>/dev/null) || { quand=""; justif=""; origine=""; }
        echo
        # (No "${quand:-...}" here: when the variable is set, this form returns it ITSELF - date doubled.)
        if [[ -n "$quand" ]]; then quand="le $quand"; else quand="(date inconnue : bannissement antérieur à la 1.34, ou posé à la main)"; fi
        echo "--- [$i/${#BANS[@]}] $bip — banni $quand${origine:+ par $origine}"
        if [[ -n "$justif" && "$justif" != "-" ]]; then echo "    Justification : $justif"
        else echo "    Justification : non enregistrée (bannissement antérieur à la 2.40) ; pour l'ajouter : nginx-log-audit.sh --ban $bip --reason \"…\""; fi
        evaluer_bannissement "$bip"
        case "$UNBAN_VERDICT" in
            lever) n_lever=$((n_lever + 1)); UNBAN_SUMMARY+=("$bip|lever") ;;
            levé) n_lever=$((n_lever + 1)); n_leve=$((n_leve + 1)); UNBAN_SUMMARY+=("$bip|leve") ;;
            garder) n_garder=$((n_garder + 1)) ;;
            verifier) n_verif=$((n_verif + 1)); REVOIR_IPS+=("$bip") ;;
            incoherente) n_incoh=$((n_incoh + 1)); REVOIR_IPS+=("$bip") ;;
            *) n_trace=$((n_trace + 1)); REVOIR_IPS+=("$bip") ;;
        esac
    done
    echo
    echo "=============================================================="
    # 2.121: one line per counter, the number in a fixed column first (labels last, so accents do not shift the alignment),
    # coloured: green when nothing needs action, yellow for lifts to make, red for traces or checks to review.
    echo "${C_BOLD}BILAN${C_RESET} : ${#BANS[@]} bannissements"
    printf '   %s%4s%s  %s\n' "$C_GREEN" "$n_garder" "$C_RESET" "justifiés"
    if (( n_lever > 0 )); then bilan_c="$C_YELLOW"; else bilan_c="$C_GREEN"; fi
    printf '   %s%4s%s  %s%s\n' "$bilan_c" "$n_lever" "$C_RESET" "levées recommandées" "$([[ $n_leve -gt 0 ]] && echo " (dont $n_leve effectuées)")"
    for bilan_ligne in "sans trace:$n_trace" "à vérifier:$n_verif" "incohérentes:$n_incoh"; do
        bilan_val="${bilan_ligne#*:}"
        if (( bilan_val > 0 )); then bilan_c="$C_RED"; else bilan_c="$C_GREEN"; fi
        printf '   %s%4s%s  %s\n' "$bilan_c" "$bilan_val" "$C_RESET" "${bilan_ligne%%:*}"
    done
    echo "=============================================================="
    # Sommaire (2.45) : au-dela de UNBAN_SUMMARY_MIN IP a lever, la liste est repetee ici pour la relecture.
    if (( ${#UNBAN_SUMMARY[@]} > UNBAN_SUMMARY_MIN )); then
        echo
        echo "${C_BOLD}SOMMAIRE DES IP À DÉBANNIR : ${#UNBAN_SUMMARY[@]} IP${C_RESET}"
        for sum_entry in "${UNBAN_SUMMARY[@]}"; do
            sum_ip="${sum_entry%%|*}"
            if [[ "${sum_entry#*|}" == "leve" ]]; then
                echo "  $sum_ip - ${C_GREEN}levée effectuée${C_RESET}"
            else
                echo "  $sum_ip - ${C_YELLOW}levée recommandée${C_RESET}"
            fi
        done
        echo "  (Chaque levée demande confirmation, IP par IP)"
        echo "=============================================================="
    fi
    revue_controles "${BANS[@]}"
    enqueter_suspectes
    ENQUETES_PRETES=()
    lot_nettoyer
    [[ -n "$uc_cache_dir" ]] && rm -rf "$uc_cache_dir"
    exit 0
fi

# --- Public IP and operating system, for the report header ---
# Short timeout (3s): must never block the script for long if the server has no outbound access or if the
# IP detection service is unavailable.
log "curl -s --max-time 3 https://icanhazip.com"
PUBLIC_IP=$(run curl -s --max-time 3 https://icanhazip.com 2>/dev/null | tr -d '[:space:]') || true
# Validation de forme (IPv4 ou IPv6 grossier) : curl peut renvoyer une page d'erreur non vide (proxy, portail
# captive portal, network restriction) rather than a real connection error - a non-empty text is not necessarily an IP.
if [[ "$PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$PUBLIC_IP" =~ ^[0-9a-fA-F:]+$ ]]; then
    # Memorisee pour protected_ip_reason (y compris lors d'un --ban ulterieur, qui ne refait pas cette requete).
    echo "$PUBLIC_IP" > "$STATE_DIR/public-ip" 2>/dev/null || true
fi
# Requetes de NOS programmes (2.7) : boucle locale, adresses de ce serveur (dont l'IP publique), User-Agent marque
# "app-health-check/". Excluded from the report sections and from --stats: these are voluntary tests (traversal test,
# curl User-Agent, database manager...), not visitors nor attacks. The ERROR log is not
# pas filtre : si l'application tombe, les erreurs provoquees par le test de sante sont justement le signal utile.
NOS_IPS="127.0.0.1 ::1 $(hostname -I 2>/dev/null || true)"
[[ "$PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$PUBLIC_IP" =~ ^[0-9a-fA-F:]+$ ]] && NOS_IPS="$NOS_IPS $PUBLIC_IP"
NOS_PROGRAMMES_RE="^($(tr ' ' '\n' <<< "$NOS_IPS" | grep . | sort -u | sed 's/[.]/\\./g' | paste -sd'|')) |app-health-check/"
filtrer_nos_programmes() { grep -vE "$NOS_PROGRAMMES_RE" || true; }
compter_nos_programmes() { grep -cE "$NOS_PROGRAMMES_RE" || true; }

# --- 2.63 --compare : the last 24 hours against the 24 hours before (read-only; the file holds addresses: mode 600) -------------
# Windows: "now" = [now - 24 h, now] ; "before" = [now - 48 h, now - 24 h[. Blocked = 403, 404, 405, 429, 444 (same list as --stats).
# The times of the access log are read in the local time of this server, as the filter --last does. Our own programs
# (filtrer_nos_programmes) are left out, as in the other reports.
compare_report() {
    local file="$1" now src counts
    umask 077                       # the report and the temporary files hold addresses: never readable by others
    now=$(date +%s)
    src=$(mktemp "$STATE_DIR/.compare-src.XXXXXX")
    counts=$(mktemp "$STATE_DIR/.compare-counts.XXXXXX")
    filter_last_hours "$ACCESS_LOG" 48 | filtrer_nos_programmes > "$src"
    awk -v now="$now" -F'"' '
    BEGIN {
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " ")
        for (i = 1; i <= 12; i++) mois[M[i]] = i
    }
    {
        if (!match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+ [+-][0-9]+\]/)) next
        d = substr($0, RSTART + 1, RLENGTH - 2)
        split(d, p, /[\/: ]/)
        if (!(p[2] in mois)) next
        t = mktime(p[3] " " mois[p[2]] " " p[1] " " p[4] " " p[5] " " p[6])
        if (t < now - 172800 || t > now) next
        w = (t >= now - 86400) ? "now" : "before"
        split($3, st, " "); code = st[1] + 0
        split($1, ipf, " "); ip = ipf[1]
        chemin = $2
        total[w]++
        if (code >= 400 && code < 500) e4[w]++
        if (code >= 500) e5[w]++
        if (code == 403 || code == 404 || code == 405 || code == 429 || code == 444) {
            bloques[w]++
            bloque_chemin[w SUBSEP chemin]++; bloque_ip[w SUBSEP ip]++
            cles_chemin[chemin] = 1; cles_ip[ip] = 1
        }
        ips[w SUBSEP ip] = 1
    }
    END {
        printf "T\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", total["now"] + 0, total["before"] + 0, e4["now"] + 0, e4["before"] + 0,
               e5["now"] + 0, e5["before"] + 0, bloques["now"] + 0, bloques["before"] + 0
        for (k in ips) { split(k, kk, SUBSEP); if (kk[1] == "now") ip_now++; else ip_avant++ }
        printf "U\t%d\t%d\n", ip_now + 0, ip_avant + 0
        for (c in cles_chemin) printf "C\t%d\t%d\t%s\n", bloque_chemin["now" SUBSEP c] + 0, bloque_chemin["before" SUBSEP c] + 0, c
        for (a in cles_ip) printf "I\t%d\t%d\t%s\n", bloque_ip["now" SUBSEP a] + 0, bloque_ip["before" SUBSEP a] + 0, a
    }' "$src" > "$counts"
    {
        echo "=============================================================="
        echo " Comparaison nginx — $ENV — $(hostname) — $(date "+%Y-%m-%d %H:%M:%S $(zone_locale 2>/dev/null || date +%Z)")"
        echo " Dernières 24 h comparées aux 24 h précédentes. Lecture seule. Ce fichier contient des adresses IP (mode 600)."
        echo "=============================================================="
        awk -F'\t' '
        function variation(a, b) {
            if (b == 0) return (a == 0) ? "stable" : "nouveau"
            return sprintf("%+.0f %%", (a - b) * 100 / b)
        }
        $1 == "T" {
            printf "Requêtes         : %8d  (24 h précédentes : %8d)  variation %s\n", $2, $3, variation($2, $3)
            printf "Erreurs 4xx      : %8d  (24 h précédentes : %8d)  variation %s\n", $4, $5, variation($4, $5)
            printf "Erreurs 5xx      : %8d  (24 h précédentes : %8d)  variation %s\n", $6, $7, variation($6, $7)
            printf "Bloquées (403/404/405/429/444) : %d  (24 h précédentes : %d)  variation %s\n", $8, $9, variation($8, $9)
        }
        $1 == "U" { printf "Adresses IP distinctes : %d  (24 h précédentes : %d)\n", $2, $3 }' "$counts"
        echo
        echo "--- Chemins bloqués les plus fréquents (24 dernières heures) ---"
        awk -F'\t' '$1 == "C"' "$counts" | sort -t$'\t' -k2,2nr | head -10 | awk -F'\t' '{ printf "  %6d  (avant : %6d)  %s\n", $2, $3, $4 }'
        echo
        echo "--- Adresses IP bloquées les plus fréquentes (24 dernières heures) ---"
        awk -F'\t' '$1 == "I"' "$counts" | sort -t$'\t' -k2,2nr | head -10 | awk -F'\t' '{ printf "  %6d  (avant : %6d)  %s\n", $2, $3, $4 }'
        echo
        echo "Les 24 heures précédentes sont une fenêtre glissante : un pic de la période en cours se lit par rapport à elles,"
        echo "pas à une référence fixe. Un 404 est souvent Odoo qui répond « introuvable » : vérifiez le détail avec --stats --last 24."
    } > "$file.tmp.$$"
    mv -f "$file.tmp.$$" "$file" 2>/dev/null || { rm -f "$file.tmp.$$"; rm -f "$src" "$counts"; echo "ERREUR: écriture impossible : $file" >&2; return 1; }
    chmod 600 "$file" 2>/dev/null || true
    rm -f "$src" "$counts"
    echo "Comparaison écrite dans $file (mode 600)."
    return 0
}
if ! [[ "$PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$PUBLIC_IP" =~ ^[0-9a-fA-F:]+$ ]]; then
    PUBLIC_IP="indisponible (pas d'accès sortant, ou réponse inattendue du service de détection)"
fi

if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null  # fichier systeme lu a l'execution, pas un fichier du projet
OS_NAME=$(. /etc/os-release && echo "$PRETTY_NAME") || true
    [[ -z "$OS_NAME" ]] && OS_NAME="$(uname -sr)"
else
    OS_NAME="$(uname -sr)"
fi

# --- Date of the last execution (before updating it to the current date/time) ---
LASTRUN_FILE="$STATE_DIR/${ENV}-lastrun"
LASTRUN_PREVIOUS="jamais executee avant"
[[ -f "$LASTRUN_FILE" ]] && LASTRUN_PREVIOUS=$(cat "$LASTRUN_FILE")
date "+%Y-%m-%d %H:%M:%S $(zone_locale 2>/dev/null || date +%Z)" > "$LASTRUN_FILE"

# Displays the lines added to $1 since the last call (position kept in $2), UNLESS --history-active is active:
# in that case, the whole file is displayed (last_pos forced to 0), and the position is still updated at the
# end - the following calls become incremental normally again.
new_lines() {
    local file="$1" state_file="$2" total_lines last_pos
    total_lines=$(wc -l < "$file")
    last_pos=0
    if [[ "$DO_INIT" != "1" && -f "$state_file" ]]; then
        last_pos=$(cat "$state_file")
    fi
    (( last_pos > total_lines )) && last_pos=0
    if (( total_lines > last_pos )); then
        tail -n "+$((last_pos + 1))" "$file"
    fi
    echo "$total_lines" > "$state_file"
}

# Returns only the lines of $1 whose nginx timestamp falls within the last $2 hours. Does
# NEVER touch the incremental position files (STATE_DIR/*.pos): --last is a one-off query on a
# time window, independent of the "new since the last call" tracking. Uses mawk (not gawk) + "date -f -"
# to convert all the dates in ONE PASS (fast even on tens of thousands of lines), rather than
# a call to "date" per line (too slow). A line whose date cannot be extracted (very rare, corrupted
# log) gets epoch 0 (1970) - it is therefore silently excluded from any recent window rather than
# faire echouer le script.
filter_last_hours() {
    local file="$1" hours="$2" cutoff dates_tmp epochs_tmp
    cutoff=$(date -d "-${hours} hours" +%s)
    dates_tmp="$STATE_DIR/.tmp_dates.$$"
    epochs_tmp="$STATE_DIR/.tmp_epochs.$$"
    awk '
    {
        line = $0
        if (match(line, /\[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}\]/)) {
            datestr = substr(line, RSTART+1, RLENGTH-2)
            split(datestr, a, "/")
            day=a[1]; mon=a[2]; rest=a[3]
            split(rest, b, ":")
            year=b[1]; hh=b[2]; mi=b[3]
            split(b[4], c, " ")
            ss=c[1]; tz=c[2]
            printf "%s %s %s %s:%s:%s %s\n", day, mon, year, hh, mi, ss, tz
        } else {
            print "1 Jan 1970 00:00:00 +0000"
        }
    }' "$file" > "$dates_tmp"
    date -f "$dates_tmp" +%s 2>/dev/null > "$epochs_tmp"
    paste -d'\t' "$epochs_tmp" "$file" | awk -F'\t' -v c="$cutoff" '$1+0 >= c {sub($1"\t","",$0); print}'
    rm -f "$dates_tmp" "$epochs_tmp"
}

# --verify-bots (action): the verification over the whole active access log (or --last HOURS), then the exemptions offered; read-only otherwise.
if [[ "$DO_VERIFY_BOTS" == "1" ]]; then
    echo "--- Robots refusés (403) par la règle des User-Agent : sont-ils vraiment des robots ? ---"
    if [[ -n "$LAST_HOURS" ]]; then verif_lignes=$(filter_last_hours "$ACCESS_LOG" "$LAST_HOURS"); else verif_lignes=$(cat "$ACCESS_LOG" 2>/dev/null || true); fi
    verifier_robots_403 "$(printf '%s\n' "$verif_lignes" | filtrer_nos_programmes)"
    exemptions_proposer
    exit 0
fi

# --bot-exempt IP (action): exempts IP from the 403 by User-Agent (BOT_EXEMPT_DAYS days), after the checks and a confirmation (--yes: none).
if [[ -n "$BOT_EXEMPT_IP" ]]; then
    if ! [[ "$BOT_EXEMPT_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$BOT_EXEMPT_IP" =~ ^[0-9a-fA-F:]+$ ]]; then
        echo "ERREUR : --bot-exempt : adresse IP attendue (reçu : $BOT_EXEMPT_IP)." >&2; exit 2
    fi
    if adresse_cdn "$BOT_EXEMPT_IP"; then
        echo "ERREUR : $BOT_EXEMPT_IP est une adresse de CDN : l'exempter exempterait tous les visiteurs derrière elle. Refusé." >&2; exit 1
    fi
    exe=$(exemption_de "$BOT_EXEMPT_IP")
    if [[ -n "$exe" ]]; then echo "$BOT_EXEMPT_IP est déjà exemptée (${exe%%$'\t'*})."; exit 0; fi
    echo "Exemption du refus par User-Agent : $BOT_EXEMPT_IP, ${BOT_EXEMPT_DAYS} jours (0 : sans fin). Seule la règle des User-Agent est levée :"
    echo "les limites de débit, les autres règles et les bannissements restent appliqués."
    if (( ! ASSUME_YES )); then
        if [[ ! -t 0 ]]; then echo "ERREUR : pas de terminal pour confirmer : ajouter --yes." >&2; exit 1; fi
        demander_oui "Confirmer ? [o/N] " || { echo "Rien n'a été modifié."; exit 0; }
    fi
    exemption_ajouter "$BOT_EXEMPT_IP" "${BAN_REASON:-exemption manuelle (nginx-log-audit.sh --bot-exempt) le $(date '+%Y-%m-%d')}"
    exit $?
fi

# 2.63 --compare: read-only report written to a file, then the program stops (no lock, no change to the state of the other reports)
if [[ "$DO_COMPARE" == "1" ]]; then
    [[ -n "$COMPARE_FILE" ]] || COMPARE_FILE="$STATE_DIR/compare-${ENV:-site}-$(date +%Y%m%d-%H%M%S).txt"
    compare_report "$COMPARE_FILE"
    exit $?
fi

echo "=============================================================="
echo " Rapport nginx — $ENV — $(date "+%Y-%m-%d %H:%M:%S $(zone_locale 2>/dev/null || date +%Z)")"
echo " IP publique de ce serveur : $PUBLIC_IP"
echo " Système d'exploitation    : $OS_NAME"
if [[ -n "$LAST_HOURS" ]]; then
    echo " (--last ${LAST_HOURS}h actif : uniquement les entrées des $LAST_HOURS dernières heures, TOUTES sections)"
elif [[ "$DO_INIT" == "1" ]]; then
    echo " (--history-active actif : historique COMPLET du fichier, pas seulement le delta)"
else
    echo " (lignes nouvelles depuis la dernière exécution seulement)"
fi
echo " Dernière exécution : $LASTRUN_PREVIOUS"
echo "=============================================================="

log "Fichier access log : $ACCESS_LOG"
if [[ -n "$LAST_HOURS" ]]; then
    log "filter_last_hours \"$ACCESS_LOG\" $LAST_HOURS"
    ACCESS_NEW=$(filter_last_hours "$ACCESS_LOG" "$LAST_HOURS")
    # --stats must read this same filtered subset, not the complete file: written to a temporary file
    # pour que les commandes awk/grep de --stats (qui prennent un CHEMIN de fichier, pas une variable) le lisent.
    STATS_SOURCE_FILE="$STATE_DIR/.stats_source.$$"
    printf '%s\n' "$ACCESS_NEW" > "$STATS_SOURCE_FILE"
    INIT_ALL_TMP_FILES+=("$STATS_SOURCE_FILE")
    trap 'rm -f "${INIT_ALL_TMP_FILES[@]}"' EXIT
else
    if (( ${#MULTI_ACCESS[@]} > 0 )); then       # 2.106: new lines tracked per file (one log per domain)
        ACCESS_NEW=$(for f in "${MULTI_ACCESS[@]}"; do new_lines "$f" "$STATE_DIR/${ENV}-access.$(basename "$f").pos"; done)
    else
        ACCESS_NEW=$(new_lines "$ACCESS_LOG" "$STATE_DIR/${ENV}-access.pos")
    fi
    STATS_SOURCE_FILE="$ACCESS_LOG"
fi
N_NOS_PROGRAMMES=$(printf '%s\n' "$ACCESS_NEW" | compter_nos_programmes)
ACCESS_NEW=$(printf '%s\n' "$ACCESS_NEW" | filtrer_nos_programmes)
if (( N_NOS_PROGRAMMES > 0 )); then
    echo
    echo "($N_NOS_PROGRAMMES requêtes de nos propres programmes exclues de ce rapport : boucle locale, adresses de ce"
    echo " serveur, User-Agent app-health-check — tests volontaires, pas des visiteurs ni des attaques.)"
fi

echo
progres "Section [1] : 403 (bad bot) par User-Agent, fréquence"
echo "--- [1] 403 (bad bot) par User-Agent, fréquence ---"
# shellcheck disable=SC2016  # affiche la commande awk TELLE QUELLE : ses $ ne doivent pas etre remplaces
log 'awk -F"\"" '"'"'$3 ~ /^ 403 /{print $6}'"'"' | sort | uniq -c | sort -rn'
R1=$(printf '%s\n' "$ACCESS_NEW" | awk -F'"' '$3 ~ /^ 403 /{print $6}' | sort | uniq -c | sort -rn)
if [[ -z "$R1" ]]; then echo "${C_GREEN}RIEN${C_RESET}"; else echo "$R1"; fi
if [[ "$VERIFY_BOTS" == "1" && -n "$R1" ]]; then
    echo
    progres "Section [1 bis] : robots refusés en 403, vérification (--no-verify-bots pour l'omettre)"
    echo "--- [1 bis] Robots refusés (403) : sont-ils vraiment des robots ? ---"
    verifier_robots_403 "$ACCESS_NEW"
    exemptions_proposer
fi

echo
progres "Section [2] : 405 (méthode HTTP refusee)"
echo "--- [2] 405 (méthode HTTP refusee) ---"
log 'grep '"'"'" 405 '"'"''
R2=$(printf '%s\n' "$ACCESS_NEW" | grep '" 405 ' || true)
if [[ -z "$R2" ]]; then echo "${C_GREEN}RIEN${C_RESET}"; else printf '%s\n' "$R2" | surligner; fi

echo
progres "Section [3] : 444 dans le log nommé (pas le catch-all)"
echo "--- [3] 444 dans le log nommé (pas le catch-all) ---"
log 'grep '"'"'" 444 '"'"''
R3=$(printf '%s\n' "$ACCESS_NEW" | grep '" 444 ' || true)
if [[ -z "$R3" ]]; then echo "${C_GREEN}RIEN${C_RESET}"; else printf '%s\n' "$R3" | surligner; fi

echo
progres "Section [4] : 404 correspondant a la règle de traversee (%2e%2e, ../, ..\\)"
echo "--- [4] 404 correspondant a la règle de traversee (%2e%2e, ../, ..\\) ---"
log 'grep -E "\"(GET|POST|HEAD) [^\"]*(%2e%2e|\.\./|\.\.\\\\)"'
R4=$(printf '%s\n' "$ACCESS_NEW" | grep -E '"(GET|POST|HEAD) [^"]*(%2e%2e|\.\./|\.\.\\\\)' || true)
if [[ -z "$R4" ]]; then echo "${C_GREEN}RIEN${C_RESET}"; else printf '%s\n' "$R4" | surligner; fi

echo
progres "Section [5] : 429 (limitation de debit) par IP, fréquence"
echo "--- [5] 429 (limitation de debit) par IP, fréquence ---"
# shellcheck disable=SC2016  # affiche la commande awk TELLE QUELLE : ses $ ne doivent pas etre remplaces
log 'awk -F"\"" '"'"'$3 ~ /^ 429 /{print $1}'"'"' | awk '"'"'{print $1}'"'"' | sort | uniq -c | sort -rn'
R5=$(printf '%s\n' "$ACCESS_NEW" | awk -F'"' '$3 ~ /^ 429 /{print $1}' | awk '{print $1}' | sort | uniq -c | sort -rn)
if [[ -z "$R5" ]]; then
    echo "${C_GREEN}RIEN${C_RESET}"
else
    echo "${C_YELLOW}$R5${C_RESET}"
    echo "Note : vérifier si une de ces IP devrait figurer dans \$is_trusted_ip (conf.d/odoo-global.conf) — un usage"
    echo "       normal et intensif du backend Odoo par un compte connu peut declencher cette limite par erreur."
fi

echo
progres "Section [6] : 5xx (erreurs serveur — probablement Odoo, pas nginx)"
echo "--- [6] 5xx (erreurs serveur — probablement Odoo, pas nginx) ---"
log 'grep -E "\" 5[0-9]{2} "'
R6=$(printf '%s\n' "$ACCESS_NEW" | grep -E '" 5[0-9]{2} ' || true)
if [[ -z "$R6" ]]; then echo "${C_GREEN}RIEN${C_RESET}"; else printf '%s\n' "$R6" | surligner; fi

echo
progres "Section [7] : Erreurs upstream (error.log)"
echo "--- [7] Erreurs upstream (error.log) ---"
UPSTREAM_DOWN=""
if [[ -r "$ERROR_LOG" ]]; then
    log "tail incrémental sur $ERROR_LOG, recherche de 'connect() failed'"
    if (( ${#MULTI_ERROR[@]} > 0 )); then        # 2.106: new lines tracked per file (one log per domain)
        ERROR_NEW=$(for f in "${MULTI_ERROR[@]}"; do new_lines "$f" "$STATE_DIR/${ENV}-error.$(basename "$f").pos"; done)
    else
        ERROR_NEW=$(new_lines "$ERROR_LOG" "$STATE_DIR/${ENV}-error.pos")
    fi
    UPSTREAM_DOWN=$(printf '%s\n' "$ERROR_NEW" | grep "connect() failed" || true)
    if [[ -n "$UPSTREAM_DOWN" ]]; then
        echo "${C_RED}ATTENTION — upstream injoignable (Odoo ou son worker gevent down au moment de la requête) :${C_RESET}"
        echo "${C_RED}$UPSTREAM_DOWN${C_RESET}"
    fi
    OTHER_ALL=$(printf '%s\n' "$ERROR_NEW" | grep -v "connect() failed" || true)
    # Refusals WANTED by the configuration: "access forbidden by rule" (deny: site restricted by IP, e.g. DEV) and
    # "limiting requests" (rate limiting, counted in [429]) - summarized below, NOT listed as errors.
    REFUS_REGLE=$(printf '%s\n' "$OTHER_ALL" | grep "access forbidden by rule" || true)
    LIMITES_DEBIT=$(printf '%s\n' "$OTHER_ALL" | grep "limiting requests" || true)
    OTHER_ERRORS=$(printf '%s\n' "$OTHER_ALL" | grep -v -e "access forbidden by rule" -e "limiting requests" || true)
    OTHER_COUNT=$(printf '%s\n' "$OTHER_ERRORS" | grep -c . || true)
    if [[ -z "$UPSTREAM_DOWN" && "$OTHER_COUNT" -eq 0 ]]; then
        echo "${C_GREEN}RIEN${C_RESET}"
    elif [[ "$OTHER_COUNT" -gt 0 ]]; then
        echo "${C_YELLOW}$OTHER_ERRORS${C_RESET}"
    fi
    N_REFUS_REGLE=$(printf '%s\n' "$REFUS_REGLE" | grep -c . || true)
    if (( N_REFUS_REGLE > 0 )); then
        CLIENTS_REFUSES=$(printf '%s\n' "$REFUS_REGLE" | sed -n 's/.*client: \([^,]*\),.*/\1/p' | sort | uniq -c | sort -rn | head -3 \
            | awk '{ a[NR] = $2 " (" $1 ")" } END { for (i = 1; i <= NR; i++) printf "%s%s", a[i], (i < NR ? ", " : "") }')
        echo "  ${N_REFUS_REGLE} refus par règle d'accès (access forbidden by rule) — attendu : accès restreint par IP ; clients les plus actifs : ${CLIENTS_REFUSES}"
    fi
    N_LIMITES_DEBIT=$(printf '%s\n' "$LIMITES_DEBIT" | grep -c . || true)
    if (( N_LIMITES_DEBIT > 0 )); then
        echo "  ${N_LIMITES_DEBIT} requêtes freinées par la limitation de débit (voir [429])"
    fi
else
    echo "ATTENTION: $ERROR_LOG introuvable ou illisible."
fi

echo
progres "Section [8] : Capteur default_server (catch-all, tous domaines confondus)"
echo "--- [8] Capteur default_server (catch-all, tous domaines confondus) ---"
if [[ -r "$CATCHALL_LOG" ]]; then
    log "tail incrémental sur $CATCHALL_LOG"
    CATCHALL_NEW=$(new_lines "$CATCHALL_LOG" "$STATE_DIR/catchall.pos" | filtrer_nos_programmes)
    COUNT=$(printf '%s\n' "$CATCHALL_NEW" | grep -c . || true)
    echo "$COUNT nouvelles tentatives depuis le dernier passage."
    if (( COUNT > 0 )); then
        echo "Top 5 IP :"
        printf '%s\n' "$CATCHALL_NEW" | awk '{print $1}' | sort | uniq -c | sort -rn | head -5 \
            | awk -v m="$C_MAL" -v r="$C_RESET" '{ printf "%8s %s%s%s\n", $1, m, $2, r }' || true
    fi
else
    if [[ -z "$CATCHALL_LOG" ]]; then
        echo "Sans objet : pas de capteur catch-all dans la configuration de $APP_LABEL."
    else
        echo "ATTENTION: $CATCHALL_LOG introuvable ou illisible — capteur peut-être pas encore deploye sur ce serveur."
    fi
fi
echo

# --- [9] IP presenting ITSELF as SEVERAL robots of different organizations (probable identity spoofing) ---
# Only the User-Agents that declare themselves robots (Googlebot, GPTBot, SemrushBot...) count, grouped by family
# (organisation) : Googlebot, Googlebot-Image et GoogleOther forment UNE famille (Google), GPTBot, ChatGPT-User et
# OAI-SearchBot another (OpenAI), etc. An IP claiming to belong to several families at once has no
# legitimate explanation: no organization operates the robots of another - original case of this section, 11.55.161.77
# (Googlebot, GPTBot, ChatGPT-User, PerplexityBot from the same GCP VM, to look for sensitive files).
# BROWSER User-Agents are deliberately ignored: behind a NAT (company, university, mobile
# operator), dozens of devices with different OSes and browsers share a single IP - a variety of
# browsers is therefore NOT a signal (defect of version 1.20-1.21, which counted all the User-Agents).
progres "Section [9] : IP se présentant comme ${UA_ROTATION_THRESHOLD}+ robots d'organisations différentes"
echo "--- [9] IP se présentant comme ${UA_ROTATION_THRESHOLD}+ robots d'organisations différentes ---"
log "awk : familles de robots déclarées par IP (User-Agents de navigateurs ignorés), seuil ${UA_ROTATION_THRESHOLD}"
UA_ROTATION_SUMMARY=$(printf '%s\n' "$ACCESS_NEW" | awk -F'"' -v thresh="$UA_ROTATION_THRESHOLD" '
function family(ua,   l, t) {
    l = tolower(ua)
    gsub(/\+?https?:\/\/[^ ;)]*/, "", l)          # documentation URL ("+http://.../bot.html"): never a robot name
    if (l ~ /googlebot|googleother|google-inspectiontool|google-extended|adsbot-google|mediapartners-google|storebot-google|apis-google/) return "Google"
    if (l ~ /gptbot|chatgpt-user|oai-searchbot/) return "OpenAI"
    if (l ~ /meta-externalagent|facebookexternalhit|facebookbot|meta-externalfetcher/) return "Meta"
    if (l ~ /bingbot|bingpreview|adidxbot|msnbot/) return "Microsoft"
    if (l ~ /perplexitybot|perplexity-user/) return "Perplexity"
    if (l ~ /claudebot|claude-user|claude-searchbot/) return "Anthropic"
    if (l ~ /applebot/) return "Apple"
    if (l ~ /yandex[a-z]*bot|yandex\.com\/bots/) return "Yandex"
    if (match(l, /[a-z0-9_.-]*(bot|crawler|spider)[a-z0-9_-]*/)) {
        t = substr(l, RSTART, RLENGTH)
        if (t == "bot" || t == "bots" || t == "robot" || t == "robots") return ""
        return t                                    # robot inconnu : son propre nom sert de famille
    }
    return ""                                       # browser (or tool without a robot name): ignored
}
{
    split($1, ipf, " "); ip = ipf[1]; ua = $6
    total[ip]++
    f = family(ua)
    if (f == "") next
    if (index("|" fams[ip] "|", "|" f "|") == 0) { fams[ip] = (fams[ip] == "" ? f : fams[ip] "|" f); nf[ip]++ }
    if (!((ip SUBSEP ua) in seen)) { seen[ip SUBSEP ua] = 1; uas[ip] = uas[ip] "\001" ua }
}
END { for (ip in nf) if (nf[ip] >= thresh) print nf[ip] "\t" ip "\t" total[ip] "\t" fams[ip] "\t" uas[ip] }
' | sort -t$'\t' -k1,1 -rn) || true

if [[ -z "$UA_ROTATION_SUMMARY" ]]; then
    echo "${C_GREEN}RIEN${C_RESET}"
else
    n9=0
    while IFS=$'\t' read -r nb_fam rot_ip nb_total fam_list ua_blob; do
        [[ -z "$rot_ip" ]] && continue
        # IP protegees exclues : le serveur lui-meme (app-health-check.py --target external teste justement le
        # blocking of several robots - SERanking, Ahrefs, Geedo - from the public IP), private networks, team,
        # liste blanche nginx.
        protected_ip_reason "$rot_ip" >/dev/null && continue
        n9=$((n9 + 1))
        echo "${C_YELLOW}  $rot_ip : se présente comme $nb_fam robots d'organisations différentes (${fam_list//|/, }) sur $nb_total requêtes — usurpation d'identité probable${C_RESET}"
        printf '%s\n' "$ua_blob" | tr '\001' '\n' | sed '/^$/d; s/^/      - /'
    done <<< "$UA_ROTATION_SUMMARY"
    if (( n9 == 0 )); then
        echo "${C_GREEN}RIEN${C_RESET} (seules des IP protégées — serveur lui-même, équipe, liste blanche — correspondaient)"
    else
        echo "  Vérifier une IP : nginx-log-audit.sh --investigate ADRESSE ; la bannir : nginx-log-audit.sh --ban ADRESSE"
    fi
fi
echo

# --- [10] Automatic investigation of suspicious IPs, with ban proposal ---
progres "Section [10] : Enquête sur les IP suspectes (proposition de bannissement à partir de $BAN_THRESHOLD indices)"
echo "--- [10] Enquête sur les IP suspectes (proposition de bannissement à partir de $BAN_THRESHOLD indices) ---"
SUSPECT_SRC="$STATE_DIR/.suspects.$$"
printf '%s\n' "$ACCESS_NEW" > "$SUSPECT_SRC"
INIT_ALL_TMP_FILES+=("$SUSPECT_SRC")
trap 'rm -f "${INIT_ALL_TMP_FILES[@]}"' EXIT
log "scan_ips (rafales, outils de script, doubles identités, fichiers sensibles, erreurs) sur la fenêtre analysée"
progres "Section [10] : recherche des IP suspectes dans $(printf '%s\n' "$ACCESS_NEW" | grep -c . || true) lignes (rafales, outils de script, fichiers sensibles, erreurs)"
SUSPECTS=$(scan_ips "$SUSPECT_SRC" "" "$((BAN_THRESHOLD > 1 ? BAN_THRESHOLD - 1 : 1))") || true
n_shown=0
if [[ -n "$SUSPECTS" ]]; then
    # Liste lue sur le descripteur 4 : l'entree standard reste celle du terminal, pour la confirmation.
    while IFS= read -r rec <&4; do
        [[ -z "$rec" ]] && continue
        rip=$(printf '%s' "$rec" | cut -d$'\037' -f2)
        # IP protegees (serveur lui-meme, reseau prive, equipe, liste blanche nginx) : jamais examinees ici.
        protected_ip_reason "$rip" >/dev/null && continue
        investigate_and_propose "$rec" "$ORIG_ACCESS_LOG"
        n_shown=$((n_shown + 1))
        (( n_shown >= 5 )) && { echo; echo "  (5 IP examinées au maximum par rapport — les suivantes au prochain passage)"; break; }
    done 4<<< "$SUSPECTS"
fi
(( n_shown == 0 )) && echo "${C_GREEN}RIEN${C_RESET}"
echo

# --- [11] Dynamic requests IN PARALLEL from the same address (probably the same visitor cookie) ---
# Original case: Odoo records the website visitor (website_visitor) on each page; several simultaneous requests carrying the SAME cookie fight over
# the same database row ("could not serialize access...", "bad query ... INSERT" in Odoo's log, 5xx response after 5 attempts). The nginx log does not contain
# the cookie: the observable clue is "at least N dynamic requests from the same address within the same second" (static files, images and /websocket excluded),
# AND accompanied by 5xx / 429 errors (without errors, it is normal use: several people behind the same address - university - who register or answer a poll at
# the same time trigger NOTHING). The addresses of a known place (nginx-tools-ip-location.conf: university, office...) are ignored. INFORMATIVE section: it proposes and performs no ban.
progres "Section [11] : requêtes dynamiques en parallèle (${PARALLEL_THRESHOLD}+ par seconde et par adresse)"
echo "--- [11] Requêtes dynamiques en parallèle depuis une même adresse (même cookie probable) ---"
PARALLELES=$(printf '%s\n' "$ACCESS_NEW" | awk -F'"' -v th="$PARALLEL_THRESHOLD" '
{
    if (!match($1, /\[[^]]*\]/)) next
    t = substr($1, RSTART + 1, RLENGTH - 2); sub(/ .*/, "", t)
    split($2, r, " "); u = r[2]; sub(/\?.*/, "", u)
    if (u ~ /^\/(static|web\/static|web\/assets|web\/image|web\/content|websocket|longpolling|favicon|robots)/) next
    if (u ~ /\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map|mp4)$/) next
    split($1, ipf, " "); ip = ipf[1]
    split($3, st, " "); k = ip SUBSEP t
    n[k]++
    if (st[1] ~ /^5/ || st[1] == "429") e[k]++
}
END {
    for (k in n) {
        if (n[k] < th) continue
        split(k, kk, SUBSEP); ip = kk[1]
        sec[ip]++; if (n[k] > mx[ip]) mx[ip] = n[k]; er[ip] += e[k]
    }
    for (ip in sec) if (er[ip] > 0) print sec[ip] "\t" ip "\t" mx[ip] "\t" er[ip] + 0
}' | sort -t$'\t' -k1,1 -rn | head -10) || true
n11=0
if [[ -n "$PARALLELES" ]]; then
    while IFS=$'\t' read -r nb_sec par_ip par_max par_err; do
        [[ -z "$par_ip" ]] && continue
        protected_ip_reason "$par_ip" >/dev/null && continue
        [[ -n "$(lieu_de_ip "$par_ip")" ]] && continue                    # known place (shared network): never reported
        n11=$((n11 + 1))
        echo "${C_YELLOW}  $par_ip : $nb_sec secondes avec ${PARALLEL_THRESHOLD}+ requêtes dynamiques simultanées (jusqu'à $par_max), dont $par_err en erreur 5xx/429 — même cookie de visiteur probable${C_RESET}"
    done <<< "$PARALLELES"
fi
if (( n11 == 0 )); then
    echo "${C_GREEN}RIEN${C_RESET}"
else
    echo "  Effet : conflits d'écriture sur website_visitor dans Odoo (« bad query » / « could not serialize »). nginx-odoo-config 1.7 limite les connexions simultanées par cookie (limit_conn odoo_visiteur → 429) ;"
    echo "  Information seulement (aucun bannissement proposé) ; vérifier l'adresse : nginx-log-audit.sh --investigate ADRESSE"
fi
echo

# --- Optional section: targeted search for a precise IP (rereads the complete logs, not just the delta) ---
if [[ -n "$TARGET_IP" ]]; then
    echo
    echo "=============================================================="
    echo " IP CIBLEE : $TARGET_IP"
    echo "=============================================================="
    log "grep -F '$TARGET_IP ' \"$ACCESS_LOG\" | awk status | sort | uniq -c"
    IP_HITS=$(grep -F "$TARGET_IP " "$ACCESS_LOG" | awk -F'"' '{print $3}' | awk '{print $1}' | sort | uniq -c | sort -rn || true)
    if [[ -z "$IP_HITS" ]]; then
        echo "Aucune requête de cette IP dans $ACCESS_LOG."
    else
        echo "Répartition des statuts HTTP pour cette IP :"
        echo "$IP_HITS"
    fi
    if [[ -r "$CATCHALL_LOG" ]] && grep -qF "$TARGET_IP " "$CATCHALL_LOG"; then
        echo "${C_YELLOW}ATTENTION : cette IP apparaît aussi dans le capteur default_server (Host non reconnu ou IP nue) :${C_RESET}"
        grep -F "$TARGET_IP " "$CATCHALL_LOG" | tail -5
    fi
    if grep -rq -- "$TARGET_IP" /etc/nginx/conf.d/odoo-global.conf 2>/dev/null; then
        echo "Info : cette IP apparaît dans conf.d/odoo-global.conf (probablement \$is_trusted_ip ou une liste similaire)."
    fi
fi

# --- Section optionnelle : statistiques generales type goaccess (fichier complet, pas le delta) -----------------
if [[ "$DO_STATS" == "1" ]]; then

    # Description courte, en francais, des codes HTTP les plus frequemment rencontres dans ces logs. Un code
    # absent from this list (rare) simply displays "(undocumented)" rather than making the script fail.
    declare -A HTTP_DESC=(
        [101]="Changement de protocole (upgrade, ex. passage en websocket)"
        [200]="OK"
        [301]="Redirection permanente"
        [302]="Redirection temporaire"
        [303]="Redirection (voir ailleurs, POST->GET)"
        [304]="Non modifie (cache navigateur)"
        [400]="Requête invalide (souvent : HTTP en clair sur le port HTTPS)"
        [401]="Non authentifie"
        [403]="Interdit (bloqué par une règle nginx, ex. bad-bot)"
        [404]="Introuvable"
        [405]="Méthode HTTP non autorisée"
        [429]="Trop de requêtes (limitation de debit)"
        [444]="Connexion fermee sans réponse (nginx, capteur/anti-scan)"
        [499]="Client ferme la connexion avant la réponse"
        [500]="Erreur interne du serveur (côté Odoo)"
        [502]="Mauvaise passerelle (upstream injoignable ou en erreur)"
        [503]="Service indisponible"
        [504]="Delai d'attente upstream depasse"
    )
    describe_status() { echo "${HTTP_DESC[$1]:-(non documenté)}"; }

    # Ajoute une colonne pourcentage a une liste "  N libelle" (sortie de "sort | uniq -c | sort -rn"), relative
    # au total passe en $1. Format de sortie : "  N (P%) libelle".
    with_pct() {
        local total="$1"
        awk -v total="$total" '{
            count = $1; $1 = "";
            pct = (total > 0) ? sprintf("%5.1f%%", (count / total) * 100) : "  0.0%";
            printf "%6d (%s)%s\n", count, pct, $0
        }'
    }

    echo
    echo "=============================================================="
    echo " STATISTIQUES : $STATS_SOURCE_FILE"
    if [[ -n "$LAST_HOURS" ]]; then
        echo " Fenêtre : dernières ${LAST_HOURS}h seulement (--last), pas le fichier complet."
    else
        echo " ATTENTION : couvre TOUT l'historique du fichier, y compris les entrées antérieures à un correctif"
        echo " récent. Un chemin qui apparaît ici comme 'bloqué' peut très bien ne plus l'être depuis : vérifiez la"
        echo " date des lignes concernées, ou relancez avec --last pour restreindre à une fenêtre récente."
    fi
    echo "=============================================================="

    STATS_FILTRE="$STATE_DIR/.stats_filtre.$$"
    INIT_ALL_TMP_FILES+=("$STATS_FILTRE")
    trap 'rm -f "${INIT_ALL_TMP_FILES[@]}"' EXIT
    N_NOS_STATS=$(compter_nos_programmes < "$STATS_SOURCE_FILE")
    filtrer_nos_programmes < "$STATS_SOURCE_FILE" > "$STATS_FILTRE"
    STATS_SOURCE_FILE="$STATS_FILTRE"
    TOTAL=$(wc -l < "$STATS_SOURCE_FILE")
    echo "Requêtes totales : $TOTAL  ($N_NOS_STATS de nos propres programmes exclues : boucle locale, ce serveur, app-health-check)"

    echo
    echo "--- Répartition par statut HTTP ---"
    # shellcheck disable=SC2016  # affiche la commande awk TELLE QUELLE : ses $ ne doivent pas etre remplaces
    log 'awk -F"\"" '"'"'{print $3}'"'"' | awk '"'"'{print $1}'"'"' | sort | uniq -c | sort -rn'
    while read -r count code; do
        printf "%6d (%5.1f%%) %s - %s\n" "$count" "$(awk -v c="$count" -v t="$TOTAL" 'BEGIN{print (t>0)?(c/t)*100:0}')" "$code" "$(describe_status "$code")"
    done < <(awk -F'"' '{print $3}' "$STATS_SOURCE_FILE" | awk '{print $1}' | sort | uniq -c | sort -rn)

    BLOCKED=$(awk -F'"' '$3 ~ /^ (403|404|405|429|444) /' "$STATS_SOURCE_FILE" | grep -c . || true)
    PCT="0"
    if (( TOTAL > 0 )); then
        PCT=$(awk -v b="$BLOCKED" -v t="$TOTAL" 'BEGIN{printf "%.1f", (b/t)*100}')
    fi
    echo
    echo "--- Requêtes bloquées (403/404/405/429/444) : $BLOCKED / $TOTAL (${PCT}%) ---"
    echo "Attention : 403/405/429/444 sont de vrais blocages nginx. Un 404 dans ce total est presque toujours"
    echo "Odoo qui répond normalement \"introuvable\" (route inexistante, mauvaise méthode), pas un blocage nginx."
    echo "Relancez avec --details pour voir le statut exact par IP et lever le doute au cas par cas."
    echo "Top 15 chemins bloqués (méthode + chemin), % relatif au total de requêtes bloquées :"
    BLOCKED_TOP=$(awk -F'"' '$3 ~ /^ (403|404|405|429|444) /{print $2}' "$STATS_SOURCE_FILE" | sort | uniq -c | sort -rn | head -15) || true
    printf '%s\n' "$BLOCKED_TOP" | with_pct "$BLOCKED" || true

    if [[ "$DO_DETAILS" == "1" && -n "$BLOCKED_TOP" ]]; then
        echo
        echo "--- Détail par IP (statut + User-Agent) de chaque chemin bloqué ci-dessus (--details, top 3) ---"
        echo "    Rappel : 403/405/429/444 sont de vrais blocages nginx. Un 404 est presque toujours Odoo qui"
        echo "    répond normalement \"introuvable\" (route inexistante ou mauvaise méthode), PAS un blocage nginx."
        while IFS= read -r topline; do
            req=$(printf '%s\n' "$topline" | sed -E 's/^[[:space:]]*[0-9]+[[:space:]]*//')
            echo "  $req :"
            grep -F "\"$req\"" "$STATS_SOURCE_FILE" | awk -F'"' '$3 ~ /^ (403|404|405|429|444) /{
                    split($3, st, " "); split($1, ipf, " ")
                    print ipf[1]" ("st[1]")  "$6
                }' | sort | uniq -c | sort -rn | head -3 | sed 's/^/      /' || true
        done < <(printf '%s\n' "$BLOCKED_TOP")
    fi

    echo
    echo "--- Top 10 chemins demandés (tous statuts confondus), % relatif au total ---"
    awk -F'"' '{print $2}' "$STATS_SOURCE_FILE" | sort | uniq -c | sort -rn | head -10 | with_pct "$TOTAL" || true

    # IPs present in an "allow" rule of the active nginx configuration (nginx -T) - informative only: says whether the
    # IP is already whitelisted somewhere (e.g. /web/database/manager), not whether THIS precise request benefited.
    # Requires nginx -T to be executable by the current user; otherwise, the annotation is ignored.
    ALLOWED_IPS=""
    if command -v nginx >/dev/null 2>&1; then
        log "nginx -T | grep -oE 'allow [0-9a-fA-F:.]+;'"
        ALLOWED_IPS=$(nginx -T 2>/dev/null | grep -oE 'allow [0-9a-fA-F:.]+;' | awk '{print $2}' | tr -d ';' | sort -u || true)
    fi

    echo
    echo "--- Top 10 IP (tous statuts confondus), % relatif au total ---"
    if [[ -n "$ALLOWED_IPS" ]]; then
        echo "(*) = IP présente dans au moins une règle 'allow' de la config nginx active (nginx -T)"
        while read -r count ip; do
            pct=$(awk -v c="$count" -v t="$TOTAL" 'BEGIN{print (t>0)?(c/t)*100:0}')
            marque=""
            grep -qxF "$ip" <<< "$ALLOWED_IPS" && marque=" (*)"
            printf "%6d (%5.1f%%) %s%s\n" "$count" "$pct" "$ip" "$marque"
        done < <(awk '{print $1}' "$STATS_SOURCE_FILE" | sort | uniq -c | sort -rn | head -10) || true
    else
        echo "(nginx -T indisponible ou aucune règle 'allow' trouvée : annotation ignorée)"
        awk '{print $1}' "$STATS_SOURCE_FILE" | sort | uniq -c | sort -rn | head -10 | with_pct "$TOTAL" || true
    fi

    echo
    echo "--- Appareils des visiteurs (humains probables) ---"
    echo "    Visiteur = IP + navigateur ayant vu une page ET chargé les CSS/JS (les robots lisent le HTML sans les"
    echo "    charger) ; robots, outils, User-Agent vide et équipe (liste blanche nginx) exclus. Un iPad récent se"
    echo "    présente comme un Mac : il compte comme ordinateur."
    awk -F'"' -v blanche="$(tr '\n' ' ' <<< "$ALLOWED_IPS")" '
        BEGIN { n = split(blanche, b, " "); for (i = 1; i <= n; i++) exclu[b[i]] = 1 }
        {
            split($1, a, " "); ip = a[1]; ua = $6; split($2, r, " "); url = r[2]; split($3, s, " "); code = s[1]
            if (r[1] != "GET" || ua == "" || ua == "-" || (ip in exclu)) next
            if (ua ~ /[Bb]ot|[Cc]rawler|[Ss]pider|curl|[Ww]get|python-|[Gg]o-http|okhttp|[Jj]ava|[Ss]crapy|[Hh]eadless|zgrab|masscan|nmap|nuclei|sqlmap|nikto|libwww|aiohttp|poc-suite/) next
            cle = ip "|" ua
            if (url ~ /^\/web\/(assets|static|image|content|binary)\/|\/static\/|\.(js|css)(\?|$)/) { if (code ~ /^[23]/) assets[cle] = 1; next }
            if (code ~ /^2/ && url !~ /\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map)(\?|$)/) {
                if (ua ~ /iPad|Tablet|Kindle|Silk|PlayBook/ || (ua ~ /Android/ && ua !~ /Mobile/)) f = "Tablette"
                else if (ua ~ /Mobile|iPhone|iPod|Android|Windows Phone|Opera Mini|BlackBerry/) f = "Cellulaire"
                else f = "Ordinateur"
                fam[cle] = f
            }
        }
        END {
            for (c in fam) if (c in assets) { t[fam[c]]++; tot++ }
            if (!tot) { print "  aucun visiteur humain identifiable"; exit }
            split("Ordinateur Cellulaire Tablette", o, " ")
            for (i = 1; i <= 3; i++) printf "  %-11s %6d (%5.1f%%)\n", o[i], t[o[i]], 100 * t[o[i]] / tot
            printf "  %-11s %6d visiteurs humains probables\n", "Total", tot
        }' "$STATS_SOURCE_FILE"

    echo
    echo "--- Top 10 User-Agents, % relatif au total ---"
    UA_TOP=$(awk -F'"' '{print $6}' "$STATS_SOURCE_FILE" | sort | uniq -c | sort -rn | head -10) || true
    printf '%s\n' "$UA_TOP" | with_pct "$TOTAL" || true

    if [[ "$DO_DETAILS" == "1" && -n "$UA_TOP" ]]; then
        echo
        echo "--- Détail par IP de chaque User-Agent ci-dessus (--details, top 3 IP par UA) ---"
        while IFS= read -r topline; do
            ua=$(printf '%s\n' "$topline" | sed -E 's/^[[:space:]]*[0-9]+[[:space:]]*//')
            echo "  $ua :"
            grep -F "\"$ua\"" "$STATS_SOURCE_FILE" | awk '{print $1}' \
                | sort | uniq -c | sort -rn | head -3 | sed 's/^/      /' || true
        done < <(printf '%s\n' "$UA_TOP")
    fi

    # Approximate breakdown of VISITOR operating systems (not the server's), deduced from the
    # User-Agent par correspondance de motifs simples. Approximatif par nature : un bot peut usurper n'importe
    # quel UA, et certains navigateurs omettent l'OS. A prendre comme tendance, pas comme mesure exacte.
    echo
    echo "--- Répartition des systèmes d'exploitation visiteurs (approximatif, déduit du User-Agent) ---"
    # A single awk pass produces "OS<TAB>UA" for each line - avoids a fork per line for the detail (--details
    # devrait rester utilisable sur des dizaines de milliers de lignes sans devenir trop lent).
    OS_UA_PAIRS="$STATE_DIR/.os_ua_pairs.$$"
    awk -F'"' '{
        ua = $6
        if (ua ~ /Windows/) os = "Windows"
        else if (ua ~ /Android/) os = "Android"
        else if (ua ~ /iPhone|iPad|iOS/) os = "iOS"
        else if (ua ~ /Mac OS X|Macintosh/) os = "macOS"
        else if (ua ~ /Linux/) os = "Linux"
        else os = "Autre/non identifié"
        print os "\t" ua
    }' "$STATS_SOURCE_FILE" > "$OS_UA_PAIRS"

    OS_TOP=$(cut -f1 "$OS_UA_PAIRS" | sort | uniq -c | sort -rn)
    printf '%s\n' "$OS_TOP" | with_pct "$TOTAL" || true

    if [[ "$DO_DETAILS" == "1" && -n "$OS_TOP" ]]; then
        echo
        echo "--- Détail par User-Agent de chaque OS ci-dessus (--details, top 3 UA par OS) ---"
        while IFS= read -r topline; do
            os=$(printf '%s\n' "$topline" | sed -E 's/^[[:space:]]*[0-9]+[[:space:]]*//')
            echo "  $os :"
            awk -F'\t' -v os="$os" '$1 == os {print $2}' "$OS_UA_PAIRS" \
                | sort | uniq -c | sort -rn | head -3 | sed 's/^/      /' || true
        done < <(printf '%s\n' "$OS_TOP")
    fi
    rm -f "$OS_UA_PAIRS"

    echo
    echo "Rappel : ceci ne couvre QUE ce qui apparaît dans l'access log. Les règles 4 à 11 de securite-commune.conf"
    echo "(access_log off;) restent invisibles ici, quel que soit leur volume réel."
fi

# --- Section optionnelle : IP actuellement bannies par fail2ban, avec DNS inverse (reperer un faux positif) -----
if [[ "$DO_FAIL2BAN" == "1" ]]; then
    echo
    echo "=============================================================="
    echo " VÉRIFICATION FAIL2BAN"
    echo "=============================================================="
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "fail2ban-client introuvable — fail2ban n'est peut-être pas installe, ou pas dans le PATH de cet utilisateur."
    else
        declare -A RECIDIVISTS=()
        declare -A FICHIER_FUSIONNE=()
        RECIDIVIST_ORDER=()
        log "fail2ban-client status"
        JAIL_LIST=$(run fail2ban-client status 2>/dev/null | grep "Jail list:" | sed 's/.*Jail list:[[:space:]]*//' | tr ',' '\n' | sed 's/^ *//;s/ *$//') || true
        if [[ -z "$JAIL_LIST" ]]; then
            echo "Aucun jail trouvé (fail2ban tourne-t-il avec les droits nécessaires pour cet utilisateur ?)"
        fi
        while IFS= read -r jail; do
            [[ -z "$jail" ]] && continue
            log "fail2ban-client status $jail"
            BANNED=$(run fail2ban-client status "$jail" 2>/dev/null | grep "Banned IP list:" | sed 's/.*Banned IP list:[[:space:]]*//') || true
            # Le jail peut surveiller PLUSIEURS fichiers (ex. le fichier actuel + un ancien fichier herite d'avant
            # a reorganization) - recover them so that the --details sample searches everywhere fail2ban could have
            # cherche lui-meme, pas seulement dans $ACCESS_LOG. Sans ca, une IP bannie a cause d'une ligne dans un
            # AUTRE fichier surveille semble n'avoir "rien fait" quand on ne regarde que $ACCESS_LOG.
            JAIL_FILES=$(run fail2ban-client status "$jail" 2>/dev/null | grep "File list:" | sed 's/.*File list:[[:space:]]*//') || true
            echo
            echo "--- Jail: $jail ---"
            if [[ -z "$BANNED" ]]; then
                echo "  ${C_GREEN}Aucune IP actuellement bannie.${C_RESET}"
                continue                      # nothing to examine: no log is read for this jail (2.20)
            fi
            # Chaque fichier surveille par le jail est etendu a ses PROPRES rotations connues (.N, .N.gz,
            # decompressed on the fly) - without this, an IP whose faulty activity is in a portion already
            # tournee/compressee du meme fichier semblait n'avoir "rien fait". Chaque fichier n'est lu qu'UNE FOIS par
            # passage, meme surveille par plusieurs jails (FICHIER_FUSIONNE) ; toujours fait (pas seulement avec
            # --details) : la detection des recidivistes a besoin de plusieurs jours d'historique.
            JAIL_MERGED="$STATE_DIR/.fail2ban_${jail}_merged.$$"
            : > "$JAIL_MERGED"
            INIT_ALL_TMP_FILES+=("$JAIL_MERGED")
            read -ra ips_bannies <<< "$BANNED"; read -ra fichiers_jail <<< "$JAIL_FILES"
            n_banned=${#ips_bannies[@]}
            progres "Jail $jail : $n_banned IP bannies ; lecture des journaux surveillés (${#fichiers_jail[@]} fichiers et leurs rotations)"
            for jf in $JAIL_FILES; do
                [[ -n "$jf" ]] || continue
                if [[ -z "${FICHIER_FUSIONNE[$jf]:-}" ]]; then
                    FICHIER_FUSIONNE[$jf]="$STATE_DIR/.fail2ban_file_${#FICHIER_FUSIONNE[@]}.$$"
                    INIT_ALL_TMP_FILES+=("${FICHIER_FUSIONNE[$jf]}")
                    merge_all_rotations "$jf" "${FICHIER_FUSIONNE[$jf]}" > /dev/null
                else
                    progres "Journal $(basename "$jf") déjà lu pour un autre jail : réutilisé"
                fi
                cat "${FICHIER_FUSIONNE[$jf]}" >> "$JAIL_MERGED" 2>/dev/null || true
            done
            trap 'rm -f "${INIT_ALL_TMP_FILES[@]}"' EXIT
            n_ip=0
            for ip in $BANNED; do
                n_ip=$((n_ip + 1))
                progres "Jail $jail — IP $n_ip/$n_banned : $ip (DNS inverse, whois, requêtes dans les journaux)"
                rdns=""
                days="" n_days=0
                if command -v host >/dev/null 2>&1; then
                    rdns=$(run timeout --foreground 3 host "$ip" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//' | head -1) || true
                elif command -v getent >/dev/null 2>&1; then
                    rdns=$(run timeout --foreground 3 getent hosts "$ip" 2>/dev/null | awk '{print $2}' | head -1) || true
                fi
                [[ -z "$rdns" ]] && rdns="(pas de PTR, ou outil DNS indisponible/timeout)"

                # Organization owning the IP (whois): the format varies enormously depending on the registry
                # (ARIN/RIPE/APNIC/etc.), donc on prend la premiere ligne correspondant a un des champs les plus
                # courants plutot que de tenter un parsing exhaustif.
                whois_org=""
                if command -v whois >/dev/null 2>&1; then
                    log "whois $ip"
                    whois_org=$(timeout --foreground 5 whois "$ip" 2>/dev/null \
                        | grep -iE '^(orgname|org-name|netname|descr|owner|org):' \
                        | head -1 | sed -E 's/^[^:]+:[[:space:]]*//') || true
                fi
                [[ -z "$whois_org" ]] && whois_org="(whois indisponible ou sans réponse utile)"

                marque=""
                # WARNING: "*.googleusercontent.com" (generic) is NOT a reliable sign of Googlebot - it is
                # le DNS inverse standard de N'IMPORTE QUELLE VM Google Cloud louee, legitime ou malveillante.
                # Seul "*.gae.googleusercontent.com" (App Engine, fetchers google declenches par un utilisateur)
                # est documente par Google comme fiable ; le vrai Googlebot utilise exclusivement .googlebot.com
                # ou .google.com. Erreur corrigee ici suite a un vrai faux positif observe (scanner de secrets
                # tournant sur une VM GCP louee, signale a tort comme "ressemble a un moteur de recherche").
                if printf '%s' "$rdns" | grep_q -iE '\.googlebot\.com$|\.google\.com$|\.gae\.googleusercontent\.com$|\.search\.msn\.com$|\.msnbot\.com$'; then
                    marque="  ${C_YELLOW}<-- ressemble à un vrai moteur de recherche : VERIFIER avant de laisser ce bannissement se prolonger${C_RESET}"
                fi
                printf "  %-16s %-45s %s%s\n" "$ip" "$rdns" "$whois_org" "$marque"

                # --details: searches ALL the requests of this IP in ALL the files this jail watches
                # (JAIL_FILES), not only $ACCESS_LOG. Displays the TOTAL COUNT and the breakdown by status
                # before a sample: a fail2ban ban is triggered by a RATE (e.g. maxretry=10 in
                # findtime=60s), so 3-5 example lines are not enough to judge whether the threshold was really
                # reached - see the total count for that, the sample only illustrates the content.
                log "grep -F '$ip ' \"$JAIL_MERGED\" (fichiers du jail + leurs rotations)"
                all_lines=$(grep -F "$ip " "$JAIL_MERGED" 2>/dev/null) || true

                # Recidive : activite sur plusieurs JOURS distincts. Les bannissements fail2ban sont temporaires
                # (bantime) : un attaquant qui revient apres chaque expiration merite un bannissement permanent.
                if [[ -n "$all_lines" ]]; then
                    days=$(printf '%s\n' "$all_lines" | grep -oE '\[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}' | tr -d '[' \
                           | sort -u | sort -t/ -k3,3n -k2,2M -k1,1n) || true
                    n_days=$(printf '%s\n' "$days" | grep -c . || true)
                    if (( n_days >= 2 )) && ! protected_ip_reason "$ip" >/dev/null; then
                        if already=$(ip_already_blocked "$ip"); then
                            echo "      Récidiviste (actif sur $n_days jours) — $already."
                        else
                            day_list=$( { printf '%s\n' "$days" | head -5 | sed -E 's#/[0-9]{4}$##' | paste -sd, - | sed 's/,/, /g'; } || true)
                            (( n_days > 5 )) && day_list="$day_list…"
                            echo "      ${C_RED}⚠ Récidiviste : actif sur $n_days jours distincts ($day_list) — revient malgré les bannissements${C_RESET}"
                            echo "      ${C_RED}  temporaires de fail2ban : bannissement permanent recommandé (récapitulatif en fin de section).${C_RESET}"
                            if [[ -z "${RECIDIVISTS[$ip]:-}" ]]; then
                                RECIDIVISTS[$ip]="$n_days jours ($day_list), jail $jail"
                                demandees=$(urls_refusees "$ip" 3 | awk -F'\t' '{ printf "%s%s ×%d", (NR > 1 ? ", " : ""), $2, $1 }')
                                if [[ -n "$demandees" ]]; then RECIDIVISTS[$ip]+=", a demandé : $demandees"; fi
                                RECIDIVIST_ORDER+=("$ip")
                            fi
                        fi
                    fi
                fi

                if [[ "$DO_DETAILS" == "1" ]]; then
                    if [[ -n "$all_lines" ]]; then
                        total=$(printf '%s\n' "$all_lines" | grep -c .)
                        echo "      $total requêtes au total pour cette IP (fichiers surveillés + rotations connues) — répartition par statut :"
                        printf '%s\n' "$all_lines" | awk -F'"' '{print $3}' | awk '{print $1}' | sort | uniq -c | sort -rn | sed 's/^/        /' || true
                        echo "      Échantillon (5 premières) :"
                        # Protege contre SIGPIPE : une IP tres active (ex. 770 requetes, > 64 Ko) remplit le tube,
                        # "head" stops after 5 lines and printf receives SIGPIPE - under pipefail, this stopped everything
                        # le script (code 141), exactement le bug corrige en 1.3, ici dans du code ajoute ensuite.
                        { printf '%s\n' "$all_lines" | head -5 | sed 's/^/        /'; } || true
                    else
                        echo "      (aucune requête de cette IP trouvée, même en incluant les rotations/compressés connus —"
                        echo "       l'activité fautive est peut-être dans un fichier plus ancien déjà supprimé par la rotation)"
                    fi
                fi
            done
        done <<< "$JAIL_LIST"

        if (( ${#RECIDIVIST_ORDER[@]} > 0 )); then
            echo
            echo "--- ${C_YELLOW}Récidivistes fail2ban à surveiller : ${#RECIDIVIST_ORDER[@]} IP récidivistes${C_RESET} ---"
            echo "  Ces IP reviennent sur plusieurs jours : chaque bannissement fail2ban expire (bantime), puis elles"
            echo "  recommencent. Aucun bannissement n'est fait ici : l'enquête de chaque adresse décide."
            for rip in "${RECIDIVIST_ORDER[@]}"; do
                echo
                echo "  ▶ ${C_YELLOW}$rip${C_RESET} — ${RECIDIVISTS[$rip]}"
                # 2.71: the recidivism is not a reason on its own: the investigation of this address decides (score 3/7 or more).
                # The ban itself is never made here: the command is shown, and --ban runs its own gate (2.70).
                enquete_rip=$(bash "$SELF_PATH" --investigate "$rip" --no-prompt ${APP_FORCE:+--app "$APP_FORCE"} 2>&1) || enquete_rip=""
                if printf '%s\n' "$enquete_rip" | grep_q "Score [0-9]/7 : bannissement recommandé"; then
                    echo "      Enquête : bannissement recommandé — pour le faire après relecture : nginx-log-audit.sh --ban $rip"
                else
                    echo "      Enquête : pas de bannissement recommandé (score inférieur à 3/7) — à surveiller."
                fi
            done
        fi
    fi
    echo
    echo "Rappel : le DNS inverse ET le whois peuvent mentir (n'importe qui peut configurer un PTR, et whois ne"
    echo "reflète que le propriétaire du BLOC d'IP, pas qui l'utilise réellement) — ce sont des indices, pas une"
    echo "preuve absolue. Pour Googlebot/Bingbot, la seule vérification fiable est le DNS inverse SUIVI d'une"
    echo "resolution DNS normale (forward) de ce nom, qui doit redonner la même IP."

    # --- Liste communautaire CrowdSec (sync-crowdsec-blocklist.sh) -----------------------------------------------
    # Ces IP sont bloquees par le NOYAU (ipset + regle DROP) avant meme d'atteindre nginx : elles n'apparaissent
    # donc dans AUCUN journal nginx, et fail2ban ne les voit jamais. Les compteurs par IP (paquets, octets,
    # first/last detection) are kept by sync-crowdsec-blocklist.sh - we reuse its --blocked output
    # plutot que de dupliquer sa logique de cumul (meme principe que nginx-hardening.sh --check plus haut).
    echo
    echo "=============================================================="
    echo " LISTE COMMUNAUTAIRE CROWDSEC (IP bloquées avant nginx)"
    echo "=============================================================="
    CROWDSEC_SCRIPT=""
    if [[ -x "$SCRIPT_DIR/sync-crowdsec-blocklist.sh" ]]; then
        CROWDSEC_SCRIPT="$SCRIPT_DIR/sync-crowdsec-blocklist.sh"
    elif command -v sync-crowdsec-blocklist.sh >/dev/null 2>&1; then
        CROWDSEC_SCRIPT="$(command -v sync-crowdsec-blocklist.sh)"
    fi
    if [[ -z "$CROWDSEC_SCRIPT" ]]; then
        echo "sync-crowdsec-blocklist.sh introuvable (ni à côté de ce script, ni dans le PATH) — section ignorée."
    elif [[ "$EUID" -ne 0 ]]; then
        echo "${C_YELLOW}Lecture des compteurs ipset impossible sans root — relancez avec sudo pour cette section.${C_RESET}"
    else
        # 20 au maximum, meme avec --details : la liste complete peut compter des milliers d'IP (1772 observees en
        # PROD). Liste complete : sync-crowdsec-blocklist.sh --blocked --top 0.
        CS_TOP=20
        # Sortie de --blocked sans son en-tete (4 premieres lignes : version + bandeau) : ce rapport a deja le sien.
        CS_OUT=$(NGINX_TOOLS_LANG=fr run "$CROWDSEC_SCRIPT" --blocked --top "$CS_TOP" 2>&1) || true
        if [[ -z "$CS_OUT" ]]; then
            echo "${C_YELLOW}Aucune sortie de $CROWDSEC_SCRIPT --blocked.${C_RESET}"
        else
            printf '%s\n' "$CS_OUT" | tail -n +5 | sed "s#--top 0 pour tout afficher#liste complète : $CROWDSEC_SCRIPT --blocked --top 0#"
        fi
    fi
fi

echo
echo "=============================================================="
if [[ -z "$R2$R3$R4$R6$UPSTREAM_DOWN" ]]; then
    echo "${C_GREEN} RÉSUMÉ : rien de suspect dans [2]/[3]/[4]/[6]/[7]. Relire [1], [5] et [8] pour du bruit habituel.${C_RESET}"
else
    echo "${C_RED} RÉSUMÉ : au moins une section contient du nouveau — a relire ci-dessus.${C_RESET}"
fi
echo "=============================================================="
