#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _http_causes.py - why a request was answered with an HTTP error, and what to configure (used by app-log-live.py).
#
"""key_of(code, url, ...) gives the key of the cause of an HTTP error; text_of(key, french) gives its texts:
(normal, short, cause, action). normal: True when the answer is expected and there is nothing to configure.

The routes of our own programs come first (their answers have a precise meaning), then the general rule of each code.
The 404 are left out: app-log-live.py already sorts them (sitemap, removed pages, scans).

Reference: 41 answers 401 on /rlq/session/check of odoo18 on 2026-12-22 and 23, compared with the log of nginx: 36 (HTTP/1.1) from the
check of nginx-link-page.sh run every hour by web-monitor.py, 5 (HTTP/1.0) from nginx for a visitor who opened a link reserved to the members."""
import re

__version__ = "1.1.20261228.213938"

SESSION_RE = re.compile(r"^/rlq/session/check(?:\?|$)")
# same rule as $limit_key_facets of nginx/conf.d/odoo-global.conf: two tags or more
FACETS_RE = re.compile(r"^[^?]*/blog/tag/[^/?]+(?:,|%2C)|^[^?]*[?](?:.*&)?tags=(?:\[|%5B)[^&]*(?:,|%2C)", re.IGNORECASE)
LOGIN_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Z]{2})?)?/web/(?:login|reset_password|signup)(?![\w-])")
RESERVED_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Z]{2})?)?/(?:web/database(?:/|\?|$)|xmlrpc/(?:2/)?db(?:\?|$))")
API_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Z]{2})?)?/(?:xmlrpc(?:/|\?|$)|jsonrpc(?:/|\?|$)|json/2/)")
KEYCLOAK_RE = re.compile(r"^/keycloak")
CONF_LINK = "/etc/default/nginx-link-page.conf"

# key: (normal, (short fr, en), (cause fr, en), (action fr, en))
NOTHING = ("rien à configurer", "nothing to configure")
CAUSES = {
    "session-check": (True, ("normal : vérification sans connexion", "normal: check without sign-in"),
                      ("nginx-link-page.sh vérifie que le module rlq_session_check répond (lancé chaque heure par web-monitor.py). Il n'est pas connecté à Odoo : 401 est la bonne réponse",
                       "nginx-link-page.sh checks that the module rlq_session_check answers (run every hour by web-monitor.py). It is not signed in to Odoo: 401 is the right answer"), NOTHING),
    "session-visitor": (True, ("normal : visiteur non connecté, envoyé à la page de connexion", "normal: visitor not signed in, sent to the sign-in page"),
                        ("nginx demande à Odoo si le visiteur est connecté, car il ouvre un lien réservé aux membres (LINK_n_ACCESS). Il ne l'est pas",
                         "nginx asks Odoo whether the visitor is signed in, because he opens a link reserved to the members (LINK_n_ACCESS). He is not"),
                        ("rien à configurer ; pour un lien public, retirer LINK_n_ACCESS de " + CONF_LINK, "nothing to configure; for a public link, remove LINK_n_ACCESS from " + CONF_LINK)),
    "session-group": (False, ("membre connecté, mais pas dans le groupe demandé", "member signed in, but not in the wanted group"),
                      ("la personne est connectée à Odoo, mais n'est pas dans le groupe du lien, ou ce groupe n'existe pas",
                       "the person is signed in to Odoo, but is not in the group of the link, or this group does not exist"),
                      ("ajouter la personne au groupe dans Odoo, ou corriger LINK_n_ACCESS=odoo:GROUPE dans " + CONF_LINK,
                       "add the person to the group in Odoo, or correct LINK_n_ACCESS=odoo:GROUP in " + CONF_LINK)),
    "session-down": (False, ("Odoo n'a pas pu vérifier la connexion : lien refusé", "Odoo could not check the sign-in: link refused"),
                     ("nginx n'a pas eu de réponse valable d'Odoo : les liens réservés aux membres sont refusés à tous",
                      "nginx got no valid answer from Odoo: the links reserved to the members are refused to everybody"),
                     ("vérifier qu'Odoo est en marche et SITE_ODOO_CHECK_URL dans " + CONF_LINK + " : nginx-link-page.sh --check",
                      "check that Odoo runs, and SITE_ODOO_CHECK_URL in " + CONF_LINK + ": nginx-link-page.sh --check")),
    "yunohost-session": (True, ("normal : session d'administration expirée", "normal: administration session expired"),
                         ("un onglet de l'administration de YunoHost est resté ouvert après la fin de la session",
                          "a tab of the YunoHost administration stayed open after the end of the session"),
                         ("rien à configurer ; se reconnecter ou fermer l'onglet", "nothing to configure; sign in again or close the tab")),
    "bbb-session": (True, ("normal : session de réunion terminée", "normal: session of a meeting that is over"),
                    ("un onglet de BigBlueButton interroge le serveur après la fin de la réunion ou après le départ du participant",
                     "a tab of BigBlueButton asks the server after the end of the meeting or after the participant left"),
                    ("rien à configurer ; si cela arrive pendant une réunion : la personne la quitte et y revient", "nothing to configure; during a meeting: the person leaves it and comes back")),
    "bot": (True, ("normal : robot bloqué volontairement", "normal: robot blocked on purpose"),
            ("le nom de ce robot est dans la liste de blocage", "the name of this robot is in the blocking list"),
            ("rien à configurer ; si c'est une personne et non un robot : nginx-log-audit.sh --bot-exempt ADRESSE",
             "nothing to configure; if it is a person and not a robot: nginx-log-audit.sh --bot-exempt ADDRESS")),
    "reserved": (True, ("normal : gestion des bases réservée aux adresses autorisées", "normal: database management reserved to the allowed addresses"),
                 ("nginx réserve la gestion des bases de données d'Odoo aux adresses de confiance", "nginx reserves the database management of Odoo to the trusted addresses"),
                 ("rien à configurer ; pour un administrateur : ajouter son adresse à /etc/default/nginx-tools-white-list.conf, puis nginx-hardening.sh --update",
                  "nothing to configure; for an administrator: add the address to /etc/default/nginx-tools-white-list.conf, then nginx-hardening.sh --update")),
    "limit-facets": (True, ("normal : limite des filtres atteinte (20 par minute)", "normal: limit of the filters reached (20 per minute)"),
                     ("une adresse ouvre trop de combinaisons de filtres (deux étiquettes ou plus), presque toujours un robot : limite odoo_facets de nginx",
                      "an address opens too many combinations of filters (two tags or more), almost always a robot: limit odoo_facets of nginx"),
                     ("rien à configurer ; si c'est un membre : ajouter son adresse à /etc/default/nginx-tools-white-list.conf",
                      "nothing to configure; if it is a member: add the address to /etc/default/nginx-tools-white-list.conf")),
    "limit-login": (False, ("trop d'essais de connexion (limite de nginx)", "too many sign-in attempts (limit of nginx)"),
                    ("plus de 5 pages de connexion par minute pour la même adresse : essais de mots de passe, ou plusieurs personnes sur le même réseau",
                     "more than 5 sign-in pages per minute for the same address: password attempts, or several people on the same network"),
                    ("si c'est une salle ou un bureau : déclarer ce réseau [partagée] dans /etc/default/nginx-tools-ip-location.conf, puis nginx-hardening.sh --update ; sinon, rien",
                     "for a room or an office: declare this network [partagée] in /etc/default/nginx-tools-ip-location.conf, then nginx-hardening.sh --update; otherwise, nothing")),
    "limit": (False, ("trop de requêtes en peu de temps (limite de nginx)", "too many requests in a short time (limit of nginx)"),
              ("une adresse dépasse une limite de nginx (limit_req ou limit_conn)", "an address goes over a limit of nginx (limit_req or limit_conn)"),
              ("la limite touchée (zone) est dans le journal d'erreurs de nginx : grep limiting /var/log/nginx/*error.log",
               "the limit reached (zone) is in the error log of nginx: grep limiting /var/log/nginx/*error.log")),
    "keycloak": (False, ("Keycloak ne répond pas", "Keycloak does not answer"),
                 ("nginx envoie encore les requêtes à Keycloak, mais son conteneur est arrêté ou redémarre en boucle",
                  "nginx still sends the requests to Keycloak, but its container is stopped or restarts in a loop"),
                 ("docker ps -a et docker logs --tail 50 keycloak ; s'il ne sert pas, retirer /keycloak de nginx",
                  "docker ps -a and docker logs --tail 50 keycloak; if it is not used, remove /keycloak from nginx")),
    "api-401": (False, ("compte ou clé d'API refusés", "account or API key refused"),
                ("un programme appelle l'API d'Odoo avec un compte, un mot de passe ou une clé non valides (clé expirée ou supprimée)",
                 "a program calls the API of Odoo with an account, a password or a key that is not valid (key expired or deleted)"),
                ("dans Odoo : Préférences, Sécurité du compte, nouvelle clé d'API ; puis la mettre dans la configuration du programme qui appelle",
                 "in Odoo: Preferences, Account Security, new API key; then put it in the configuration of the calling program")),
    "400": (False, ("requête mal formée", "malformed request"),
            ("l'adresse ou les en-têtes de la requête ne sont pas valides : souvent un robot, sinon un formulaire ou un jeton CSRF expiré",
             "the address or the headers of the request are not valid: often a robot, otherwise a form or an expired CSRF token"),
            ("rien, si une seule adresse inconnue la reçoit ; pour un membre : recharger la page", "nothing, when a single unknown address gets it; for a member: reload the page")),
    "401": (False, ("connexion absente, expirée ou refusée", "sign-in missing, expired or refused"),
            ("la page exige une connexion : visiteur non connecté, session expirée, ou mot de passe ou clé d'API non valides",
             "the page needs a sign-in: visitor not signed in, session expired, or password or API key not valid"),
            ("une personne : se reconnecter ; un de nos programmes : vérifier son compte et sa clé dans /etc/default/PROGRAMME.conf",
             "a person: sign in again; one of our programs: check its account and its key in /etc/default/PROGRAM.conf")),
    "403": (False, ("accès interdit par nginx ou par les droits du compte", "access forbidden by nginx or by the rights of the account"),
            ("l'adresse est bloquée ou réservée dans nginx, ou le compte n'a pas le droit de voir cette page",
             "the address is blocked or reserved in nginx, or the account has no right to see this page"),
            ("nginx : grep forbidden /var/log/nginx/*error.log ; rien dans ce journal : ajuster les groupes de la personne dans l'application",
             "nginx: grep forbidden /var/log/nginx/*error.log; nothing in this log: adjust the groups of the person in the application")),
    "405": (False, ("méthode non permise sur cette adresse (GET, POST...)", "method not allowed on this address (GET, POST...)"),
            ("la page existe, mais pas pour cette méthode : robot, ou programme qui appelle la mauvaise adresse",
             "the page exists, but not for this method: robot, or program that calls the wrong address"),
            ("si c'est un de nos programmes : corriger l'adresse appelée ; sinon, rien", "if it is one of our programs: correct the address called; otherwise, nothing")),
    "406": (True, ("normal : format que l'application n'a pas", "normal: format that the application does not have"),
            ("la page existe, mais pas dans le format demandé : robot qui demande du XML, ou fichier de langue régional (en-US.json) que BigBlueButton n'a pas ; le navigateur prend alors la langue générale",
             "the page exists, but not in the format asked: robot that asks for XML, or regional language file (en-US.json) that BigBlueButton does not have; the browser then takes the general language"),
            NOTHING),
    "413": (False, ("fichier trop gros pour nginx", "file too big for nginx"),
            ("le fichier envoyé dépasse client_max_body_size", "the file sent is bigger than client_max_body_size"),
            ("augmenter client_max_body_size du site dans nginx, puis nginx -t et systemctl reload nginx",
             "raise client_max_body_size of the site in nginx, then nginx -t and systemctl reload nginx")),
    "499": (True, ("normal : le visiteur est parti avant la réponse", "normal: the visitor left before the answer"),
            ("le visiteur a fermé la page ou changé d'adresse avant la fin", "the visitor closed the page or went elsewhere before the end"),
            ("rien ; si cela se répète sur la même page, elle est trop lente", "nothing; when it repeats on the same page, the page is too slow")),
    "500": (False, ("erreur dans l'application", "error in the application"),
            ("une exception dans un module ou dans l'application", "an exception in a module or in the application"),
            ("lire la trace Python à la même heure dans ce journal, ou la touche z (analyse)", "read the Python trace at the same time in this log, or the z key (analysis)")),
    "502": (False, ("l'application ne répond pas à nginx", "the application does not answer nginx"),
            ("le service derrière nginx est arrêté, redémarre ou écoute sur un autre port", "the service behind nginx is stopped, restarts or listens on another port"),
            ("touche D (diagnostic du site), ou systemctl status du service", "D key (diagnosis of the site), or systemctl status of the service")),
    "503": (False, ("service indisponible ou en maintenance", "service unavailable or under maintenance"),
            ("page de maintenance, ou application surchargée", "maintenance page, or application overloaded"),
            ("touche D (diagnostic du site)", "D key (diagnosis of the site)")),
    "504": (False, ("l'application a mis trop de temps à répondre", "the application took too long to answer"),
            ("la requête dépasse proxy_read_timeout de nginx : page trop lente, ou tous les processus occupés",
             "the request is longer than proxy_read_timeout of nginx: page too slow, or every process busy"),
            ("voir les requêtes lentes du sommaire ; augmenter le délai cache seulement le problème", "see the slow requests of the summary; a longer timeout only hides the problem")),
}
TITLE = ("Erreurs HTTP : cause et quoi faire", "HTTP errors: cause and what to do")


def key_of(code, url, bot=False, http10=False):
    """Key of CAUSES for this answer, or None (code under 400, 404, code without a rule). bot: robot of the blocking list; http10: request in HTTP/1.0
    (nginx asks Odoo in HTTP/1.0 for a visitor, curl of nginx-link-page.sh in HTTP/1.1)."""
    code = int(code)
    if code < 400 or code in (404, 410):
        return None
    if SESSION_RE.match(url):
        if code == 401:
            return "session-visitor" if http10 else "session-check"
        return "session-group" if code == 403 else "session-down" if code >= 500 else str(code) if str(code) in CAUSES else None
    if code == 401 and url.startswith("/yunohost/api/"):
        return "yunohost-session"
    if code == 401 and url.startswith("/api/rest/"):
        return "bbb-session"
    if code == 401 and API_RE.match(url):
        return "api-401"
    if code == 403 and bot:
        return "bot"
    if code == 403 and RESERVED_RE.match(url):
        return "reserved"
    if code == 429:
        return "limit-login" if LOGIN_RE.match(url) else "limit-facets" if FACETS_RE.match(url) else "limit"
    if code in (502, 503, 504) and KEYCLOAK_RE.match(url):
        return "keycloak"
    return str(code) if str(code) in CAUSES else None


def text_of(key, french):
    """(normal, short, cause, action) in the wanted language."""
    normal, *texts = CAUSES[key]
    return (normal, *(t[0 if french else 1] for t in texts))


def lines_of(counts, french, pages=None):
    """Lines of the summary: counts is {(code, key): number}, pages {(code, key, page): number}. What needs an action comes first, then the most frequent."""
    out = []
    for (code, key), n in sorted(counts.items(), key=lambda x: (CAUSES[x[0][1]][0], -x[1], x[0])):
        normal, _short, cause, action = text_of(key, french)
        mark = "normal" if normal else ("à vérifier" if french else "to check")
        out.append((normal, f"{code} ×{n} [{mark}] {cause}"))
        top = sorted(((k, page) for (c, x, page), k in (pages or {}).items() if (c, x) == (code, key)), key=lambda x: (-x[0], x[1]))[:3]
        if top:
            out.append((normal, "    " + " ; ".join(f"{page} ×{k}" for k, page in top)))
        out.append((normal, f"    -> {action}"))
    return out
