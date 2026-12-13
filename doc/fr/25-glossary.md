# Lexique : logiciels, acronymes et termes utilisés

Ce lexique explique les mots que vous rencontrerez dans les pages de la documentation. Il n'est pas nécessaire de tout retenir : revenez-y quand un terme vous arrête. Les termes sont regroupés par thème.

## Sommaire

- [Serveurs et web](#serveurs-et-web)
- [Réseau et adresses](#réseau-et-adresses)
- [Sécurité et pare-feu](#sécurité-et-pare-feu)
- [Système Linux et journaux](#système-linux-et-journaux)
- [Odoo, BigBlueButton et applications](#odoo-bigbluebutton-et-applications)
- [Virtualisation et Proxmox](#virtualisation-et-proxmox)
- [Outils de développement](#outils-de-développement)
- [Vocabulaire des programmes](#vocabulaire-des-programmes)

## Serveurs et web

- **NGINX** : serveur web et proxy inverse. Il reçoit les visites du site et les transmet à Odoo ou à BigBlueButton. Ses journaux d'accès sont la source de la plupart des programmes d'analyse.
- **Proxy inverse (reverse proxy)** : serveur qui reçoit les requêtes à la place de l'application, puis les transmet à celle-ci.
- **Journal d'accès (access log)** : un fichier qui enregistre une ligne par requête : heure, adresse, page demandée, code de réponse, agent.
- **Code HTTP** : numéro de la réponse du serveur. `200` réussi ; `301` et `302` redirection ; `403` interdit ; `404` page introuvable ; `429` trop de requêtes ; `444` nginx coupe la connexion sans répondre ; `5xx` erreur du serveur.
- **HTTP / HTTPS** : protocole des pages web. HTTPS est la version chiffrée.
- **TLS / SSL et certificat** : chiffrement de HTTPS. Le certificat prouve l'identité du site.
- **Let's Encrypt** : autorité qui délivre gratuitement des certificats, renouvelés automatiquement.
- **sitemap.xml** : fichier qui liste les pages publiques d'un site ; les moteurs de recherche le lisent.
- **Agent (User-Agent)** : texte envoyé par le navigateur ou le robot pour dire quel logiciel il utilise. Un robot se déclare souvent sous un nom reconnaissable, mais un agent peut mentir.
- **Référent (referer)** : la page d'où venait le visiteur.
- **Sonde** : requête envoyée pour vérifier qu'un service répond, sans but réel pour l'utilisateur.

## Réseau et adresses

- **Adresse IP** : numéro qui identifie une machine sur un réseau (IPv4, par exemple `192.0.2.10`, ou IPv6).
- **DNS** : annuaire qui traduit un nom (par exemple `exemple.org`) en adresse IP.
- **DNS inverse** : nom associé à une adresse IP.
- **CDN (réseau de diffusion de contenu)** : réseau de serveurs relais placés devant un site (Cloudflare, Akamai, Fastly...). Le site voit alors l'adresse du relais, et non celle du visiteur : les programmes ne bannissent jamais une adresse de CDN sans preuve claire.
- **Cloudflare** : service de CDN et de protection très répandu.
- **RDAP et whois** : services qui indiquent à qui appartient une adresse IP ou un domaine.
- **Bloc d'adresses** : plage d'adresses attribuée à un fournisseur ou à une organisation.
- **GeoIP** : base de données qui donne le pays associé à une adresse IP.

## Sécurité et pare-feu

- **Pare-feu** : règles qui autorisent ou bloquent le trafic réseau.
- **iptables** : outil en ligne de commande qui configure le pare-feu du noyau Linux.
- **ufw** : interface simplifiée d'iptables, fréquente sur Ubuntu et Debian.
- **ipset** : liste d'adresses très rapide à consulter pour le pare-feu ; sert par exemple aux listes de blocage.
- **fail2ban** : surveille les journaux et bannit temporairement une adresse qui échoue trop souvent.
- **Prison (jail)** : règle de fail2ban qui surveille un service précis (par exemple les injections SQL de nginx).
- **Bannissement / levée** : bloquer une adresse / la débloquer.
- **Liste blanche (whitelist)** : adresses qui ne doivent jamais être bannies (les bénévoles, les services internes).
- **Liste de blocage (blocklist)** : liste d'adresses à bloquer.
- **CrowdSec** : système communautaire qui partage les adresses malveillantes observées. `sync-crowdsec-blocklist.sh` applique cette liste au pare-feu.
- **Injection SQL** : attaque qui glisse du code SQL dans une requête web pour lire ou modifier la base de données.
- **Score** : note attribuée à une adresse par `nginx-log-audit.sh` ; un bannissement automatique exige un score minimal (seuil 3).
- **SSH** : connexion sécurisée à distance vers le terminal d'un serveur.
- **root** : compte administrateur qui a tous les droits sur le système.
- **sudo** : permet d'exécuter une commande comme root après avoir prouvé son identité. Un **rôle sudo** ne permet que quelques commandes précises (par exemple `rlq-role-run.sh ban`).
- **Durcissement (hardening)** : réglages qui réduisent les moyens d'attaque d'un serveur.
- **AIDE** : contrôle d'intégrité ; il compare les fichiers à une référence et signale les changements.
- **auditd** : journal d'audit du système ; il garde la trace des modifications de fichiers sensibles.
- **Lynis** : outil d'audit qui donne un indice de durcissement et des suggestions.
- **unattended-upgrades** : installe automatiquement les correctifs de sécurité.

## Système Linux et journaux

- **Linux** : système d'exploitation libre. **Debian** et **Ubuntu** sont des distributions de Linux.
- **Noyau (kernel)** : le cœur de Linux, qui gère le matériel et les processus.
- **systemd** : gestionnaire des services du système (démarrage, arrêt, redémarrage).
- **Service** : programme qui tourne en arrière-plan (nginx, fail2ban, postgresql...).
- **Minuteur (timer)** : déclenche un service à heure fixe, comme `cron`.
- **cron** : planificateur qui lance des tâches à heure fixe.
- **journalctl** : outil qui lit le journal de systemd.
- **Journal (log)** : fichier où un programme écrit ses événements.
- **Rotation des journaux** : archivage régulier des journaux (fichiers `.1`, `.gz`) pour qu'ils ne grossissent pas sans fin.
- **ERROR, CRITICAL** : niveaux de gravité d'un message d'erreur.
- **Traceback** : détail technique d'une erreur d'un programme Python.
- **Mémoire vive (RAM)**, **espace disque**, **E/S (I/O)** : ressources surveillées par les programmes.
- **Segfault** : plantage d'un programme qui tente d'accéder à une zone de mémoire interdite.
- **ZFS** : système de fichiers qui vérifie l'intégrité des données.
- **SMART** : autodiagnostic des disques durs et SSD.
- **Courriel (e-mail) et SMTP** : SMTP est le protocole d'envoi des courriels. Les codes `452`, `503` et `550` indiquent un refus ou un échec temporaire.
- **Script (bash)** : fichier `.sh` qui regroupe des commandes du terminal.
- **Simulation (dry-run)** : montre ce qu'un programme ferait, sans rien modifier.

## Odoo, BigBlueButton et applications

- **Odoo** : logiciel de gestion et de site web qui fait tourner le site de l'association.
- **Module Odoo** : extension qui ajoute des fonctions à Odoo.
- **PostgreSQL** : base de données qui stocke les données d'Odoo. Les programmes la lisent en lecture seule.
- **Filestore** : dossier où Odoo garde les fichiers joints (documents, images).
- **Clé API** : mot de passe secret qui permet à un programme de parler à Odoo. Elle ne doit jamais être publiée.
- **XML-RPC** : protocole que les programmes utilisent pour dialoguer avec Odoo.
- **Canal Discuss** : messagerie interne d'Odoo, utilisée pour envoyer des alertes.
- **document_page (OCA)** : module wiki d'Odoo, maintenu par la communauté OCA.
- **BigBlueButton (BBB)** : logiciel libre de visioconférence utilisé pour les conférences.
- **YunoHost** : système qui installe et administre des applications libres sur un serveur.
- **Préchauffage (warmup)** : charger les caches d'Odoo après un redémarrage, pour que les premières visites ne soient pas lentes.

## Virtualisation et Proxmox

- **Proxmox VE** : hyperviseur qui fait tourner des machines virtuelles et des conteneurs sur un même serveur physique.
- **Hôte** : le serveur physique qui héberge les autres machines.
- **VM (machine virtuelle)** : ordinateur complet simulé, avec son propre système.
- **Conteneur LXC** : environnement isolé qui partage le noyau de l'hôte ; plus léger qu'une VM.
- **Invité** : une VM ou un conteneur hébergé par Proxmox.
- **InfluxDB** : base de données qui conserve l'historique des mesures (processeur, mémoire, disques).
- **Grafana** : outil qui dessine les tableaux de bord à partir des mesures.
- **Métriques** : mesures chiffrées d'un système, envoyées à intervalles réguliers.

## Outils de développement

- **Git** : outil qui garde l'historique des modifications d'un projet.
- **GitHub** : hébergement en ligne des dépôts Git.
- **Commit** : une modification enregistrée, avec un message qui la décrit.
- **Branche** : une copie de travail isolée d'un projet, pour préparer un changement.
- **Pull request (PR)** : demande de fusion d'une branche dans la version principale (`main`), soumise à relecture. Seul un responsable la fusionne.
- **CHANGELOG** : journal des modifications, une entrée par version.
- **Version** : numéro qui identifie une publication, par exemple `1.11.20261205.220745` (majeur, mineur, date et heure).
- **Test unitaire** : petit contrôle automatique qui vérifie un comportement précis.
- **ShellCheck** : outil qui vérifie les scripts bash et signale les erreurs courantes.
- **Catalogue de traduction (.po)** : fichier qui associe le texte anglais d'un programme à sa traduction française.

## Vocabulaire des programmes

- **Bannir** : empêcher une adresse d'atteindre le serveur, pour une durée donnée ou jusqu'à levée.
- **Alerte** : message envoyé quand un problème nouveau est détecté. Une alerte ne sert que si elle est traitée ; l'historique garde la trace de chaque alerte.
- **Passage** : une exécution d'un contrôle programmé (par exemple toutes les heures dans `web-monitor.py`).
- **Pointage** : note quotidienne d'un serveur dans `linux-scores.py`, calculée à partir des événements du jour.
- **Rôle sudo** : droit limité à quelques commandes, attribué à un bénévole (voir [Qui doit être root](15-permissions-and-security.md)).
- **Option** : réglage donné à un programme sur la ligne de commande, par exemple `--days 7`. Toutes les options sont listées sur la page de chaque programme.
